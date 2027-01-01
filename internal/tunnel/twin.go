package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The twin mode: every user connection goes over two other modes at once.
// Each piece of data is numbered and sent on both; the other side takes
// whichever copy comes first and drops the second. A delay or a lost packet
// on one road is hidden by the other, and when one road is cut the
// connection goes on over the one that is left, and takes the cut one up
// again when it comes back. The price is the traffic, twice.
//
// Any mode can be one of the two: a leg is a stream of that mode to the
// target
//
//	@twin:<session>:<new|again>:<target>
//
// The server connects to the target when the first leg of a session
// arrives. On each leg run frames
//
//	type (1) | number (8) | length (4) | data
//
// Data stays with the sender until the other side says it was used, so a
// leg that falls behind skips what came through on the other, and a new leg
// starts with what is still missing.

const (
	twinPrefix = "@twin:"

	twinData = 0
	twinFin  = 1 // nothing more from this side; numbered like data
	twinAck  = 2 // everything before number has been used
	twinBye  = 3 // the connection is over

	twinHeader  = 13
	twinChunk   = 16 << 10
	twinBatch   = 64 << 10 // most put in one write
	twinWindow  = 8 << 20  // most sent but not yet used by the other side
	twinAckEach = 64 << 10
	twinAckWait = 10 * time.Millisecond

	twinOrphan = 20 * time.Second // how long a connection outlives its last leg
	twinSilent = 15 * time.Second // a leg this far behind the other is dead
	twinLinger = 30 * time.Second // how long a closed connection may still deliver
	twinMemory = time.Minute      // how long the server remembers ended sessions
)

type twinPiece struct {
	b   []byte
	fin bool
}

// twinConn is one connection carried over several legs.
type twinConn struct {
	mu   sync.Mutex
	cond *sync.Cond

	// Sending: out[0] is number base.
	out     []twinPiece
	base    uint64
	outSize int
	finOut  bool

	// Receiving: next is the number awaited; early what came before it.
	next    uint64
	early   map[uint64]twinPiece
	ready   []twinPiece
	cur     []byte
	eof     bool
	used    uint64 // numbers taken by Read
	usedNew int    // bytes of them not yet told to the other side
	ackTo   uint64 // what legs should tell it
	ackSoon bool

	legs   map[*twinLeg]struct{}
	lastIn time.Time // when anything last came, on any leg
	orphan *time.Timer
	closed bool // Close was called here
	over   bool // finished: nothing moves any more
	err    error
	onOver func()
}

// twinLeg is one stream of a twinConn.
type twinLeg struct {
	c      net.Conn
	r      io.Reader
	pos    uint64 // next number to send on it
	acked  uint64 // last acknowledgement sent on it
	dead   bool
	behind time.Time // since when the others receive and it does not
	done   chan struct{}
}

func newTwin(onOver func()) *twinConn {
	c := &twinConn{early: map[uint64]twinPiece{}, legs: map[*twinLeg]struct{}{}, onOver: onOver}
	c.cond = sync.NewCond(&c.mu)
	return c
}

// attach adds a leg, or returns nil if the connection is over. Its writes
// are the caller's to run, with runLeg.
func (c *twinConn) attach(conn net.Conn, r io.Reader) *twinLeg {
	l := &twinLeg{c: conn, r: r, done: make(chan struct{})}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.over {
		return nil
	}
	l.pos = c.base
	c.legs[l] = struct{}{}
	if c.orphan != nil {
		c.orphan.Stop()
		c.orphan = nil
	}
	return l
}

// runLeg carries the connection over l until l breaks or the connection is
// over.
func (c *twinConn) runLeg(l *twinLeg) {
	go func() {
		err := c.receive(l)
		c.dropLeg(l, err)
		close(l.done)
		if err != nil {
			l.c.Close() // a write may be stuck on it
		}
	}()
	err := c.send(l)
	c.dropLeg(l, err)
	if err == nil {
		// Said goodbye: let it arrive before the stream is torn down.
		_ = closeWrite(l.c)
		select {
		case <-l.done:
		case <-time.After(5 * time.Second):
		}
	}
	l.c.Close()
}

func (c *twinConn) send(l *twinLeg) error {
	buf := make([]byte, 0, 32<<10)
	head := func(typ byte, n uint64, size int) {
		var h [twinHeader]byte
		h[0] = typ
		binary.BigEndian.PutUint64(h[1:], n)
		binary.BigEndian.PutUint32(h[9:], uint32(size))
		buf = append(buf, h[:]...)
	}
	for {
		c.mu.Lock()
		for !l.dead && !c.over && c.ackTo <= l.acked && max(l.pos, c.base) >= c.base+uint64(len(c.out)) {
			c.cond.Wait()
		}
		if l.dead {
			c.mu.Unlock()
			return net.ErrClosed
		}
		buf = buf[:0]
		if c.ackTo > l.acked {
			l.acked = c.ackTo
			head(twinAck, l.acked, 0)
		}
		if c.over {
			head(twinBye, 0, 0)
			c.mu.Unlock()
			_, err := l.c.Write(buf)
			return err
		}
		l.pos = max(l.pos, c.base)
		for l.pos < c.base+uint64(len(c.out)) && len(buf) < twinBatch {
			p := c.out[l.pos-c.base]
			typ := byte(twinData)
			if p.fin {
				typ = twinFin
			}
			head(typ, l.pos, len(p.b))
			buf = append(buf, p.b...)
			l.pos++
		}
		c.mu.Unlock()
		if _, err := l.c.Write(buf); err != nil {
			return err
		}
	}
}

func (c *twinConn) receive(l *twinLeg) error {
	h := make([]byte, twinHeader)
	for {
		if _, err := io.ReadFull(l.r, h); err != nil {
			return err
		}
		typ, num, size := h[0], binary.BigEndian.Uint64(h[1:]), binary.BigEndian.Uint32(h[9:])
		if size > twinChunk {
			return errors.New("twin: oversized frame")
		}
		b := make([]byte, size)
		if _, err := io.ReadFull(l.r, b); err != nil {
			return err
		}
		c.mu.Lock()
		if c.over {
			// Read on to the end: closing with data unread would reset
			// the stream, and the goodbye could be lost with it.
			c.mu.Unlock()
			_, _ = io.Copy(io.Discard, l.r)
			return nil
		}
		c.heard(l)
		switch typ {
		case twinData, twinFin:
			if num >= c.next {
				c.early[num] = twinPiece{b: b, fin: typ == twinFin}
				for {
					p, ok := c.early[c.next]
					if !ok {
						break
					}
					delete(c.early, c.next)
					c.next++
					c.ready = append(c.ready, p)
				}
				if c.closed {
					c.discard()
				}
			}
		case twinAck:
			if num > c.base+uint64(len(c.out)) {
				c.mu.Unlock()
				return errors.New("twin: bad acknowledgement")
			}
			for c.base < num {
				c.outSize -= len(c.out[0].b)
				c.out[0] = twinPiece{}
				c.out = c.out[1:]
				c.base++
			}
			if c.closed && c.finOut && len(c.out) == 0 {
				c.finish(nil)
			}
		case twinBye:
			c.finish(nil)
		}
		c.cond.Broadcast()
		c.mu.Unlock()
	}
}

// heard notes that something came over l, and gives up on legs that have
// been silent for long while this one was not. The lock is held.
func (c *twinConn) heard(l *twinLeg) {
	now := time.Now()
	quiet := now.Sub(c.lastIn) > 2*time.Second
	c.lastIn = now
	l.behind = time.Time{}
	for o := range c.legs {
		if quiet {
			o.behind = time.Time{} // nobody had anything to say: that is not silence
		}
		switch {
		case o == l:
		case o.behind.IsZero():
			o.behind = now
		case now.Sub(o.behind) > twinSilent:
			o.dead = true
			go o.c.Close()
		}
	}
}

func (c *twinConn) dropLeg(l *twinLeg, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	l.dead = true
	if _, ok := c.legs[l]; ok {
		delete(c.legs, l)
		if len(c.legs) == 0 && !c.over {
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			c.orphan = time.AfterFunc(twinOrphan, func() { c.fail(err) })
		}
	}
	c.cond.Broadcast()
}

// finish ends the connection; the lock is held.
func (c *twinConn) finish(err error) {
	if c.over {
		return
	}
	c.over, c.err = true, err
	if c.orphan != nil {
		c.orphan.Stop()
	}
	c.out, c.outSize, c.early = nil, 0, map[uint64]twinPiece{}
	for l := range c.legs { // a stuck one must not hold the goodbye up for ever
		time.AfterFunc(5*time.Second, func() { l.c.Close() })
	}
	if c.onOver != nil {
		go c.onOver()
	}
	c.cond.Broadcast()
}

func (c *twinConn) fail(err error) {
	c.mu.Lock()
	c.finish(err)
	c.mu.Unlock()
}

// take counts a piece as used; the lock is held.
func (c *twinConn) take(p twinPiece) {
	c.used++
	c.usedNew += len(p.b)
	if p.fin {
		c.eof = true
	}
	if p.fin || c.usedNew >= twinAckEach {
		c.ackNow()
		return
	}
	if !c.ackSoon {
		c.ackSoon = true
		time.AfterFunc(twinAckWait, func() {
			c.mu.Lock()
			c.ackSoon = false
			c.ackNow()
			c.mu.Unlock()
		})
	}
}

func (c *twinConn) ackNow() {
	c.ackTo, c.usedNew = c.used, 0
	c.cond.Broadcast()
}

// discard uses up what nobody will read; the lock is held.
func (c *twinConn) discard() {
	for _, p := range c.ready {
		c.take(p)
	}
	c.ready, c.cur = nil, nil
}

func (c *twinConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.cur) == 0 {
		switch {
		case c.closed:
			return 0, net.ErrClosed
		case len(c.ready) > 0:
			x := c.ready[0]
			c.ready[0] = twinPiece{}
			c.ready = c.ready[1:]
			c.cur = x.b
			c.take(x)
		case c.eof:
			return 0, io.EOF
		case c.over && c.err != nil:
			return 0, c.err
		case c.over:
			return 0, io.ErrUnexpectedEOF // closed there before it was done
		default:
			c.cond.Wait()
		}
	}
	n := copy(p, c.cur)
	c.cur = c.cur[n:]
	return n, nil
}

func (c *twinConn) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n := min(len(p), twinChunk)
		b := append([]byte(nil), p[:n]...)
		c.mu.Lock()
		for c.outSize >= twinWindow && !c.over && !c.finOut {
			c.cond.Wait()
		}
		if c.over || c.finOut {
			err := c.err
			c.mu.Unlock()
			if err == nil {
				err = net.ErrClosed
			}
			return written, err
		}
		c.out = append(c.out, twinPiece{b: b})
		c.outSize += n
		c.cond.Broadcast()
		c.mu.Unlock()
		written += n
		p = p[n:]
	}
	return written, nil
}

func (c *twinConn) CloseWrite() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.finOut && !c.over {
		c.finOut = true
		c.out = append(c.out, twinPiece{fin: true})
		c.cond.Broadcast()
	}
	return nil
}

// Close stops reading and lets what was written arrive in the background.
func (c *twinConn) Close() error {
	_ = c.CloseWrite()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	c.discard()
	c.cond.Broadcast()
	if !c.over {
		if len(c.out) == 0 {
			c.finish(nil)
		} else {
			time.AfterFunc(twinLinger, func() { c.fail(nil) })
		}
	}
	return nil
}

func (c *twinConn) addr(f func(net.Conn) net.Addr) net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	for l := range c.legs {
		return f(l.c)
	}
	return &net.TCPAddr{}
}

func (c *twinConn) LocalAddr() net.Addr              { return c.addr(net.Conn.LocalAddr) }
func (c *twinConn) RemoteAddr() net.Addr             { return c.addr(net.Conn.RemoteAddr) }
func (c *twinConn) SetDeadline(time.Time) error      { return nil }
func (c *twinConn) SetReadDeadline(time.Time) error  { return nil }
func (c *twinConn) SetWriteDeadline(time.Time) error { return nil }

// ---------------------------------------------------------------- server

// twinSession is a connection twin-mode relays may join with further legs.
type twinSession struct {
	c      *twinConn
	ready  chan struct{} // closed once the target answered, or did not
	status byte
}

// twinEP is one leg, as the server's endpoint.
type twinEP struct {
	s *twinSession
	l *twinLeg
	m sync.Mutex
}

func (e *twinEP) run(_ *Server, to net.Conn, from io.Reader) {
	l := e.s.c.attach(to, from)
	if l == nil {
		_, _ = to.Write(append([]byte{twinBye}, make([]byte, twinHeader-1)...))
		_ = closeWrite(to)
		return
	}
	e.m.Lock()
	e.l = l
	e.m.Unlock()
	e.s.c.runLeg(l)
}

func (e *twinEP) close() {
	e.m.Lock()
	l := e.l
	e.m.Unlock()
	if l != nil {
		e.s.c.dropLeg(l, io.EOF)
	}
}

// joinTwin finds the session a leg belongs to, connecting to the target if
// it is the first.
func (s *Server) joinTwin(ctx context.Context, rest string) (endpoint, byte) {
	f := strings.SplitN(rest, ":", 3)
	if len(f) != 3 || len(f[0]) != 32 || (f[1] != "new" && f[1] != "again") || strings.HasPrefix(f[2], twinPrefix) {
		return nil, statusBadTarget
	}
	id, target := f[0], f[2]
	s.mu.Lock()
	t := s.twins[id]
	if t != nil || f[1] == "again" {
		s.mu.Unlock()
		if t == nil {
			return nil, statusBadTarget // over, or the server restarted
		}
		select {
		case <-t.ready:
		case <-ctx.Done():
			return nil, statusUnreachable
		}
		if t.status != statusOK {
			return nil, t.status
		}
		return &twinEP{s: t}, statusOK
	}
	// An ended session is remembered for a while, so a leg that comes late
	// does not open the target a second time.
	t = &twinSession{ready: make(chan struct{})}
	forget := func() {
		time.AfterFunc(twinMemory, func() {
			s.mu.Lock()
			delete(s.twins, id)
			s.mu.Unlock()
		})
	}
	t.c = newTwin(forget)
	if s.twins == nil {
		s.twins = map[string]*twinSession{}
	}
	s.twins[id] = t
	s.mu.Unlock()
	// Not the leg's context: the connection outlives it.
	ep, st := s.endpoint(context.WithoutCancel(ctx), target)
	t.status = st
	close(t.ready)
	if ep == nil {
		t.c.fail(errors.New(statusText(st)))
		return nil, st
	}
	if !s.addTwin(t.c) {
		ep.close()
		return nil, statusUnreachable
	}
	go func() {
		ep.run(s, t.c, t.c)
		ep.close()
		t.c.Close()
		s.dropTwin(t.c)
	}()
	// If no leg gets attached after all, do not wait for ever.
	t.c.mu.Lock()
	if len(t.c.legs) == 0 && !t.c.over && t.c.orphan == nil {
		t.c.orphan = time.AfterFunc(twinOrphan, func() { t.c.fail(io.ErrUnexpectedEOF) })
	}
	t.c.mu.Unlock()
	return &twinEP{s: t}, statusOK
}

// addTwin and dropTwin keep the open connections for Close to end.
func (s *Server) addTwin(c *twinConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return false
	}
	if s.twinConns == nil {
		s.twinConns = map[*twinConn]struct{}{}
	}
	s.twinConns[c] = struct{}{}
	return true
}

func (s *Server) dropTwin(c *twinConn) {
	s.mu.Lock()
	delete(s.twinConns, c)
	s.mu.Unlock()
}

// ---------------------------------------------------------------- relay

// A road that failed is tried again by one connection at a time, this often.
const (
	twinRetryMin = 2 * time.Second
	twinRetryMax = 15 * time.Second
)

// Twin is the twin mode's relay side. Get returns a mode's dialer, or nil
// if it is not set up.
type Twin struct {
	Modes []string
	Get   func(mode string) Dialer
	Log   *slog.Logger

	once  sync.Once
	roads []*twinRoad
	open  atomic.Int64
}

type twinRoad struct {
	mode string
	mu   sync.Mutex
	down bool
	next time.Time // when a down road may be tried again
	wait time.Duration
	err  error
}

// try reports whether a connection may use the road now.
func (r *twinRoad) try() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.down {
		return true
	}
	if time.Now().Before(r.next) {
		return false
	}
	r.next = time.Now().Add(headerTimeout) // this one is the probe
	return true
}

func (r *twinRoad) result(err error, log *slog.Logger) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.err = err
	if err == nil {
		if r.down {
			log.Info("twin: a road is back", "mode", r.mode)
		}
		r.down, r.wait = false, 0
		return
	}
	if !r.down {
		log.Warn("twin: a road is down, going on with the other", "mode", r.mode, "err", err)
	}
	r.down = true
	r.wait = min(twinRetryMax, max(twinRetryMin, r.wait*2))
	r.next = time.Now().Add(r.wait)
}

func (t *Twin) init() {
	t.once.Do(func() {
		for _, m := range t.Modes {
			t.roads = append(t.roads, &twinRoad{mode: m})
		}
	})
}

func (t *Twin) leg(r *twinRoad, target string) (net.Conn, error) {
	d := t.Get(r.mode)
	if d == nil {
		err := errors.New(r.mode + " is not set up here")
		r.result(err, t.Log)
		return nil, err
	}
	c, err := d.Dial(target)
	if err == nil || errors.Is(err, ErrRejected) {
		r.result(nil, t.Log) // refused or not, the road works
	} else {
		r.result(err, t.Log)
	}
	return c, err
}

// Dial opens a connection on both roads and returns once one is there.
func (t *Twin) Dial(target string) (net.Conn, error) {
	t.init()
	var idb [16]byte
	_, _ = rand.Read(idb[:])
	id := hex.EncodeToString(idb[:])
	t.open.Add(1)
	c := newTwin(func() { t.open.Add(-1) })

	type result struct {
		r   *twinRoad
		c   net.Conn
		err error
	}
	first := make([]*twinRoad, 0, len(t.roads))
	later := []*twinRoad{}
	for _, r := range t.roads {
		if r.try() {
			first = append(first, r)
		} else {
			later = append(later, r)
		}
	}
	if len(first) == 0 { // both down: nothing to lose
		first, later = later, nil
	}
	res := make(chan result, len(first))
	for _, r := range first {
		go func() {
			lc, err := t.leg(r, twinPrefix+id+":new:"+target)
			res <- result{r, lc, err}
		}()
	}
	for n := range first {
		x := <-res
		if x.err != nil {
			if errors.Is(x.err, ErrRejected) && strings.Contains(x.err.Error(), `bad target "`+twinPrefix) {
				x.err = errors.New("the server does not know twin mode - update it with `pol update`")
				n = len(first) - 1
			}
			if errors.Is(x.err, ErrRejected) || n == len(first)-1 {
				c.fail(x.err)
				go func() { // whatever the other brings is not needed
					for range len(first) - 1 - n {
						if y := <-res; y.c != nil {
							y.c.Close()
						}
					}
				}()
				return nil, x.err
			}
			later = append(later, x.r)
			continue
		}
		go t.keep(c, x.r, x.c, id)
		for _, r := range later {
			go t.keep(c, r, nil, id)
		}
		go func() {
			for range len(first) - 1 - n {
				y := <-res
				go t.keep(c, y.r, y.c, id)
			}
		}()
		return c, nil
	}
	return nil, errors.New("twin: no mode is set up") // not reached
}

// keep runs one road's leg of a connection, and opens another when it
// breaks, until the connection is over.
func (t *Twin) keep(c *twinConn, r *twinRoad, conn net.Conn, id string) {
	for {
		if conn != nil {
			l := c.attach(conn, conn)
			if l == nil {
				// The connection ended before this leg was up; the server
				// learns it from the goodbye.
				_, _ = conn.Write(append([]byte{twinBye}, make([]byte, twinHeader-1)...))
				conn.Close()
				return
			}
			c.runLeg(l)
			conn = nil
		}
		for {
			if c.waitOver(twinRetryMin) {
				return
			}
			if r.try() {
				break
			}
		}
		lc, err := t.leg(r, twinPrefix+id+":again:-")
		if errors.Is(err, ErrRejected) {
			c.abandon() // the server no longer knows the connection
			return
		}
		conn = lc
	}
}

// waitOver waits d and reports whether the connection is over by then.
func (c *twinConn) waitOver(d time.Duration) bool {
	stop := time.Now().Add(d)
	t := time.AfterFunc(d, func() {
		c.mu.Lock()
		c.cond.Broadcast()
		c.mu.Unlock()
	})
	defer t.Stop()
	c.mu.Lock()
	defer c.mu.Unlock()
	for !c.over && time.Now().Before(stop) {
		c.cond.Wait()
	}
	return c.over
}

// abandon ends the connection if it has no leg left.
func (c *twinConn) abandon() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.legs) == 0 {
		c.finish(io.ErrUnexpectedEOF)
	}
}

// Status sums the two roads up.
func (t *Twin) Status(of func(mode string) ModeStatus) ModeStatus {
	t.init()
	st := ModeStatus{Open: t.open.Load()}
	var notes []string
	for _, r := range t.roads {
		s := of(r.mode)
		word := r.mode + " down"
		if s.Up {
			word = r.mode + " up"
			if !st.Up || s.RTTms < st.RTTms {
				st.RTTms = s.RTTms
			}
			st.Up = true
		} else if s.Err != "" {
			st.Err = s.Err
		}
		notes = append(notes, word)
	}
	if st.Up {
		st.Err = ""
	}
	st.Note = strings.Join(notes, ", ")
	return st
}
