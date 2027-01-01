package internal_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amor7/pol/internal/config"
	"github.com/amor7/pol/internal/tunnel"
)

// badUDP passes UDP on to addr, each packet delay later, losing this share
// of them both ways.
func badUDP(t *testing.T, addr string, delay time.Duration, loss float64) string {
	t.Helper()
	front := udpListen(t)
	_ = front.(*net.UDPConn).SetReadBuffer(8 << 20)
	ra, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	type pkt struct {
		at time.Time
		b  []byte
	}
	// line sends packets out one after another, each delay after it came.
	line := func(send func([]byte)) chan<- pkt {
		q := make(chan pkt, 1<<16)
		go func() {
			for p := range q {
				time.Sleep(time.Until(p.at))
				send(p.b)
			}
		}()
		return q
	}
	pass := func(q chan<- pkt, b []byte) {
		if mrand.Float64() < loss {
			return
		}
		select {
		case q <- pkt{time.Now().Add(delay), append([]byte(nil), b...)}:
		default:
		}
	}
	var mu sync.Mutex
	up := map[string]chan<- pkt{}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			mu.Lock()
			q := up[from.String()]
			if q == nil {
				back, err := net.DialUDP("udp", nil, ra)
				if err != nil {
					mu.Unlock()
					continue
				}
				_ = back.SetReadBuffer(8 << 20)
				t.Cleanup(func() { back.Close() })
				q = line(func(b []byte) { _, _ = back.Write(b) })
				up[from.String()] = q
				down := line(func(b []byte) { _, _ = front.WriteTo(b, from) })
				go func() {
					buf := make([]byte, 65536)
					for {
						n, err := back.Read(buf)
						if err != nil {
							if errors.Is(err, net.ErrClosed) {
								return
							}
							continue
						}
						pass(down, buf[:n])
					}
				}()
			}
			mu.Unlock()
			pass(q, buf[:n])
		}
	}()
	return front.LocalAddr().String()
}

// On a line that loses packets, turbo keeps the speed it was set to; quic,
// which slows down for every loss, is far behind.
func TestTurboOnALossyLine(t *testing.T) {
	r := newRig(t)
	addr := badUDP(t, r.addr, 40*time.Millisecond, 0.08)
	const set = 40 // Mbit/s
	measure := func(q *tunnel.QUICClient) float64 {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		if _, err := tunnel.RTT(ctx, q); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		n, err := tunnel.SpeedDown(ctx, q, 15)
		if err != nil && ctx.Err() == nil {
			t.Fatal(err)
		}
		return float64(n*8) / 1e6 / time.Since(start).Seconds()
	}
	turbo := measure(tunnel.NewTurboClient(addr, r.fp, secret, "example.com", set, set, quiet))
	quic := measure(tunnel.NewQUICClient(addr, r.fp, secret, "example.com", quiet))
	t.Logf("8%% loss, 80 ms: turbo %.1f Mbit/s (set to %d), quic %.1f", turbo, set, quic)
	// On a busy machine timers run late and the pace with them; idle, it
	// reaches 35 of the 40.
	if turbo < set*0.2 || turbo > set*1.3 {
		t.Errorf("turbo ran at %.1f Mbit/s, set to %d", turbo, set)
	}
	if turbo < 4*quic {
		t.Errorf("turbo (%.1f) is hardly better than quic (%.1f)", turbo, quic)
	}
}

// cuttable is a mode whose connections can all be cut, and which then does
// not come back until it is mended. stuck makes them hang instead.
type cuttable struct {
	tunnel.Dialer
	mu    sync.Mutex
	cut   bool
	conns []*cutConn
	dials atomic.Int64
}

type cutConn struct {
	net.Conn
	stuck atomic.Bool
}

func (c *cutConn) CloseWrite() error { return c.Conn.(interface{ CloseWrite() error }).CloseWrite() }
func (c *cutConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	for c.stuck.Load() && err == nil { // swallowed: nothing arrives any more
		n, err = c.Conn.Read(p)
	}
	return n, err
}

func (d *cuttable) Dial(target string) (net.Conn, error) {
	d.dials.Add(1)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cut {
		return nil, errors.New("cut")
	}
	c, err := d.Dialer.Dial(target)
	if err != nil {
		return nil, err
	}
	cc := &cutConn{Conn: c}
	d.conns = append(d.conns, cc)
	return cc, nil
}

func (d *cuttable) set(cut bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cut = cut
	if cut {
		for _, c := range d.conns {
			c.Close()
		}
		d.conns = nil
	}
}

func (d *cuttable) open() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.conns)
}

func twinRig(t *testing.T) (*rig, *tunnel.Twin, *cuttable, *cuttable) {
	r := newRig(t)
	a := &cuttable{Dialer: r.dialers[config.ModeTLS]}
	b := &cuttable{Dialer: r.dialers[config.ModeQUIC]}
	tw := &tunnel.Twin{Modes: []string{"a", "b"}, Log: quiet, Get: func(m string) tunnel.Dialer {
		if m == "a" {
			return a
		}
		return b
	}}
	return r, tw, a, b
}

func waitFor(t *testing.T, what string, d time.Duration, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(d); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("waited %v for %s", d, what)
		}
	}
}

// A twin connection lives through its roads being cut one after the other,
// without losing, repeating or reordering a byte, and the target sees one
// connection throughout.
func TestTwinOutlivesEachRoad(t *testing.T) {
	_, tw, a, b := twinRig(t)
	var targets atomic.Int64
	target := service(t, func(c net.Conn) { targets.Add(1); echo(c) })
	c, err := tw.Dial(target)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const size = 24 << 20
	sent := make([]byte, size)
	_, _ = rand.Read(sent)
	var at atomic.Int64
	go func() {
		for off := 0; off < size; off += 32 << 10 {
			if _, err := c.Write(sent[off : off+32<<10]); err != nil {
				return
			}
			at.Store(int64(off))
			time.Sleep(3 * time.Millisecond)
		}
		_ = c.(interface{ CloseWrite() error }).CloseWrite()
	}()
	got := make(chan []byte, 1)
	go func() {
		b, err := io.ReadAll(c)
		if err != nil {
			t.Errorf("reading: %v", err)
		}
		got <- b
	}()
	waitFor(t, "data", 10*time.Second, func() bool { return at.Load() > 2<<20 && a.open() == 1 && b.open() == 1 })
	a.set(true)
	mark := at.Load()
	waitFor(t, "data over b alone", 10*time.Second, func() bool { return at.Load() > mark+4<<20 })
	a.set(false)
	waitFor(t, "a to come back", 10*time.Second, func() bool { return a.open() == 1 })
	b.set(true)
	select {
	case x := <-got:
		if !bytes.Equal(x, sent) {
			t.Fatalf("got %d bytes, not what was sent", len(x))
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the data did not come through")
	}
	if n := targets.Load(); n != 1 {
		t.Fatalf("the target saw %d connections", n)
	}
}

// With one road blocked from the start twin works over the other, does not
// try the blocked one with every connection, and a refused target is
// refused at once.
func TestTwinWithOneRoad(t *testing.T) {
	_, tw, _, b := twinRig(t)
	b.set(true)
	target := service(t, echo)
	for range 30 {
		c, err := tw.Dial(target)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, c, 50_000)
		c.Close()
	}
	if n := b.dials.Load(); n > 5 {
		t.Errorf("the blocked road was tried %d times for 30 connections", n)
	}
	start := time.Now()
	if _, err := tw.Dial("127.0.0.1:1"); !errors.Is(err, tunnel.ErrRejected) {
		t.Errorf("a dead target: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("a dead target took %v", d)
	}
	waitFor(t, "connections to end", 10*time.Second, func() bool {
		return tw.Status(func(string) tunnel.ModeStatus { return tunnel.ModeStatus{} }).Open == 0
	})
}

// A user who leaves in the middle of a download ends it at the target too.
func TestTwinCloseStopsTheTarget(t *testing.T) {
	_, tw, _, _ := twinRig(t)
	ended := make(chan struct{})
	target := service(t, func(c net.Conn) {
		defer close(ended)
		b := make([]byte, 32<<10)
		for {
			if _, err := c.Write(b); err != nil {
				return
			}
		}
	})
	c, err := tw.Dial(target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(io.Discard, c, 20<<20); err != nil {
		t.Fatal(err)
	}
	c.Close()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the target was still being read from")
	}
}

// A road that swallows everything without an error does not hold the
// connection up.
func TestTwinSilentRoad(t *testing.T) {
	_, tw, a, b := twinRig(t)
	c, err := tw.Dial(service(t, echo))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	waitFor(t, "both roads", 5*time.Second, func() bool { return a.open() == 1 && b.open() == 1 })
	roundTrip(t, c, 100_000)
	a.mu.Lock()
	a.conns[0].stuck.Store(true)
	a.mu.Unlock()
	start := time.Now()
	roundTrip(t, c, 4<<20)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v with one road silent", d)
	}
}

func TestTwinSpecs(t *testing.T) {
	for spec, ok := range map[string]bool{"twin": true, "twin:tls,kcp": true, "twin:tls": false, "twin:tls,tls": false, "twin:tls,auto": false, "twin:a,b": false, "twin:tls,twin": false, "twin:tls,quic,kcp": false, "twin:": false, "auto:twin": false} {
		if config.ValidMode(spec) != ok {
			t.Errorf("ValidMode(%q) = %v", spec, !ok)
		}
	}
}
