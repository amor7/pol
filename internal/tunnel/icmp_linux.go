//go:build linux

package tunnel

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// icmpMark marks the packets pol sends, so the firewall rule below can tell
// them from the kernel's.
const icmpMark = 0x706f6c

// icmpIdle is how long a relay may be silent before the server forgets it;
// the sessions' keep-alives come far more often.
const icmpIdle = 5 * time.Minute

// ICMPSupported says whether icmp can run here.
func ICMPSupported() error {
	if os.Geteuid() != 0 {
		return errors.New("icmp needs root")
	}
	return nil
}

func openICMP(host string) (*net.IPConn, error) {
	var la *net.IPAddr
	if host != "" {
		la = &net.IPAddr{IP: net.ParseIP(host)}
	}
	c, err := net.ListenIP("ip4:icmp", la)
	if err != nil {
		return nil, err
	}
	_ = c.SetReadBuffer(4 << 20)
	_ = c.SetWriteBuffer(4 << 20)
	return c, nil
}

// icmpWrite sends one message; a full interface queue counts as a lost
// packet, which KCP resends, not as an error that would end the session.
func icmpWrite(c *net.IPConn, b []byte, to net.IP) error {
	_, err := c.WriteToIP(b, &net.IPAddr{IP: to})
	if errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EPERM) {
		return nil
	}
	return err
}

// ---------------------------------------------------------------- server

type icmpPeer struct {
	ip   net.IP
	id   uint16
	seq  atomic.Uint32
	last atomic.Int64
}

type icmpServer struct {
	c       *net.IPConn
	in, out [icmpTagLen]byte
	rule    []string
	mu      sync.Mutex
	peers   map[string]*icmpPeer
	swept   time.Time
	buf     []byte
	once    sync.Once
}

// ListenICMP receives icmp mode's pings on host ("" for every address).
func ListenICMP(host, secret string) (net.PacketConn, error) {
	c, err := openICMP(host)
	if err != nil {
		return nil, err
	}
	s := &icmpServer{c: c, in: icmpTag(secret, "up"), out: icmpTag(secret, "down"), peers: map[string]*icmpPeer{}, buf: make([]byte, 65536)}
	marked := false
	if rc, err := c.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) {
			marked = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, icmpMark) == nil
		})
	}
	// The kernel answers pol's requests too, sending each back whole. The
	// relay ignores those, but they double the upload's traffic: drop them.
	// Pings of ordinary size are left alone. Without iptables the mode
	// still works, at that cost.
	if marked {
		rule := []string{"OUTPUT", "-p", "icmp", "--icmp-type", "echo-reply", "-m", "mark", "!", "--mark", strconv.Itoa(icmpMark), "-m", "length", "--length", "129:65535", "-j", "DROP"}
		if exec.Command("iptables", append([]string{"-t", "raw", "-C"}, rule...)...).Run() != nil &&
			exec.Command("iptables", append([]string{"-t", "raw", "-I"}, rule...)...).Run() == nil {
			s.rule = rule
		}
	}
	return s, nil
}

func icmpKey(ip net.IP, id uint16) string { return ip.String() + "/" + strconv.Itoa(int(id)) }

// peer finds or adds a relay, and now and then forgets silent ones.
func (s *icmpServer) peer(ip net.IP, id uint16) *icmpPeer {
	now := time.Now()
	k := icmpKey(ip, id)
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Sub(s.swept) > time.Minute {
		s.swept = now
		for k, p := range s.peers {
			if now.Sub(time.Unix(p.last.Load(), 0)) > icmpIdle {
				delete(s.peers, k)
			}
		}
	}
	p := s.peers[k]
	if p == nil {
		p = &icmpPeer{ip: append(net.IP(nil), ip...), id: id}
		s.peers[k] = p
	}
	p.last.Store(now.Unix())
	return p
}

// ReadFrom hands KCP the next packet. To KCP a relay is an address with its
// ping's id for a port. It is only called by KCP's one reader.
func (s *icmpServer) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, from, err := s.c.ReadFromIP(s.buf)
		if err != nil {
			return 0, nil, err
		}
		id, seq, data, ok := icmpParse(s.buf[:n], icmpRequest, s.in)
		if !ok || from == nil {
			continue
		}
		ip := from.IP.To4()
		s.peer(ip, id).seq.Store(uint32(seq))
		return copy(b, data), &net.UDPAddr{IP: append(net.IP(nil), ip...), Port: int(id)}, nil
	}
}

func (s *icmpServer) WriteTo(b []byte, to net.Addr) (int, error) {
	a, ok := to.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("icmp: unknown peer")
	}
	s.mu.Lock()
	p := s.peers[icmpKey(a.IP, uint16(a.Port))]
	s.mu.Unlock()
	if p == nil {
		return len(b), nil // gone: as good as lost
	}
	if err := icmpWrite(s.c, icmpEcho(icmpReply, p.id, uint16(p.seq.Load()), s.out, b), p.ip); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (s *icmpServer) Close() error {
	s.once.Do(func() {
		s.c.Close()
		if s.rule != nil {
			_ = exec.Command("iptables", append([]string{"-t", "raw", "-D"}, s.rule...)...).Run()
		}
	})
	return nil
}

func (s *icmpServer) LocalAddr() net.Addr                { return s.c.LocalAddr() }
func (s *icmpServer) SetDeadline(t time.Time) error      { return s.c.SetDeadline(t) }
func (s *icmpServer) SetReadDeadline(t time.Time) error  { return s.c.SetReadDeadline(t) }
func (s *icmpServer) SetWriteDeadline(t time.Time) error { return s.c.SetWriteDeadline(t) }

// ---------------------------------------------------------------- relay

type icmpClient struct {
	*net.IPConn
	in, out [icmpTagLen]byte
	ip      net.IP
	id      uint16
	seq     atomic.Uint32
	addr    *net.UDPAddr // the server, as KCP knows it
	buf     []byte
}

func (c *icmpClient) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, from, err := c.IPConn.ReadFromIP(c.buf)
		if err != nil {
			return 0, nil, err
		}
		id, _, data, ok := icmpParse(c.buf[:n], icmpReply, c.in)
		if !ok || id != c.id || from == nil || !from.IP.Equal(c.ip) {
			continue
		}
		return copy(b, data), c.addr, nil
	}
}

func (c *icmpClient) WriteTo(b []byte, _ net.Addr) (int, error) {
	if err := icmpWrite(c.IPConn, icmpEcho(icmpRequest, c.id, uint16(c.seq.Add(1)), c.out, b), c.ip); err != nil {
		return 0, err
	}
	return len(b), nil
}

// NewICMPClient is the icmp mode's relay side; host is the server.
func NewICMPClient(host, secret string, log *slog.Logger) *KCPClient {
	return newKCPClient("icmp", secret, ProfileICMP, log, func(context.Context) (net.PacketConn, net.Addr, error) {
		if err := ICMPSupported(); err != nil {
			return nil, nil, err
		}
		ra, err := net.ResolveIPAddr("ip4", host)
		if err != nil {
			return nil, nil, err
		}
		conn, err := openICMP("")
		if err != nil {
			return nil, nil, err
		}
		c := &icmpClient{IPConn: conn, in: icmpTag(secret, "down"), out: icmpTag(secret, "up"), ip: ra.IP.To4(), id: uint16(1 + rand.IntN(65535)), buf: make([]byte, 65536)}
		c.addr = &net.UDPAddr{IP: c.ip, Port: int(c.id)}
		return c, c.addr, nil
	})
}
