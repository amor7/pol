package daemon

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/amor7/pol/internal/certs"
	"github.com/amor7/pol/internal/config"
	"github.com/amor7/pol/internal/ctl"
	"github.com/amor7/pol/internal/tunnel"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// abroad starts a tunnel server and returns how the relay reaches it.
func abroad(t *testing.T, secret string) (*tunnel.Server, config.Upstream) {
	t.Helper()
	cert, err := certs.Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &tunnel.Server{Secret: secret, Log: quiet, Camo: tunnel.DefaultCamo}
	go s.Serve(l, cert)
	t.Cleanup(func() { s.Close() })
	return s, config.Upstream{Server: l.Addr().String(), Fingerprint: certs.Fingerprint(cert), Secret: secret, Conns: 1}
}

func echoService(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return l.Addr().String()
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// through connects to a relay port, echoes a message and reports which
// server carried it by the servers' stream counts.
func through(t *testing.T, port int, a, b *tunnel.Server) string {
	t.Helper()
	ta, tb := a.Stats().Total, b.Stats().Total
	deadline := time.Now().Add(15 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 2*time.Second)
		if err == nil {
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			msg := []byte("hello " + strconv.Itoa(port))
			_, _ = c.Write(msg)
			got := make([]byte, len(msg))
			_, err = io.ReadFull(c, got)
			c.Close()
			if err == nil && string(got) == string(msg) {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("port %d never echoed: %v", port, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	switch {
	case a.Stats().Total > ta && b.Stats().Total == tb:
		return "a"
	case b.Stats().Total > tb && a.Stats().Total == ta:
		return "b"
	}
	return "both?"
}

func TestRelayWithTwoServers(t *testing.T) {
	sock, err := os.MkdirTemp("", "pol")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sock) })
	t.Setenv("POL_SOCK", filepath.Join(sock, "s"))

	sa, ua := abroad(t, "secret-a")
	sb, ub := abroad(t, "secret-b")
	ua.Name, ub.Name = "", "b" // the first one keeps the 1.5 layout: no name
	svc := echoService(t)
	p1, p2 := freePort(t), freePort(t)

	path := filepath.Join(t.TempDir(), "config.json")
	cfg := config.New(path)
	cfg.Role = config.RoleRelay
	cfg.Relay = &config.Relay{Upstream: ua, More: []config.Upstream{ub}, Ports: []config.Forward{
		{Listen: p1, Target: svc, Mode: config.ModeTLS},
		{Listen: p2, Target: svc, Mode: config.ModeMux, Server: "b"},
	}}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runRelay(ctx, cfg, quiet) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("relay did not stop")
		}
	})

	if got := through(t, p1, sa, sb); got != "a" {
		t.Fatalf("port without --server went through %s, want the first server", got)
	}
	if got := through(t, p2, sa, sb); got != "b" {
		t.Fatalf("port on b went through %s", got)
	}

	// The status has both servers.
	var st *ctl.Status
	for range 50 {
		if st, err = ctl.Get(); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Servers) != 2 || st.Servers[0].Name != config.MainName || st.Servers[1].Name != "b" || st.Servers[1].Target != ub.Server {
		t.Fatalf("status servers: %+v", st.Servers)
	}
	for _, p := range st.Ports {
		if p.Listen == p2 && (p.Server != "b" || p.Mode != config.ModeMux) {
			t.Fatalf("status of the port on b: %+v", p)
		}
	}

	// Moving the ports across and reloading switches them at once.
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	c.Relay.Ports[0].Server, c.Relay.Ports[1].Server = "b", ""
	if c.Relay.Ports[0].Listen != p1 {
		c.Relay.Ports[0].Server, c.Relay.Ports[1].Server = "", "b"
	}
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := through(t, p1, sa, sb); got != "b" {
		t.Fatalf("after the move p1 went through %s", got)
	}
	if got := through(t, p2, sa, sb); got != "a" {
		t.Fatalf("after the move p2 went through %s", got)
	}

	// A port naming a server that is not there says so instead of
	// silently using another.
	c.Relay.Ports[0].Server = "nowhere"
	if c.Relay.Ports[0].Listen != p1 {
		c.Relay.Ports[0].Server, c.Relay.Ports[1].Server = "", "nowhere"
	}
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.Reload(); err != nil {
		t.Fatal(err)
	}
	if st, err = ctl.Get(); err != nil {
		t.Fatal(err)
	}
	for _, p := range st.Ports {
		if p.Listen == p1 && !strings.Contains(p.Err, "no server named nowhere") {
			t.Fatalf("status of a port on an unknown server: %+v", p)
		}
	}
	cc, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(p1), 2*time.Second)
	if err == nil {
		_ = cc.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = cc.Write([]byte("x"))
		if n, _ := cc.Read(make([]byte, 1)); n > 0 {
			t.Fatal("a port on an unknown server was carried")
		}
		cc.Close()
	}

	// Removing server b: its tunnels stop; the first keeps working.
	c.Relay.More = nil
	c.Relay.Ports = c.Relay.Ports[:0]
	c.Relay.Ports = append(c.Relay.Ports, config.Forward{Listen: p2, Target: svc, Mode: config.ModeTLS})
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := through(t, p2, sa, sb); got != "a" {
		t.Fatalf("after removing b, p2 went through %s", got)
	}
	if st, err = ctl.Get(); err != nil || len(st.Servers) != 1 {
		t.Fatalf("status after removing b: %+v %v", st, err)
	}
}
