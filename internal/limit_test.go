package internal_test

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/amor7/pol/internal/config"
)

// timedEcho sends size bytes through the port's echo service and times
// the round trip, on a connection kept for the next call.
func timedEcho(t *testing.T, c net.Conn, size int) time.Duration {
	t.Helper()
	msg := make([]byte, size)
	start := time.Now()
	go func() { _, _ = c.Write(msg) }()
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, size)); err != nil {
		t.Fatalf("echo of %d bytes: %v", size, err)
	}
	return time.Since(start)
}

func TestPortSpeedLimit(t *testing.T) {
	r := newRig(t)
	target := service(t, echo)
	p := freePort(t)
	const limit = 16_000_000 // 2 MB a second each way
	f := config.Forward{Listen: p, Target: target, Mode: config.ModeTLS, Limit: limit}
	r.mgr.Apply([]config.Forward{f})
	r.waitOpen(p)
	c := dial(t, p)
	defer c.Close()

	// 3 MB each way at 2 MB/s: about a second and a half (less the burst).
	d := timedEcho(t, c, 3<<20)
	if d < 1100*time.Millisecond || d > 6*time.Second {
		t.Fatalf("3 MB at 16 Mbit/s took %v", d)
	}
	for _, s := range r.mgr.Status() {
		if s.Listen == p && s.Limit != limit {
			t.Fatalf("status limit %d", s.Limit)
		}
	}

	// Lifting the limit applies to the open connection at once: it is not cut.
	f.Limit = 0
	r.mgr.Apply([]config.Forward{f})
	if d := timedEcho(t, c, 3<<20); d > 1000*time.Millisecond {
		t.Fatalf("3 MB without a limit took %v", d)
	}
}
