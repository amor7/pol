package internal_test

import (
	"context"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/amor7/pol/internal/best"
	"github.com/amor7/pol/internal/config"
	"github.com/amor7/pol/internal/tunnel"
)

// Every mode can be measured, and one that is blocked is only marked so.
func TestBestMeasuresEveryMode(t *testing.T) {
	r := newRig(t)
	get := func(m string) tunnel.Dialer {
		if m == "blocked" {
			return failing{}
		}
		if d, ok := r.dialers[m]; ok {
			return d
		}
		return nil
	}
	modes := []string{"blocked"}
	for m := range r.dialers {
		if m != config.ModeAuto && m != config.ModeDirect {
			modes = append(modes, m)
		}
	}
	events := 0
	res, err := best.Test(context.Background(), modes, get, func(best.Event) { events++ })
	if err != nil {
		t.Fatal(err)
	}
	if events < len(modes) {
		t.Errorf("only %d progress events", events)
	}
	for _, x := range res {
		t.Logf("%-11s ping %.1f ms, jitter %.1f, %d/%d lost, %.0f down, %.0f up %s", x.Mode, x.Ping, x.Jitter, x.Lost, x.Sent, x.Down/1e6, x.Up/1e6, x.Err)
		switch {
		case x.Mode == "blocked":
			if x.Err == "" {
				t.Error("the blocked mode passed")
			}
		case x.Err != "" || x.Ping <= 0:
			t.Errorf("%s: %+v", x.Mode, x)
		case x.Mode != config.ModeDNS && !x.OK():
			t.Errorf("%s has no speed: %+v", x.Mode, x)
		}
	}
}

// slowLine passes TCP on to addr, holding every byte back for delay each
// way, as distance does.
func slowLine(t *testing.T, addr string, delay time.Duration) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	type chunk struct {
		at time.Time
		b  []byte
	}
	pass := func(to, from net.Conn) {
		q := make(chan chunk, 4096)
		go func() {
			defer close(q)
			for {
				b := make([]byte, 32<<10)
				n, err := from.Read(b)
				if n > 0 {
					q <- chunk{time.Now().Add(delay), b[:n]}
				}
				if err != nil {
					return
				}
			}
		}()
		for c := range q {
			time.Sleep(time.Until(c.at))
			if _, err := to.Write(c.b); err != nil {
				break
			}
		}
		_ = to.(*net.TCPConn).CloseWrite() // the other way may still be busy
		for range q {
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", addr)
			if err != nil {
				c.Close()
				continue
			}
			go pass(up, c)
			go pass(c, up)
		}
	}()
	return l.Addr().String()
}

// The ping is one round trip in every mode, whatever its handshake costs:
// otherwise the modes could not be compared.
func TestPingIsOneRoundTrip(t *testing.T) {
	r := newRig(t)
	const rtt = 300.0 // long enough that a busy machine does not look like a second trip
	addr := slowLine(t, r.addr, rtt/2*time.Millisecond)
	mux := tunnel.NewClient(addr, r.fp, secret, "example.com", 1, quiet)
	t.Cleanup(mux.Close)
	wc := tunnel.WSConfig{Server: addr, Fingerprint: r.fp, SNI: "example.com"}
	tls := tunnel.NewRawClient(addr, r.fp, secret, "example.com", 2, quiet)
	xh := tunnel.NewXHTTPClient(wc, secret, 1, quiet)
	for name, d := range map[string]tunnel.Dialer{
		config.ModeTLS:       tls,
		config.ModeSplit:     tunnel.NewSplitClient(tls, secret, 4),
		config.ModeShield:    tunnel.Shield{L: tls},
		config.ModeMux:       mux,
		config.ModeObfs:      tunnel.NewObfsClient(addr, secret, 1, quiet),
		config.ModeWS:        tunnel.NewWSClient(wc, secret, 1, quiet),
		config.ModeXHTTP:     xh,
		config.ModeShieldCDN: tunnel.Shield{L: xh},
		config.ModeCamo:      tunnel.NewCamoClient(addr, "camo.test", secret, 1, quiet),
		config.ModeSSH:       tunnel.NewSSHClient(addr, r.fp, secret, "example.com", quiet),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got []float64
			for range 5 {
				d, err := tunnel.RTT(context.Background(), d)
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, float64(d)/1e6)
			}
			t.Logf("%.0f", got)
			// The quickest: a busy machine only ever adds to it.
			if m := slices.Min(got); m < rtt*0.9 || m > rtt*1.7 {
				t.Errorf("%.0f ms measured on a %v ms line", got, rtt)
			}
		})
	}
}
