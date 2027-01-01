package daemon

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amor7/pol/internal/best"
	"github.com/amor7/pol/internal/config"
)

// The schedule tests each server once, saves it, and leaves it alone
// until the next time; the services behind the ports are checked too.
func TestScheduledBest(t *testing.T) {
	_, ua := abroad(t, "secret-a")
	_, ub := abroad(t, "secret-b")
	ub.Name = "b"
	dir := t.TempDir()
	dead := "127.0.0.1:1"
	r := &config.Relay{Upstream: ua, More: []config.Upstream{ub}, BestEvery: 6, Ports: []config.Forward{
		{Listen: 1001, Target: echoService(t), Mode: config.ModeTLS},
		{Listen: 1002, Target: dead, Mode: config.ModeTLS},
	}}
	// Only the TCP modes are served here; the rest must fail fast enough.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fl := startFleet(ctx, r, dir, quiet)
	defer fl.stop()
	for _, tun := range fl.by {
		for _, m := range []string{config.ModeQUIC, config.ModeTurbo, config.ModeTwin, config.ModeICMP, config.ModeKCP, config.ModeHop, config.ModeFakeTCP, config.ModeCamo, config.ModeWS, config.ModeXHTTP, config.ModeShieldCDN} {
			delete(tun.modes, m)
		}
	}
	ts := &tester{file: best.File(dir), log: quiet, now: func() (*config.Relay, *fleet) { return r, fl }}
	ts.due(ctx)
	ts.due(ctx) // not due again yet
	runs, err := best.Load(filepath.Join(dir, "best.json"))
	if err != nil || len(runs) != 2 {
		t.Fatalf("%d runs saved, %v; want one for each server", len(runs), err)
	}
	if runs[0].Server != ua.Fingerprint || runs[1].Server != ub.Fingerprint {
		t.Fatal("runs saved for the wrong servers")
	}
	if best.Choose(runs[0].Results).Overall == "" {
		t.Fatalf("no mode worked: %+v", runs[0].Results)
	}
	p := runs[0].Ports
	if len(p) != 2 || p[0].Err != "" || !strings.Contains(p[1].Err, "nothing answers") {
		t.Fatalf("port checks: %+v", p)
	}
	if time.Since(ts.tried[ub.Fingerprint]) > time.Minute {
		t.Fatal("the schedule forgot it tested b")
	}
	// Off means off; two at once are refused.
	r.BestEvery = 0
	ts.tried = nil
	ts.due(ctx)
	ts.busy.Lock()
	if _, err := ts.manual(ctx, "b", func(best.Event) {}); err != errBusy {
		t.Fatalf("a second test at once: %v", err)
	}
	ts.busy.Unlock()
	if runs, _ := best.Load(ts.file); len(runs) != 2 {
		t.Fatalf("%d runs after turning it off", len(runs))
	}
}
