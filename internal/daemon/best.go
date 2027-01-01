package daemon

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/amor7/pol/internal/best"
	"github.com/amor7/pol/internal/config"
	"github.com/amor7/pol/internal/tunnel"
)

// tester runs `pol best`, by hand and on its schedule, one at a time: two
// at once would share the line and both read low.
type tester struct {
	file string
	log  *slog.Logger
	now  func() (*config.Relay, *fleet) // the configuration in use
	busy sync.Mutex
	// tried is when the schedule last tested each server, in case the
	// results could not be saved: it must not test again every minute.
	tried map[string]time.Time // under busy
}

var errBusy = errors.New("a test is already running - try again in a few minutes")

func (t *tester) manual(ctx context.Context, server string, progress func(best.Event)) (*best.Run, error) {
	if !t.busy.TryLock() {
		return nil, errBusy
	}
	defer t.busy.Unlock()
	return t.test(ctx, server, progress)
}

// test measures one server and saves the results.
func (t *tester) test(ctx context.Context, server string, progress func(best.Event)) (*best.Run, error) {
	r, fl := t.now()
	u := r.Lookup(server)
	if u == nil {
		return nil, errors.New("there is no server named " + server)
	}
	tun := fl.get(u.NameOf())
	if tun == nil {
		return nil, errors.New("there is no server named " + server)
	}
	get := func(m string) tunnel.Dialer {
		if d := tun.get(m); d != nil {
			return d
		}
		return nil // not a nil relay.Dialer inside an interface
	}
	var modes []string
	for _, m := range config.Modes {
		if m != config.ModeAuto && m != config.ModeDirect && get(m) != nil {
			modes = append(modes, m)
		}
	}
	res, err := best.Test(ctx, modes, get, progress)
	if err != nil {
		return nil, err
	}
	run := &best.Run{Time: time.Now().Unix(), Server: u.Fingerprint, Results: res}
	if via := best.Choose(res).Overall; via != "" {
		run.Ports = checkPorts(r.PortsOf(u.NameOf()), get(via))
	}
	if err := best.Append(t.file, *run); err != nil {
		t.log.Warn("could not save the test results", "err", err)
	}
	return run, nil
}

// checkPorts asks, through a mode known to work, whether the services
// behind the TCP ports answer: a fast tunnel to nothing helps no one.
func checkPorts(ports []config.Forward, d tunnel.Dialer) []best.PortCheck {
	out := []best.PortCheck{}
	if d == nil {
		return out
	}
	for _, f := range ports {
		if f.UDP() {
			continue // UDP has no connection to check
		}
		if len(out) == 50 {
			break
		}
		p := best.PortCheck{Port: f.Key(), Target: f.Target}
		if c, err := d.Dial(f.Target); err != nil {
			p.Err = err.Error()
		} else {
			c.Close()
		}
		out = append(out, p)
	}
	return out
}

// schedule tests every server each BestEvery hours. What was tested when
// is read from the saved results, so restarts do not start it over.
func (t *tester) schedule(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			t.due(ctx)
		}
	}
}

func (t *tester) due(ctx context.Context) {
	r, _ := t.now()
	if r.BestEvery <= 0 || !t.busy.TryLock() {
		return
	}
	defer t.busy.Unlock()
	runs, _ := best.Load(t.file)
	for _, u := range r.Servers() {
		every := time.Duration(r.BestEvery) * time.Hour
		if time.Since(best.Last(runs, u.Fingerprint)) < every || time.Since(t.tried[u.Fingerprint]) < every {
			continue
		}
		if t.tried == nil {
			t.tried = map[string]time.Time{}
		}
		t.tried[u.Fingerprint] = time.Now()
		run, err := t.test(ctx, u.NameOf(), func(best.Event) {})
		if err != nil {
			if ctx.Err() == nil {
				t.log.Warn("scheduled test failed", "to", u.NameOf(), "err", err)
			}
			continue
		}
		t.log.Info("scheduled test done", "to", u.NameOf(), "best", best.Choose(run.Results).Overall)
	}
}
