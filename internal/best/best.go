// Package best measures every tunnel mode to a server, says which suits
// what, and keeps the results so they can be compared over days.
package best

import (
	"context"
	"errors"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/amor7/pol/internal/config"
	"github.com/amor7/pol/internal/tunnel"
)

const (
	pings   = 6 // after one that opens the mode's connections
	atOnce  = 4 // modes pinged together; pings are too small to disturb each other
	streams = 4 // connections at once in the speed test, as apps open several

	// DownMB and UpMB are what one mode's speed test moves.
	DownMB = 8
	UpMB   = 4

	downFor = 12 * time.Second // a slow mode is judged on what it moved by then
	upFor   = 30 * time.Second
)

// Result is how one mode did.
type Result struct {
	Mode   string  `json:"mode"`
	Ping   float64 `json:"ping,omitempty"`   // ms, the median
	Jitter float64 `json:"jitter,omitempty"` // ms, the mean change from one ping to the next
	Lost   int     `json:"lost,omitempty"`   // pings that failed, of Sent
	Sent   int     `json:"sent,omitempty"`
	Down   float64 `json:"down,omitempty"` // bits a second
	Up     float64 `json:"up,omitempty"`
	Err    string  `json:"err,omitempty"` // why it is out, if it is
}

// OK reports whether the mode went through the whole test.
func (r Result) OK() bool { return r.Err == "" && r.Down > 0 }

// PortCheck is whether the service behind a forwarded port answers.
type PortCheck struct {
	Port   string `json:"port"`
	Target string `json:"target"`
	Err    string `json:"err,omitempty"`
}

// Run is one test of one server.
type Run struct {
	Time    int64       `json:"time"`
	Server  string      `json:"server"` // its certificate's fingerprint: renames and new IPs keep it
	Results []Result    `json:"results"`
	Ports   []PortCheck `json:"ports,omitempty"`
}

// Event is progress: a mode is being measured, or is done.
type Event struct {
	Stage string `json:"stage"` // "ping", "speed" or "done"
	Mode  string `json:"mode,omitempty"`
	N     int    `json:"n,omitempty"`
	Of    int    `json:"of,omitempty"`
	Run   *Run   `json:"run,omitempty"` // with "done"
	Err   string `json:"err,omitempty"`
}

// Test pings every mode, then takes the speed of those that answer, one
// at a time so they do not share the line.
func Test(ctx context.Context, modes []string, get func(string) tunnel.Dialer, progress func(Event)) ([]Result, error) {
	res := make([]Result, len(modes))
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		done int
	)
	slots := make(chan struct{}, atOnce)
	for i, m := range modes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			res[i] = pingMode(ctx, m, get(m))
			mu.Lock()
			defer mu.Unlock()
			done++
			progress(Event{Stage: "ping", Mode: m, N: done, Of: len(modes)})
		}()
	}
	wg.Wait()
	var alive []int
	for i, r := range res {
		if r.Err == "" && r.Mode != config.ModeDNS { // dns is far too slow to measure
			alive = append(alive, i)
		}
	}
	for n, i := range alive {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		progress(Event{Stage: "speed", Mode: res[i].Mode, N: n + 1, Of: len(alive)})
		d := get(res[i].Mode)
		if d == nil {
			res[i].Err = "no longer set up"
			continue
		}
		down, err := speed(ctx, downFor, func(ctx context.Context) (int64, error) {
			n, err := tunnel.SpeedDown(ctx, d, DownMB/streams)
			if ctx.Err() != nil && n > 0 {
				err = nil // out of time: what arrived is the measure
			}
			return n, err
		})
		if err != nil {
			res[i].Err = "download: " + err.Error()
			continue
		}
		up, err := speed(ctx, upFor, func(ctx context.Context) (int64, error) {
			return tunnel.SpeedUp(ctx, d, UpMB/streams)
		})
		if err != nil {
			res[i].Err = "upload: " + err.Error()
			continue
		}
		res[i].Down, res[i].Up = down, up
	}
	return res, ctx.Err()
}

func pingMode(ctx context.Context, mode string, d tunnel.Dialer) Result {
	r := Result{Mode: mode}
	if d == nil {
		r.Err = "not set up"
		return r
	}
	// The first opens the mode's connections and is not counted; a second
	// chance, as one lost packet can fail it.
	_, err := tunnel.RTT(ctx, d)
	if err != nil && ctx.Err() == nil {
		_, err = tunnel.RTT(ctx, d)
	}
	if err != nil {
		r.Err = err.Error()
		return r
	}
	var ms []float64
	for range pings {
		if ctx.Err() != nil {
			break
		}
		r.Sent++
		t, err := tunnel.RTT(ctx, d)
		if err != nil {
			r.Lost++
			if r.Lost > pings/2 {
				break
			}
			continue
		}
		ms = append(ms, float64(t)/1e6)
	}
	if r.Lost > pings/2 || len(ms) == 0 {
		r.Err = "keeps dropping out"
		return r
	}
	for i := 1; i < len(ms); i++ {
		r.Jitter += math.Abs(ms[i]-ms[i-1]) / float64(len(ms)-1)
	}
	r.Ping = max(median(ms), 0.1) // below that is the clock, not the line
	return r
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	v = append([]float64(nil), v...)
	sort.Float64s(v)
	if n := len(v); n%2 == 0 {
		return (v[n/2-1] + v[n/2]) / 2
	}
	return v[len(v)/2]
}

// speed runs f over several streams at once and returns bits a second.
func speed(ctx context.Context, limit time.Duration, f func(context.Context) (int64, error)) (float64, error) {
	tctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		total int64
		first error
	)
	start := time.Now()
	for range streams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, err := f(tctx)
			mu.Lock()
			defer mu.Unlock()
			total += n
			if err != nil && first == nil {
				first = err
			}
		}()
	}
	wg.Wait()
	took := max(time.Since(start), time.Millisecond).Seconds()
	switch {
	case ctx.Err() != nil:
		return 0, ctx.Err()
	case first != nil && tctx.Err() != nil:
		return 0, errors.New("too slow to finish")
	case first != nil:
		return 0, first
	case total == 0:
		return 0, errors.New("nothing got through")
	}
	return float64(total*8) / took, nil
}

// ---------------------------------------------------------------- choosing

// Picks is the mode that suits each use; empty when none does.
type Picks struct {
	Overall, Download, Gaming, Stealth string
}

// heavy modes send about half as much again as the user's own traffic.
func heavy(mode string) bool {
	return mode == config.ModeTwin || mode == config.ModeICMP || mode == config.ModeKCP || mode == config.ModeHop || mode == config.ModeFakeTCP
}

// Score is how good a mode is all round, against the best of each column:
// mostly download, then ping, then upload. Lost pings and heavy traffic
// count against it.
func Score(r Result, all []Result) float64 {
	if !r.OK() {
		return 0
	}
	var down, up float64
	ping := math.Inf(1)
	for _, x := range all {
		if x.OK() {
			down, up, ping = max(down, x.Down), max(up, x.Up), min(ping, x.Ping)
		}
	}
	s := 0.5 * r.Down / down
	if up > 0 {
		s += 0.2 * r.Up / up
	}
	if r.Ping > 0 {
		s += 0.3 * ping / r.Ping
	}
	s *= reliable(r)
	if heavy(r.Mode) {
		s *= 0.7
	}
	return s
}

func reliable(r Result) float64 {
	if r.Sent == 0 {
		return 1
	}
	return 1 - float64(r.Lost)/float64(r.Sent)
}

// Choose picks from one run's results, or from a Summary's.
func Choose(all []Result) Picks {
	top := func(score func(Result) float64) string {
		name, best := "", 0.0
		for _, r := range all {
			if s := score(r); r.OK() && s > best {
				name, best = r.Mode, s
			}
		}
		return name
	}
	return Picks{
		Overall:  top(func(r Result) float64 { return Score(r, all) }),
		Download: top(func(r Result) float64 { return r.Down * reliable(r) }),
		Gaming:   top(func(r Result) float64 { return reliable(r) / (1 + r.Ping + 2*r.Jitter) }),
		Stealth: top(func(r Result) float64 {
			if g := config.InfoOf(r.Mode).Group; g != config.GroupStealth && g != config.GroupShield {
				return 0
			}
			return Score(r, all)
		}),
	}
}

// Sort puts the best all round first and the modes that failed last.
func Sort(rs []Result) {
	scores := map[string]float64{}
	for _, r := range rs {
		scores[r.Mode] = Score(r, rs)
	}
	sort.SliceStable(rs, func(i, j int) bool {
		if a, b := scores[rs[i].Mode], scores[rs[j].Mode]; a != b {
			return a > b
		}
		return rs[i].Err == "" && rs[j].Err != ""
	})
}
