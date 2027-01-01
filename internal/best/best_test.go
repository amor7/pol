package best

import (
	"path/filepath"
	"testing"

	"github.com/amor7/pol/internal/config"
)

func rs() []Result {
	return []Result{
		{Mode: config.ModeTLS, Ping: 120, Jitter: 2, Sent: 6, Down: 80e6, Up: 40e6},
		{Mode: config.ModeSplit, Ping: 125, Jitter: 3, Sent: 6, Down: 100e6, Up: 50e6},
		{Mode: config.ModeQUIC, Ping: 90, Jitter: 1, Sent: 6, Down: 30e6, Up: 20e6},
		{Mode: config.ModeObfs, Ping: 122, Jitter: 2, Sent: 6, Down: 60e6, Up: 30e6},
		{Mode: config.ModeHop, Err: "timeout"},
		{Mode: config.ModeDNS, Ping: 300, Sent: 6},
	}
}

func TestChoose(t *testing.T) {
	got := Choose(rs())
	want := Picks{Overall: config.ModeSplit, Download: config.ModeSplit, Gaming: config.ModeQUIC, Stealth: config.ModeObfs}
	if got != want {
		t.Fatalf("picked %+v, want %+v", got, want)
	}
	if (Choose([]Result{{Mode: "tls", Err: "x"}}) != Picks{}) {
		t.Fatal("picked a mode that does not work")
	}
	s := rs()
	Sort(s)
	if s[0].Mode != config.ModeSplit || s[len(s)-1].Mode != config.ModeHop {
		t.Fatalf("order: %+v", s)
	}
}

func TestHistory(t *testing.T) {
	f := File(filepath.Join(t.TempDir()))
	if runs, err := Load(f); err != nil || runs != nil {
		t.Fatalf("nothing saved: %v %v", runs, err)
	}
	const day = 24 * 3600
	now := int64(1_800_000_000)
	bad := rs()
	bad[1] = Result{Mode: config.ModeSplit, Err: "blocked"} // split fails at night
	bad[0].Down = 20e6
	for _, r := range []Run{
		{Time: now - 20*day, Server: "a", Results: rs()}, // too old by the end
		{Time: now - 3600, Server: "b", Results: rs()},
		{Time: now - 1800, Server: "a", Results: rs()},
		{Time: now, Server: "a", Results: bad},
	} {
		if err := Append(f, r); err != nil {
			t.Fatal(err)
		}
	}
	runs, err := Load(f)
	if err != nil || len(runs) != 3 {
		t.Fatalf("kept %d runs, %v", len(runs), err)
	}
	if got := Last(runs, "a").Unix(); got != now {
		t.Fatalf("last %d", got)
	}
	by := map[string]Long{}
	for _, l := range Summary(Of(runs, "a")) {
		by[l.Mode] = l
	}
	if l := by[config.ModeTLS]; l.Down != 50e6 || l.Slowest != 20e6 || l.SlowestAt != now || l.Lost != 0 {
		t.Fatalf("tls: %+v", l)
	}
	if l := by[config.ModeSplit]; l.Sent != 2 || l.Lost != 1 || l.Down != 100e6 {
		t.Fatalf("split: %+v", l)
	}
	if by[config.ModeHop].Err == "" {
		t.Fatal("hop never worked and does not say so")
	}
	if _, ok := by[config.ModeDNS]; ok {
		t.Fatal("dns was never measured")
	}
}
