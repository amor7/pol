package best

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const (
	keepFor  = 14 * 24 * time.Hour
	keepRuns = 400
)

// File is where the results are kept, beside the configuration.
func File(dir string) string { return filepath.Join(dir, "best.json") }

// Load reads the saved runs, oldest first; none saved is no error.
func Load(file string) ([]Run, error) {
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var runs []Run
	err = json.Unmarshal(b, &runs)
	return runs, err
}

// Append saves one more run and drops those too old to matter. A file
// that cannot be read is started afresh: it is only measurements.
func Append(file string, r Run) error {
	old, _ := Load(file)
	var runs []Run
	for _, x := range old {
		if r.Time-x.Time < int64(keepFor.Seconds()) {
			runs = append(runs, x)
		}
	}
	runs = append(runs, r)
	if len(runs) > keepRuns {
		runs = runs[len(runs)-keepRuns:]
	}
	b, err := json.Marshal(runs)
	if err != nil {
		return err
	}
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

// Of is the runs of one server.
func Of(runs []Run, server string) []Run {
	var out []Run
	for _, r := range runs {
		if r.Server == server {
			out = append(out, r)
		}
	}
	return out
}

// Long is one mode over many runs. Its Result holds the averages, with
// Sent the runs it was in and Lost those it failed.
type Long struct {
	Result
	Slowest   float64 // the lowest download
	SlowestAt int64
}

// Summary is every mode over the runs, best first.
func Summary(runs []Run) []Long {
	by := map[string]*Long{}
	pings := map[string][]float64{}
	var order []string
	for _, run := range runs {
		for _, r := range run.Results {
			if r.Err == "" && r.Down == 0 {
				continue // only pinged (dns): nothing to compare
			}
			l := by[r.Mode]
			if l == nil {
				l = &Long{Result: Result{Mode: r.Mode}}
				by[r.Mode] = l
				order = append(order, r.Mode)
			}
			l.Sent++
			if !r.OK() {
				l.Lost++
				continue
			}
			l.Down += r.Down
			l.Up += r.Up
			l.Jitter += r.Jitter
			pings[r.Mode] = append(pings[r.Mode], r.Ping)
			if l.SlowestAt == 0 || r.Down < l.Slowest {
				l.Slowest, l.SlowestAt = r.Down, run.Time
			}
		}
	}
	rs := make([]Result, 0, len(order))
	for _, m := range order {
		l := by[m]
		if n := float64(l.Sent - l.Lost); n > 0 {
			l.Down, l.Up, l.Jitter = l.Down/n, l.Up/n, l.Jitter/n
			l.Ping = median(pings[m])
		} else {
			l.Err = "never worked"
		}
		rs = append(rs, l.Result)
	}
	Sort(rs)
	out := make([]Long, len(rs))
	for i, r := range rs {
		out[i] = *by[r.Mode]
	}
	return out
}

// Results is the averages alone, for Choose.
func Results(ls []Long) []Result {
	out := make([]Result, len(ls))
	for i, l := range ls {
		out[i] = l.Result
	}
	return out
}

// Last is when a server was last tested; the zero time if never.
func Last(runs []Run, server string) time.Time {
	rs := Of(runs, server)
	if len(rs) == 0 {
		return time.Time{}
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].Time < rs[j].Time })
	return time.Unix(rs[len(rs)-1].Time, 0)
}
