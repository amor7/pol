package cli

import (
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/amor7/pol/internal/best"
	"github.com/amor7/pol/internal/config"
	"github.com/amor7/pol/internal/ctl"
)

// cmdBest tests every tunnel mode, says which suits what and offers to
// switch ports to it: pol best [--server N] | --history | --every 6h|off
func cmdBest(path string, a []string) error {
	cfg, err := loadRelay(path)
	if err != nil {
		return err
	}
	r := cfg.Relay
	o := parseOpts(a)
	if v, given := o.flags["every"]; given {
		return bestEvery(cfg, v)
	}
	if _, given := o.flags["server"]; !given && isTerminal() {
		name, ok := askServer(r, "Test the modes to which server?")
		if !ok {
			return nil
		}
		o.flags["server"] = name
	}
	u, err := serverFlag(r, o)
	if err != nil {
		return err
	}
	if _, given := o.flags["history"]; given {
		return bestHistory(path, r, u)
	}
	if err := requireRoot(); err != nil {
		return err
	}

	fmt.Println()
	info("testing every mode to %s: ping first, then the speed of those that answer", bold(u.NameOf()))
	info("it takes a few minutes and up to %d MB; your users stay connected", testMB(u))
	fmt.Println()
	run, err := ctl.Best(u.NameOf(), func(e best.Event) {
		line := fmt.Sprintf("speed  %d/%d  %s", e.N, e.Of, e.Mode)
		if e.Stage == "ping" {
			line = fmt.Sprintf("ping   %d/%d", e.N, e.Of)
		}
		if color {
			fmt.Print("\r\033[K   " + dim(line))
		} else if e.Stage == "speed" {
			fmt.Println("   " + line)
		}
	})
	if color {
		fmt.Print("\r\033[K")
	}
	if err != nil {
		return err
	}
	res := run.Results
	best.Sort(res)
	fmt.Println(bestTable(res))
	picks := best.Choose(res)
	if picks.Overall == "" {
		fmt.Println()
		return fmt.Errorf("no mode gets through to %s - is the server up, and its tunnel port open?", u.NameOf())
	}
	showPicks(picks)
	for _, p := range run.Ports {
		if p.Err != "" {
			warnf("port %s: the tunnel is fine but %s does not answer on the server - is the service (x-ui ...) running there?", p.Port, p.Target)
		}
	}
	if r.BestEvery == 0 {
		info("filtering changes through the day: %s repeats this by itself, %s compares", bold("pol best --every 6h"), bold("pol best --history"))
	}
	return bestApply(path, r, u, picks.Overall)
}

// testMB is the most one test of a server moves.
func testMB(u *config.Upstream) int {
	n := 0
	for _, m := range measurable(u) {
		if m != config.ModeDNS {
			n++
		}
	}
	return n * (best.DownMB + best.UpMB)
}

func bestTable(rs []best.Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "   %s", dim(fmt.Sprintf("%-11s %8s %9s %14s %14s   %s", "MODE", "PING", "JITTER", "DOWNLOAD", "UPLOAD", "EXTRA TRAFFIC")))
	for _, r := range rs {
		b.WriteString("\n")
		switch {
		case r.Err != "":
			fmt.Fprintf(&b, "   %-11s %s", r.Mode, red("does not work")+dim("  "+shorten(r.Err, 50)))
			if n := config.InfoOf(r.Mode).Needs; n != "" {
				b.WriteString(dim("  (needs " + n + ")"))
			}
		case r.Down == 0:
			fmt.Fprintf(&b, "   %-11s %5.0f ms %6.1f ms   %s", r.Mode, r.Ping, r.Jitter, dim("for emergencies: speed not measured"))
		default:
			fmt.Fprintf(&b, "   %-11s %5.0f ms %6.1f ms %14s %14s   %s", r.Mode, r.Ping, r.Jitter, mbit(r.Down), mbit(r.Up), dim(config.InfoOf(r.Mode).Overhead))
			if r.Lost > 0 {
				b.WriteString(yellow(fmt.Sprintf("  %d of %d pings lost", r.Lost, r.Sent)))
			}
		}
	}
	return b.String()
}

func showPicks(p best.Picks) {
	fmt.Println()
	for _, row := range [][2]string{
		{"best all round", p.Overall},
		{"downloads", p.Download},
		{"games and calls", p.Gaming},
		{"hard to filter", p.Stealth},
	} {
		if row[1] != "" {
			okf("%-16s %s", row[0], bold(row[1]))
		}
	}
	fmt.Println()
}

// bestApply offers to put the server's ports on a mode.
func bestApply(path string, r *config.Relay, u *config.Upstream, mode string) error {
	ports := r.PortsOf(u.NameOf())
	if len(ports) == 0 || !isTerminal() {
		info("put a port on a mode with `pol mode <port> %s`", mode)
		return nil
	}
	fmt.Println()
	var keys []string
	for _, f := range ports {
		keys = append(keys, f.Key())
		info("%-10s is on %s", f.Key(), f.ModeOf())
	}
	if len(keys) == 1 {
		if ports[0].ModeOf() == mode {
			okf("%s is already on the best one", keys[0])
			return nil
		}
		if !confirm(fmt.Sprintf("Put %s on %s now?", keys[0], mode), false) {
			return nil
		}
		return cmdMode(path, []string{keys[0], mode})
	}
	spec := strings.TrimSpace(ask("Ports to switch (e.g. 2045, or all; empty changes nothing):", ""))
	if spec == "" {
		return nil
	}
	if spec != "all" {
		keys = strings.FieldsFunc(spec, func(c rune) bool { return c == ' ' || c == ',' })
	}
	mode = ask("To which mode?", mode)
	return cmdMode(path, append(keys, mode))
}

// ---------------------------------------------------------------- every

func bestEvery(cfg *config.Config, v string) error {
	r := cfg.Relay
	mb := 0
	for _, u := range r.Servers() {
		mb += testMB(u)
	}
	if v == "" {
		if r.BestEvery == 0 {
			info("the test does not repeat by itself. Every 6 hours: %s", bold("pol best --every 6h"))
			return nil
		}
		info("every server is tested each %d hours, up to %d MB a day; `pol best --every off` stops it", r.BestEvery, mb*24/r.BestEvery)
		return nil
	}
	hours, err := parseHours(v)
	if err != nil {
		return err
	}
	if err := requireRoot(); err != nil {
		return err
	}
	r.BestEvery = hours
	if err := cfg.Save(); err != nil {
		return err
	}
	if err := apply(); err != nil {
		return err
	}
	if hours == 0 {
		okf("the test no longer repeats by itself; the results so far are kept")
		return nil
	}
	okf("every server is now tested each %d hours - up to %d MB a day", hours, mb*24/hours)
	info("it only measures: your ports stay on the modes you chose")
	info("see the results with `pol best --history`")
	return nil
}

// parseHours reads 6, 6h or off.
func parseHours(v string) (int, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "off" || v == "0" {
		return 0, nil
	}
	n, err := strconv.Atoi(strings.TrimSuffix(v, "h"))
	if err != nil || n < 1 || n > 168 {
		return 0, errors.New("give hours from 1 to 168, like 6h, or off")
	}
	return n, nil
}

// ---------------------------------------------------------------- history

func bestHistory(path string, r *config.Relay, u *config.Upstream) error {
	runs, err := best.Load(best.File(filepath.Dir(path)))
	if err != nil {
		return fmt.Errorf("the saved results cannot be read: %w", err)
	}
	runs = best.Of(runs, u.Fingerprint)
	fmt.Println()
	if len(runs) == 0 {
		info("no results for %s yet - run `pol best%s`, or let it repeat with `pol best --every 6h`", u.NameOf(), serverArg(r, u))
		return nil
	}
	at := func(t int64) string { return time.Unix(t, 0).Format("Jan 2 15:04") }
	info("%d tests of %s, %s to %s (server time)", len(runs), bold(u.NameOf()), at(runs[0].Time), at(runs[len(runs)-1].Time))
	fmt.Println()
	sum := best.Summary(runs)
	fmt.Println("   " + dim(fmt.Sprintf("%-11s %8s %8s %14s %14s   %s", "MODE", "WORKED", "PING", "DOWNLOAD", "UPLOAD", "SLOWEST")))
	for _, l := range sum {
		worked := fmt.Sprintf("%d/%d", l.Sent-l.Lost, l.Sent)
		if l.Err != "" {
			fmt.Printf("   %-11s %8s  %s\n", l.Mode, worked, red(l.Err))
			continue
		}
		fmt.Printf("   %-11s %8s %5.0f ms %14s %14s   %s\n", l.Mode, worked, l.Ping, mbit(l.Down), mbit(l.Up), dim(mbit(l.Slowest)+" at "+at(l.SlowestAt)))
	}
	showPicks(best.Choose(best.Results(sum)))
	if len(runs) < 4 {
		info("a few more tests at different hours make this more telling")
	}
	return nil
}

// ---------------------------------------------------------------- menu

func bestMenu(path string) error {
	cfg, err := loadRelay(path)
	if err != nil {
		return err
	}
	every := "off"
	if h := cfg.Relay.BestEvery; h > 0 {
		every = fmt.Sprintf("every %d hours", h)
	}
	items := []item{
		{"Test every mode now and recommend one", func() error { return cmdBest(path, nil) }},
		{"Results over the last days", func() error { return cmdBest(path, []string{"--history"}) }},
		{"Repeat the test by itself (now: " + every + ")", func() error {
			v := ask("Every how many hours? (off to stop)", "6")
			return cmdBest(path, []string{"--every", v})
		}},
		{"Long speed test (20 MB each way per mode)", func() error {
			name, ok := askServer(cfg.Relay, "Which server?")
			if !ok {
				return nil
			}
			if name == "" {
				return cmdSpeed(path, nil)
			}
			return cmdSpeed(path, []string{"--server", name})
		}},
	}
	for i, it := range items {
		fmt.Printf("   %s %s\n", cyan(fmt.Sprintf("%2d)", i+1)), it.label)
	}
	fmt.Printf("   %s %s\n", cyan(" 0)"), "Back")
	fmt.Println()
	n, err := strconv.Atoi(ask("Choose:", "1"))
	if err != nil || n < 1 || n > len(items) {
		return nil
	}
	return items[n-1].run()
}
