package cli

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/amor7/pol/internal/config"
	"github.com/amor7/pol/internal/ctl"
	"github.com/amor7/pol/internal/relay"
)

func loadRelay(path string) (*config.Config, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	if cfg.Role != config.RoleRelay {
		return nil, errors.New("ports are added on the relay (the Iran server); this machine is the server")
	}
	return cfg, nil
}

// forwardsFrom reads port arguments, applying --udp and --both.
func forwardsFrom(o opts) ([]config.Forward, error) {
	fs, err := config.ParseForwards(o.pos)
	if err != nil {
		return nil, err
	}
	_, udp := o.flags["udp"]
	_, both := o.flags["both"]
	if !udp && !both {
		return fs, nil
	}
	var out []config.Forward
	for _, f := range fs {
		if both {
			t := f
			t.Proto = ""
			out = append(out, t)
		}
		f.Proto = "udp"
		out = append(out, f)
	}
	return out, nil
}

func modeFlag(o opts) (string, error) {
	mode := o.flags["mode"]
	if mode != "" && !config.ValidMode(mode) {
		return "", fmt.Errorf("unknown mode %q - use %s", mode, strings.Join(config.Modes, ", "))
	}
	return mode, nil
}

func cmdAdd(path string, a []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	o := parseOpts(a)
	if len(o.pos) == 0 {
		return errors.New("usage: pol add <port>... [--mode M] [--udp|--both] [--server N] [--limit 50]   e.g. pol add 2088   pol add 2088:443   pol add 2089 --server de")
	}
	mode, err := modeFlag(o)
	if err != nil {
		return err
	}
	var limit int64 = -1 // -1: not given
	if v, given := o.flags["limit"]; given {
		if limit, err = config.ParseRate(v); err != nil {
			return err
		}
	}
	cfg, err := loadRelay(path)
	if err != nil {
		return err
	}
	fs, err := forwardsFrom(o)
	if err != nil {
		return err
	}
	r := cfg.Relay
	server := ""
	if _, given := o.flags["server"]; given {
		u, err := serverFlag(r, o)
		if err != nil {
			return err
		}
		server = u.NameOf()
	}
	via := func(f config.Forward) string {
		if !r.Multi() {
			return ""
		}
		return " via " + r.ServerOf(f)
	}
	var added []config.Forward
	for _, f := range fs {
		if i, ok := r.Find(f.Listen, f.ProtoName()); ok {
			old := r.Ports[i]
			if mode != "" {
				r.Ports[i].Mode = mode
			}
			if server != "" {
				r.Ports[i].Server = server
			}
			if limit >= 0 {
				r.Ports[i].Limit = limit
			}
			r.Ports[i].Target = f.Target
			r.Tidy()
			if r.Ports[i] == old {
				info("%s already forwards to %s (%s%s)", f.Key(), f.Target, old.ModeOf(), via(old))
				continue
			}
			okf("%s now forwards to %s (%s%s)", f.Key(), f.Target, r.Ports[i].ModeOf(), via(r.Ports[i]))
			continue
		}
		f.Mode = mode
		f.Server = server
		f.Limit = max(limit, 0)
		if f.Mode == "" {
			f.Mode = config.DefaultMode
		}
		if !f.UDP() && !portFree(f.Listen) {
			who := whoHolds(f.Listen)
			if who != "" {
				who = " by " + who
			}
			warnf("port %d is in use%s - pol will take it as soon as it is free", f.Listen, who)
		}
		r.Ports = append(r.Ports, f)
		added = append(added, f)
	}
	r.Tidy()
	if err := cfg.Save(); err != nil {
		return err
	}
	openForwards(added)
	if err := apply(); err != nil {
		return err
	}
	if len(added) > 0 {
		showPorts(r, added)
	}
	return nil
}

func cmdDel(path string, a []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	if len(a) == 0 {
		return errors.New("usage: pol del <port>...   (2088 removes TCP and UDP; 2088/udp only UDP)")
	}
	cfg, err := loadRelay(path)
	if err != nil {
		return err
	}
	r := cfg.Relay
	var removed []config.Forward
	for _, arg := range a {
		fs, err := config.ParseForwards([]string{arg})
		if err != nil {
			return err
		}
		only := strings.HasSuffix(arg, "/udp") || strings.HasSuffix(arg, "/tcp")
		for _, f := range fs {
			found := false
			for _, proto := range []string{"tcp", "udp"} {
				if only && proto != f.ProtoName() {
					continue
				}
				if i, ok := r.Find(f.Listen, proto); ok {
					removed = append(removed, r.Ports[i])
					r.Ports = append(r.Ports[:i], r.Ports[i+1:]...)
					found = true
				}
			}
			if !found {
				warnf("%s is not forwarded", f.Key())
			}
		}
	}
	if len(removed) == 0 {
		return nil
	}
	if err := cfg.Save(); err != nil {
		return err
	}
	keys := make([]string, len(removed))
	for i, f := range removed {
		keys[i] = f.Key()
	}
	okf("removed %s", strings.Join(keys, ", "))
	closeForwards(removed)
	return apply()
}

// cmdMode changes the tunnel mode of ports already forwarded:
// pol mode 2088 443/udp quic
func cmdMode(path string, a []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	if len(a) < 2 || !config.ValidMode(a[len(a)-1]) {
		return fmt.Errorf("usage: pol mode <port>... <%s>", strings.Join(config.Modes, "|"))
	}
	mode := a[len(a)-1]
	cfg, err := loadRelay(path)
	if err != nil {
		return err
	}
	r := cfg.Relay
	var changed []string
	for _, arg := range a[:len(a)-1] {
		fs, err := config.ParseForwards([]string{arg})
		if err != nil {
			return err
		}
		only := strings.HasSuffix(arg, "/udp") || strings.HasSuffix(arg, "/tcp")
		for _, f := range fs {
			found := false
			for _, proto := range []string{"tcp", "udp"} {
				if only && proto != f.ProtoName() {
					continue
				}
				i, ok := r.Find(f.Listen, proto)
				if !ok {
					continue
				}
				found = true
				if r.Ports[i].ModeOf() == mode {
					info("%s is already in %s mode", r.Ports[i].Key(), mode)
					continue
				}
				r.Ports[i].Mode = mode
				changed = append(changed, r.Ports[i].Key())
			}
			if !found {
				warnf("%s is not forwarded - add it with `pol add %s --mode %s`", f.Key(), arg, mode)
			}
		}
	}
	if len(changed) == 0 {
		return nil
	}
	if err := cfg.Save(); err != nil {
		return err
	}
	if err := apply(); err != nil {
		return err
	}
	okf("%s now in %s mode - its users were reconnected through it at once", strings.Join(changed, ", "), bold(mode))
	// The hints are about the servers those ports go through.
	seen := map[string]bool{}
	for _, f := range r.Ports {
		n := r.ServerOf(f)
		if f.ModeOf() == mode && !seen[n] {
			seen[n] = true
			modeHints(r, r.Lookup(n), mode)
		}
	}
	return nil
}

// modeHints says what a mode still needs on one server.
func modeHints(r *config.Relay, u *config.Upstream, mode string) {
	if u == nil {
		return
	}
	arg := serverArg(r, u)
	switch mode {
	case config.ModeReverse:
		if u.Reverse == nil {
			warnf("reverse mode needs setting up first%s: `pol reverse%s`", forWhich(r, u), arg)
		}
	case config.ModeDirect:
		info("direct mode connects straight to the server: the port must be open to the internet there")
	case config.ModeWS:
		if u.CDN == nil {
			info("ws goes straight to the server; `pol cdn <domain>%s` sends it through Cloudflare instead", arg)
		}
	case config.ModeQUIC:
		info("quic uses UDP on the tunnel port - open it in the server provider's firewall if there is one")
	case config.ModeTurbo:
		t := turboOf(u)
		info("turbo uses UDP on the tunnel port and sends at a set speed: %d down and %d up, Mbit/s, for all its users together", t.Down, t.Up)
		info("set it to what your line really carries: `pol turbo <down> <up>%s`", arg)
	case config.ModeICMP:
		info("icmp is for when nothing but ping gets through; the server must answer pings")
	case config.ModeKCP, config.ModeHop, config.ModeFakeTCP:
		info("%s uses its own port(s) on the server - `pol status` there lists them; open them in its provider's firewall if it has one", mode)
		if mode == config.ModeFakeTCP {
			info("faketcp needs Linux and iptables on both servers")
		}
	case config.ModeDNS:
		if u.DNS == nil {
			warnf("dns mode needs setting up first%s: `pol dns <domain>%s` here and `pol dns <domain>` on the server", forWhich(r, u), arg)
		}
	case config.ModeCamo:
		info("camo borrows the TLS of %s - `pol camo` changes it (on both servers)", orDefault(u.Camo, "www.microsoft.com"))
	default:
		if config.IsTwin(mode) {
			info("twin sends everything over %s at once: twice the traffic, and the port survives one of them being cut", strings.Join(config.TwinModes(mode), " and "))
			info("another pair: `pol mode <port> twin:obfs,kcp`")
		}
		if strings.HasPrefix(mode, config.ModeAuto) {
			info("auto checks its modes every 5 minutes and measures them every 3 hours (about 100 MB a day);")
			info("`pol status` shows which it is using")
		}
	}
}

// apply asks the running service to pick up the saved configuration.
func apply() error {
	running, err := ctl.Reload()
	if err != nil {
		return err
	}
	if !running {
		warnf("the service is not running - the change applies when it starts (`pol start`)")
	}
	return nil
}

func statusKey(p relay.PortStatus) string { return fmt.Sprintf("%d/%s", p.Listen, p.Proto) }

// showPorts waits a moment for the service to open the ports, then says how
// each one is doing.
func showPorts(r *config.Relay, fs []config.Forward) {
	want := map[string]bool{}
	for _, f := range fs {
		want[f.Key()] = true
	}
	var st *ctl.Status
	for range 10 {
		time.Sleep(200 * time.Millisecond)
		s, err := ctl.Get()
		if err != nil {
			return
		}
		st = s
		done := true
		for _, p := range s.Ports {
			if want[statusKey(p)] && !p.Open && p.Err == "" {
				done = false
			}
		}
		if done {
			break
		}
	}
	if st == nil {
		return
	}
	for _, p := range st.Ports {
		if !want[statusKey(p)] {
			continue
		}
		switch {
		case p.Open:
			via := ""
			if p.Server != "" && r.Multi() {
				via = " via " + p.Server
			}
			if p.Limit > 0 {
				via += ", at most " + config.FormatRate(p.Limit)
			}
			okf("%s is open → %s %s", statusKey(p), p.Target, dim("("+p.Mode+" mode"+via+")"))
		case p.Err != "":
			warnf("%s is not open yet: %s", statusKey(p), p.Err)
		default:
			info("%s is opening...", statusKey(p))
		}
	}
}

func cmdList(path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	if cfg.Role == config.RoleServer {
		fmt.Println()
		info("this is the server; ports are chosen on the relay with `pol add`.")
		info("the tunnel listens on %s (TCP, and UDP for quic mode)", cfg.Server.Listen)
		return nil
	}
	if len(cfg.Relay.Ports) == 0 {
		fmt.Println()
		info("no ports forwarded yet - add one with `pol add 2088`")
		return nil
	}
	live := map[string]relay.PortStatus{}
	if st, err := ctl.Get(); err == nil {
		for _, p := range st.Ports {
			live[statusKey(p)] = p
		}
	}
	fmt.Println()
	fmt.Println(portTable(cfg.Relay, live))
	return nil
}

func portTable(r *config.Relay, live map[string]relay.PortStatus) string {
	fs := r.Ports
	var b strings.Builder
	mw := 8
	for _, f := range fs {
		mw = max(mw, len(f.ModeOf()))
	}
	lw := 0 // the limit column, only when a port has one
	for _, f := range fs {
		if f.Limit > 0 {
			lw = max(lw, len(config.FormatRate(f.Limit))+1)
		}
	}
	lim := func(s string) string {
		if lw == 0 {
			return ""
		}
		return fmt.Sprintf("%-*s ", lw, s)
	}
	sw := 0 // the server column, only when there are several
	if r.Multi() {
		sw = 7
		for _, n := range r.Names() {
			sw = max(sw, len(n)+1)
		}
	}
	col := func(s string) string {
		if sw == 0 {
			return ""
		}
		return fmt.Sprintf("%-*s ", sw, s)
	}
	fmt.Fprintf(&b, "   %s\n", dim(fmt.Sprintf("%-10s %-22s %s%-*s %s%-10s %7s %7s %11s %11s", "PORT", "TARGET", col("SERVER"), mw, "MODE", lim("LIMIT"), "STATE", "OPEN", "TOTAL", "UP", "DOWN")))
	for _, f := range fs {
		p, ok := live[f.Key()]
		state := dim("stopped")
		switch {
		case ok && p.Err != "":
			state = red("blocked")
		case ok && p.Open:
			state = green("open")
		case ok:
			state = yellow("opening")
		}
		name := fmt.Sprint(f.Listen)
		if f.UDP() {
			name += "/udp"
		}
		fmt.Fprintf(&b, "   %-10s %-22s %s%-*s %s%s %7d %7d %11s %11s\n", name, f.Target, col(r.ServerOf(f)), mw, f.ModeOf(), lim(limitText(f.Limit)), state+strings.Repeat(" ", max(0, 10-visible(state))), p.Active, p.Total, human(p.Up), human(p.Down))
		if ok && p.Err != "" {
			fmt.Fprintf(&b, "   %s\n", yellow("        ↳ "+p.Err))
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// ---------------------------------------------------------------- limit

// cmdLimit caps ports' speed: pol limit 2088 443/udp 50 | pol limit 2088 off
// | pol limit (lists the caps).
func cmdLimit(path string, a []string) error {
	cfg, err := loadRelay(path)
	if err != nil {
		return err
	}
	r := cfg.Relay
	if len(a) == 0 {
		fmt.Println()
		n := 0
		for _, f := range r.Ports {
			if f.Limit > 0 {
				info("%-10s %s each way", f.Key(), bold(config.FormatRate(f.Limit)))
				n++
			}
		}
		if n == 0 {
			info("no port has a speed limit. Set one: %s", bold("pol limit 2088 50"))
		}
		info("a limit is shared by all the port's users, download and upload each; `pol limit <port> off` removes it")
		return nil
	}
	if err := requireRoot(); err != nil {
		return err
	}
	if len(a) < 2 {
		return errors.New("usage: pol limit <port>... <speed|off>   e.g. pol limit 2088 50  (Mbit/s; also 500k, 1g, 10MB)")
	}
	bps, err := config.ParseRate(a[len(a)-1])
	if err != nil {
		return err
	}
	var changed []string
	for _, arg := range a[:len(a)-1] {
		fs, err := config.ParseForwards([]string{arg})
		if err != nil {
			return err
		}
		only := strings.HasSuffix(arg, "/udp") || strings.HasSuffix(arg, "/tcp")
		for _, f := range fs {
			found := false
			for _, proto := range []string{"tcp", "udp"} {
				if only && proto != f.ProtoName() {
					continue
				}
				i, ok := r.Find(f.Listen, proto)
				if !ok {
					continue
				}
				found = true
				if r.Ports[i].Limit == bps {
					continue
				}
				r.Ports[i].Limit = bps
				changed = append(changed, r.Ports[i].Key())
			}
			if !found {
				warnf("%s is not forwarded", f.Key())
			}
		}
	}
	if len(changed) == 0 {
		info("nothing to change")
		return nil
	}
	if err := cfg.Save(); err != nil {
		return err
	}
	if err := apply(); err != nil {
		return err
	}
	if bps == 0 {
		okf("%s: no speed limit now", strings.Join(changed, ", "))
		return nil
	}
	okf("%s: at most %s down and %s up, shared by all users - at once, nobody was cut off",
		strings.Join(changed, ", "), bold(config.FormatRate(bps)), bold(config.FormatRate(bps)))
	return nil
}

func limitText(bps int64) string {
	if bps <= 0 {
		return "-"
	}
	return config.FormatRate(bps)
}
