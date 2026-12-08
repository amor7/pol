package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/amor7/pol/internal/config"
	"github.com/amor7/pol/internal/ctl"
	"github.com/amor7/pol/internal/token"
	"github.com/amor7/pol/internal/tunnel"
)

// One relay can tunnel to several servers abroad. Each has a name; every
// port goes through one of them (the first unless told otherwise).

// serverFlag is the server --server names, or the first one.
func serverFlag(r *config.Relay, o opts) (*config.Upstream, error) {
	name := strings.ToLower(o.flags["server"])
	u := r.Lookup(name)
	if u == nil {
		return nil, unknownServer(r, name)
	}
	return u, nil
}

func unknownServer(r *config.Relay, name string) error {
	return fmt.Errorf("there is no server named %q - the servers are: %s (see `pol server`)", name, strings.Join(r.Names(), ", "))
}

// forWhich adds " for <name>" when the relay has several servers, so a
// message says which one it is about.
func forWhich(r *config.Relay, u *config.Upstream) string {
	if !r.Multi() {
		return ""
	}
	return " for " + bold(u.NameOf())
}

// serverArg is " --server <name>" when it matters, for the commands a
// message suggests.
func serverArg(r *config.Relay, u *config.Upstream) string {
	if !r.Multi() || u == &r.Upstream {
		return ""
	}
	return " --server " + u.NameOf()
}

// checkTunnel tries the tunnel a token describes and says how it went.
func checkTunnel(tok token.Token) error {
	info("checking the tunnel to %s ...", tok.Server)
	c := tunnel.NewClient(tok.Server, tok.Fingerprint, tok.Secret, tok.SNI, 1, quietLog())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	d, err := c.Ping(ctx)
	cancel()
	c.Close()
	if err != nil {
		warnf("could not reach the server: %v", err)
		warnf("check that TCP %s is open on the server and in its provider's firewall", portOf(tok.Server))
		return err
	}
	okf("tunnel works - %s round trip", d.Round(time.Millisecond))
	return nil
}

func cmdServer(path string, a []string) error {
	sub := "list"
	if len(a) > 0 {
		sub, a = a[0], a[1:]
	}
	switch sub {
	case "list", "ls":
		return cmdServerList(path)
	case "add", "new":
		return cmdServerAdd(path, a)
	case "del", "rm", "remove", "delete":
		return cmdServerDel(path, a)
	case "rename", "mv":
		return cmdServerRename(path, a)
	case "move", "use":
		return cmdServerMove(path, a)
	case "first", "default":
		return cmdServerFirst(path, a)
	case "ip", "address", "addr":
		return cmdServerIP(path, a)
	case "token":
		return cmdServerToken(path, a)
	}
	return fmt.Errorf("unknown `pol server %s` - use list, add, del, rename, move, first, ip or token (see `pol help`)", sub)
}

// ---------------------------------------------------------------- list

func cmdServerList(path string) error {
	cfg, err := loadRelay(path)
	if err != nil {
		return err
	}
	r := cfg.Relay
	live := map[string]ctl.ServerStatus{}
	if st, err := ctl.Get(); err == nil {
		for _, s := range st.Servers {
			live[s.Name] = s
		}
	}
	fmt.Println()
	fmt.Println(serverTable(r, live))
	fmt.Println()
	if !r.Multi() {
		info("one server abroad. To add another: %s", bold("pol server add <name> <token>"))
	} else {
		info("ports go through %s unless you say otherwise; `pol server move <port> <name>` moves them", bold(r.NameOf()))
	}
	return nil
}

func serverTable(r *config.Relay, live map[string]ctl.ServerStatus) string {
	var b strings.Builder
	fmt.Fprintf(&b, "   %s\n", dim(fmt.Sprintf("%-14s %-24s %-10s %s", "NAME", "ADDRESS", "STATE", "PORTS")))
	for i, u := range r.Servers() {
		name := u.NameOf()
		label := name
		if i == 0 && r.Multi() {
			label += dim(" *")
		}
		state := serverState(r, u, live)
		var ports []string
		for _, f := range r.PortsOf(name) {
			ports = append(ports, f.Key())
		}
		p := dim("none")
		if len(ports) > 0 {
			p = strings.Join(ports, " ")
			if len(p) > 50 {
				p = fmt.Sprintf("%d ports", len(ports))
			}
		}
		fmt.Fprintf(&b, "   %s %-24s %s %s\n", label+strings.Repeat(" ", max(1, 14-visible(label))), u.Server, state+strings.Repeat(" ", max(1, 10-visible(state))), p)
	}
	if r.Multi() {
		fmt.Fprintf(&b, "   %s\n", dim("* the first server: ports added without --server go through it"))
	}
	return strings.TrimRight(b.String(), "\n")
}

// serverState sums up a server from the modes its ports use.
func serverState(r *config.Relay, u *config.Upstream, live map[string]ctl.ServerStatus) string {
	s, ok := live[u.NameOf()]
	if !ok {
		return dim("stopped")
	}
	used := map[string]bool{}
	for _, f := range r.PortsOf(u.NameOf()) {
		used[f.ModeOf()] = true
	}
	up, down := 0, 0
	for _, m := range s.Modes {
		if !used[m.Mode] {
			continue
		}
		switch {
		case m.Up:
			up++
		case m.Err != "":
			down++
		}
	}
	switch {
	case up > 0 && down == 0:
		return green("up")
	case up > 0:
		return yellow("partly up")
	case down > 0:
		return red("down")
	}
	return dim("idle")
}

// ---------------------------------------------------------------- add

func cmdServerAdd(path string, a []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	cfg, err := loadRelay(path)
	if err != nil {
		return err
	}
	r := cfg.Relay
	o := parseOpts(a)
	name, raw := "", ""
	for _, p := range o.pos {
		if strings.HasPrefix(p, "pol1_") {
			raw = p
		} else if name == "" {
			name = strings.ToLower(p)
		}
	}
	if v := o.flags["token"]; v != "" {
		raw = v
	}
	if v := o.flags["name"]; v != "" {
		name = strings.ToLower(v)
	}
	interactive := raw == "" || name == ""
	if interactive && !isTerminal() {
		return errors.New("usage: pol server add <name> <token>   e.g. pol server add de pol1_...")
	}
	if name == "" {
		fmt.Println()
		name = strings.ToLower(strings.TrimSpace(ask("A short name for the new server (e.g. de, nl, finland):", suggestName(r))))
	}
	if err := r.CheckName(name); err != nil {
		return err
	}
	if raw == "" {
		raw = strings.TrimSpace(ask("Paste the token that server printed (`pol token` there, pol1_...):", ""))
	}
	tok, err := token.Parse(raw)
	if err != nil {
		return err
	}
	for _, u := range r.Servers() {
		if u.Server == tok.Server {
			return fmt.Errorf("%s is already here as %q - `pol setup relay <token>` replaces a token", tok.Server, u.NameOf())
		}
	}
	if err := checkTunnel(tok); err != nil {
		if !interactive || !confirm("Add it anyway?", true) {
			return errors.New("not added - add it once the server can be reached (or answer yes to add it anyway)")
		}
	}
	r.More = append(r.More, config.Upstream{Name: name, Server: tok.Server, Fingerprint: tok.Fingerprint, Secret: tok.Secret, SNI: tok.SNI, Conns: r.Conns})

	// Ports can come along straight away: --ports, or asked.
	spec := o.flags["ports"]
	if spec == "" && interactive {
		spec = strings.TrimSpace(ask("New ports through "+name+" (e.g. 2089 - empty for none yet):", ""))
	}
	var added []config.Forward
	if spec != "" {
		mode := o.flags["mode"]
		if mode == "" {
			mode = config.DefaultMode
		}
		if !config.ValidMode(mode) {
			return fmt.Errorf("unknown mode %q - use %s", mode, strings.Join(config.Modes, ", "))
		}
		fs, err := config.ParseForwards([]string{spec})
		if err != nil {
			return err
		}
		for _, f := range fs {
			if i, ok := r.Find(f.Listen, f.ProtoName()); ok {
				warnf("%s already goes through %s - move it with `pol server move %s %s`", f.Key(), r.ServerOf(r.Ports[i]), f.Key(), name)
				continue
			}
			f.Mode, f.Server = mode, name
			r.Ports = append(r.Ports, f)
			added = append(added, f)
		}
	}
	if err := cfg.Save(); err != nil {
		return err
	}
	okf("server %s added (%s)", bold(name), tok.Server)
	openForwards(added)
	if err := apply(); err != nil {
		return err
	}
	if len(added) > 0 {
		showPorts(r, added)
	}
	rows := [][2]string{
		{"New ports through " + name + ":", "pol add 2089 --server " + name},
		{"Move ports to " + name + ":", "pol server move 2088 " + name},
		{"See every server:", "pol server"},
	}
	w := 0
	for _, row := range rows {
		w = max(w, len(row[0]))
	}
	lines := []string{"Servers: " + strings.Join(r.Names(), ", "), ""}
	for _, row := range rows {
		lines = append(lines, fmt.Sprintf("%-*s  %s", w, row[0], bold(row[1])))
	}
	box("Several servers abroad", append(lines,
		"",
		dim("Ports given no --server keep going through "+r.NameOf()+"."),
		dim("Each server's mode settings (cdn, sni, reverse, dns) take --server "+name+"."),
	))
	return nil
}

// suggestName offers a name not taken yet.
func suggestName(r *config.Relay) string {
	for i := 2; ; i++ {
		n := "server" + strconv.Itoa(i)
		if r.Lookup(n) == nil {
			return n
		}
	}
}

// ---------------------------------------------------------------- del

func cmdServerDel(path string, a []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	cfg, err := loadRelay(path)
	if err != nil {
		return err
	}
	r := cfg.Relay
	o := parseOpts(a)
	if len(o.pos) == 0 {
		return errors.New("usage: pol server del <name> [--move-to <other>]   (`pol server` lists them)")
	}
	name := strings.ToLower(o.pos[0])
	u := r.Lookup(name)
	if u == nil {
		return unknownServer(r, name)
	}
	name = u.NameOf()
	if !r.Multi() {
		return errors.New("this is the relay's only server - `pol setup relay <token>` replaces it, `pol uninstall` removes pol")
	}
	ports := r.PortsOf(name)
	moveTo := strings.ToLower(o.flags["move-to"])
	if len(ports) > 0 && moveTo == "" {
		keys := make([]string, len(ports))
		for i, f := range ports {
			keys[i] = f.Key()
		}
		if !isTerminal() {
			return fmt.Errorf("ports %s go through %s - add --move-to <server> to move them, or remove them first with `pol del`", strings.Join(keys, " "), name)
		}
		warnf("ports %s go through %s.", strings.Join(keys, " "), name)
		var others []string
		for _, n := range r.Names() {
			if n != name {
				others = append(others, n)
			}
		}
		moveTo = strings.ToLower(strings.TrimSpace(ask("Move them to ("+strings.Join(others, ", ")+", or `remove` to remove them):", others[0])))
	}
	r.Pin()
	var removed []config.Forward
	if len(ports) > 0 {
		if moveTo == "remove" {
			kept := r.Ports[:0]
			for _, f := range r.Ports {
				if f.Server == name {
					removed = append(removed, f)
					continue
				}
				kept = append(kept, f)
			}
			r.Ports = kept
		} else {
			to := r.Lookup(moveTo)
			if to == nil || to.NameOf() == name {
				return unknownServer(r, moveTo)
			}
			for i := range r.Ports {
				if r.Ports[i].Server == name {
					r.Ports[i].Server = to.NameOf()
				}
			}
		}
	}
	var reversePort int
	if u.Reverse != nil {
		reversePort = config.PortOf(u.Reverse.Listen)
	}
	if err := r.Remove(name); err != nil {
		return err
	}
	r.Tidy()
	if err := cfg.Save(); err != nil {
		return err
	}
	if len(removed) > 0 {
		closeForwards(removed)
	}
	if reversePort > 0 {
		closePorts([]int{reversePort})
	}
	okf("server %s removed", bold(name))
	if len(ports) > 0 && moveTo != "remove" {
		okf("its ports now go through %s", bold(moveTo))
	}
	return apply()
}

// ---------------------------------------------------------------- rename

func cmdServerRename(path string, a []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	if len(a) != 2 {
		return errors.New("usage: pol server rename <old> <new>")
	}
	cfg, err := loadRelay(path)
	if err != nil {
		return err
	}
	r := cfg.Relay
	u := r.Lookup(strings.ToLower(a[0]))
	if u == nil {
		return unknownServer(r, a[0])
	}
	old, name := u.NameOf(), strings.ToLower(a[1])
	if name == old {
		return nil
	}
	if err := r.CheckName(name); err != nil {
		return err
	}
	r.Pin()
	u.Name = name
	for i := range r.Ports {
		if r.Ports[i].Server == old {
			r.Ports[i].Server = name
		}
	}
	r.Tidy()
	if err := cfg.Save(); err != nil {
		return err
	}
	okf("%s is now called %s", old, bold(name))
	return apply()
}

// ---------------------------------------------------------------- move

// cmdServerMove sends ports through another server: pol server move 2088 443/udp de
func cmdServerMove(path string, a []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	if len(a) < 2 {
		return errors.New("usage: pol server move <port>... <server>   e.g. pol server move 2088 de")
	}
	cfg, err := loadRelay(path)
	if err != nil {
		return err
	}
	r := cfg.Relay
	to := r.Lookup(strings.ToLower(a[len(a)-1]))
	if to == nil {
		return unknownServer(r, a[len(a)-1])
	}
	name := to.NameOf()
	var moved []string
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
				if r.ServerOf(r.Ports[i]) == name {
					info("%s already goes through %s", r.Ports[i].Key(), name)
					continue
				}
				r.Ports[i].Server = name
				moved = append(moved, r.Ports[i].Key())
			}
			if !found {
				warnf("%s is not forwarded - add it with `pol add %s --server %s`", f.Key(), arg, name)
			}
		}
	}
	if len(moved) == 0 {
		return nil
	}
	r.Tidy()
	if err := cfg.Save(); err != nil {
		return err
	}
	if err := apply(); err != nil {
		return err
	}
	verb := "now go"
	if len(moved) == 1 {
		verb = "now goes"
	}
	okf("%s %s through %s - its users were reconnected through it at once", strings.Join(moved, ", "), verb, bold(name))
	return nil
}

// ---------------------------------------------------------------- first

// cmdServerFirst makes a server the first one: ports added without
// --server go through it.
func cmdServerFirst(path string, a []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	if len(a) != 1 {
		return errors.New("usage: pol server first <name>")
	}
	cfg, err := loadRelay(path)
	if err != nil {
		return err
	}
	r := cfg.Relay
	u := r.Lookup(strings.ToLower(a[0]))
	if u == nil {
		return unknownServer(r, a[0])
	}
	if u == &r.Upstream {
		info("%s is already the first server", u.NameOf())
		return nil
	}
	name := u.NameOf()
	r.Pin()
	r.MakeFirst(name)
	r.Tidy()
	if err := cfg.Save(); err != nil {
		return err
	}
	okf("%s is now the first server: ports added without --server go through it", bold(name))
	return apply()
}

// askServer asks which server, when there is more than one; "" means the
// first (or the only) one.
func askServer(r *config.Relay, what string) (string, bool) {
	if !r.Multi() {
		return "", true
	}
	fmt.Println()
	for i, n := range r.Names() {
		addr := r.Lookup(n).Server
		fmt.Printf("   %s %s %s\n", cyan(fmt.Sprintf("%d)", i+1)), n, dim(addr))
	}
	v := strings.TrimSpace(ask(what, "1"))
	if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= len(r.Names()) {
		return r.Names()[n-1], true
	}
	if u := r.Lookup(strings.ToLower(v)); u != nil && v != "" {
		return u.NameOf(), true
	}
	warnf("choose a number from the list")
	return "", false
}

// hostOf is the host part of a host:port.
func hostOf(hostport string) string {
	h, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport
	}
	return h
}

// ---------------------------------------------------------------- ip

// cmdServerIP points a server at a new address when its IP changed but the
// machine did not: same certificate and secret, so no new token is needed.
// pol server ip <name> <ip[:port]>, or pol server ip <ip[:port]> with one
// server.
func cmdServerIP(path string, a []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	cfg, err := loadRelay(path)
	if err != nil {
		return err
	}
	r := cfg.Relay
	var u *config.Upstream
	var addr string
	switch {
	case len(a) == 2:
		if u = r.Lookup(strings.ToLower(a[0])); u == nil {
			return unknownServer(r, a[0])
		}
		addr = a[1]
	case len(a) == 1 && !r.Multi():
		u, addr = &r.Upstream, a[0]
	default:
		return errors.New("usage: pol server ip <name> <new ip>[:port]   e.g. pol server ip swd 5.6.7.8")
	}
	next, err := newAddress(u.Server, addr)
	if err != nil {
		return err
	}
	if next == u.Server {
		info("%s is already at %s", u.NameOf(), next)
		return nil
	}
	for _, o := range r.Servers() {
		if o != u && o.Server == next {
			return fmt.Errorf("%s is %s's address", next, o.NameOf())
		}
	}
	tok := token.Token{Server: next, Fingerprint: u.Fingerprint, Secret: u.Secret, SNI: u.SNI}
	if err := checkTunnel(tok); err != nil {
		info("if the server itself was replaced (not only its IP), it has a new token: `pol server token %s <token>`", u.NameOf())
		if !isTerminal() || !confirm("Save the new address anyway?", false) {
			return errors.New("nothing changed")
		}
	}
	old := u.Server
	u.Server = next
	if u.CDN != nil && u.CDN.Port == config.PortOf(old) {
		u.CDN.Port = config.PortOf(next)
	}
	if err := cfg.Save(); err != nil {
		return err
	}
	if err := apply(); err != nil {
		return err
	}
	okf("%s now at %s (was %s) - its ports reconnected through the new address", bold(u.NameOf()), bold(next), old)
	info("on that server, `pol ip %s` makes the token it prints show the new address too", hostOf(next))
	return nil
}

// newAddress is addr with the old address's port when it names none.
func newAddress(old, addr string) (string, error) {
	addr = strings.TrimSpace(addr)
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host, port = strings.Trim(addr, "[]"), portOf(old)
	}
	if host == "" || strings.ContainsAny(host, " /") {
		return "", fmt.Errorf("%q is not an address - give an IP like 5.6.7.8 or 5.6.7.8:443", addr)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("%q: %q is not a port", addr, port)
	}
	return net.JoinHostPort(host, port), nil
}

// ---------------------------------------------------------------- token

// cmdServerToken gives a server a new token (it was set up again, or
// replaced by another machine) and keeps its name, ports and settings.
func cmdServerToken(path string, a []string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	cfg, err := loadRelay(path)
	if err != nil {
		return err
	}
	r := cfg.Relay
	var u *config.Upstream
	var raw string
	switch {
	case len(a) == 2:
		if u = r.Lookup(strings.ToLower(a[0])); u == nil {
			return unknownServer(r, a[0])
		}
		raw = a[1]
	case len(a) == 1 && !r.Multi():
		u, raw = &r.Upstream, a[0]
	default:
		return errors.New("usage: pol server token <name> <token>   e.g. pol server token swd pol1_...")
	}
	tok, err := token.Parse(strings.TrimSpace(raw))
	if err != nil {
		return err
	}
	for _, o := range r.Servers() {
		if o != u && o.Server == tok.Server {
			return fmt.Errorf("that token is for %s (%s) - pick that name, or `pol server` to see them", o.NameOf(), tok.Server)
		}
	}
	if err := checkTunnel(tok); err != nil {
		if !isTerminal() || !confirm("Save the new token anyway?", false) {
			return errors.New("nothing changed")
		}
	}
	u.Server, u.Fingerprint, u.Secret, u.SNI = tok.Server, tok.Fingerprint, tok.Secret, tok.SNI
	if err := cfg.Save(); err != nil {
		return err
	}
	if err := apply(); err != nil {
		return err
	}
	okf("%s has its new token (%s) - name, ports and settings kept", bold(u.NameOf()), tok.Server)
	return nil
}
