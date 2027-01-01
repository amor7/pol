// Package daemon is `pol run`: what the systemd service executes.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/amor7/pol/internal/best"
	"github.com/amor7/pol/internal/buildinfo"
	"github.com/amor7/pol/internal/certs"
	"github.com/amor7/pol/internal/config"
	"github.com/amor7/pol/internal/ctl"
	"github.com/amor7/pol/internal/relay"
	"github.com/amor7/pol/internal/token"
	"github.com/amor7/pol/internal/tunnel"
)

// Run serves the role in the configuration at path until a signal arrives.
func Run(path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	level := slog.LevelInfo
	if os.Getenv("POL_DEBUG") == "1" {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level, ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey { // journald stamps lines itself
			return slog.Attr{}
		}
		return a
	}}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("starting pol", "version", buildinfo.Version, "role", cfg.Role)
	if config.SmallUDPBuffers() {
		log.Warn(config.SmallBuffersHint)
	}

	switch cfg.Role {
	case config.RoleServer:
		return runServer(ctx, cfg, log)
	default:
		return runRelay(ctx, cfg, log)
	}
}

// keepTrying runs open until it succeeds or ctx ends, waiting between
// tries: something may hold a port for a moment at boot.
func keepTrying(ctx context.Context, log *slog.Logger, what string, open func() error) bool {
	warned := ""
	for {
		err := open()
		if err == nil {
			return true
		}
		if err.Error() != warned {
			log.Warn("cannot open "+what+", will keep trying", "err", err)
			warned = err.Error()
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(5 * time.Second):
		}
	}
}

func links(c *config.Server) []tunnel.Link {
	out := make([]tunnel.Link, len(c.Links))
	for i, l := range c.Links {
		out[i] = tunnel.Link{Addr: l.Addr, Fingerprint: l.Fingerprint, SNI: l.SNI}
	}
	return out
}

// ---------------------------------------------------------------- server

func runServer(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	cert, err := certs.Load(cfg.Dir())
	if err != nil {
		return err
	}
	sc := cfg.Server
	s := &tunnel.Server{Secret: sc.Secret, AnyTarget: sc.AnyTarget, Log: log, Camo: sc.Camo}
	if s.Camo == "" {
		s.Camo = tunnel.DefaultCamo
	}
	started := time.Now().Unix()
	s.SetLinks(links(sc))

	// A middle hop passes everything on to the next server.
	var next *tunnels
	if sc.Next != nil {
		tok, err := token.Parse(sc.Next.Token)
		if err != nil {
			return fmt.Errorf("the next hop's token: %w", err)
		}
		mode := sc.Next.Mode
		if mode == "" {
			mode = config.ModeTLS
		}
		nu := &config.Upstream{Server: tok.Server, Fingerprint: tok.Fingerprint, Secret: tok.Secret, SNI: tok.SNI, Conns: 2}
		next = startTunnels(ctx, nu, cfg.Dir(), log)
		next.use([]config.Forward{{Mode: mode}})
		d := next.get(mode)
		if d == nil {
			return fmt.Errorf("the next hop's mode %q cannot be used here", mode)
		}
		s.Next = d
		log.Info("this server is a middle hop", "next", tok.Server, "mode", mode)
	}

	tunnelPort := config.PortOf(sc.Listen)
	extra := sc.Extra.Resolve(tunnelPort)
	reload := func() error {
		c, err := config.Load(cfg.Path())
		if err != nil {
			return err
		}
		if c.Role != config.RoleServer || c.Server.Secret != sc.Secret || c.Server.Listen != sc.Listen {
			return errors.New("that change needs `pol restart`")
		}
		s.SetLinks(links(c.Server))
		return nil
	}
	go func() {
		err := ctl.Serve(ctx, func() ctl.Status {
			st := s.Stats()
			ls := listening(sc, extra)
			return ctl.Status{Role: config.RoleServer, Version: buildinfo.Version, Started: started, Listen: sc.Listen, Server: &st, Listening: ls}
		}, reload, nil, nil)
		if err != nil {
			log.Warn("control socket unavailable", "err", err)
		}
	}()

	if !sc.NoQUIC {
		go keepTrying(ctx, log, "the quic port (UDP "+sc.Listen+")", func() error {
			err := s.ServeQUIC(sc.Listen, cert)
			if ctx.Err() != nil {
				return nil
			}
			return err
		})
	}
	// The packet modes, each on its own port: kcp, hop, faketcp, dns.
	serveKCP := func(what string, open func() (net.PacketConn, error), p tunnel.KCPProfile) {
		go keepTrying(ctx, log, what, func() error {
			pc, err := open()
			if err != nil {
				return err
			}
			go func() { _ = s.ServeKCP(pc, p) }()
			return nil
		})
	}
	serveKCP("the kcp port (UDP "+strconv.Itoa(extra.KCP)+")", func() (net.PacketConn, error) {
		return net.ListenPacket("udp", ":"+strconv.Itoa(extra.KCP))
	}, tunnel.ProfileKCP)
	serveKCP(fmt.Sprintf("the hop ports (UDP %d-%d)", extra.HopLo, extra.HopHi), func() (net.PacketConn, error) {
		return tunnel.ListenHop("", extra.HopLo, extra.HopHi, log)
	}, tunnel.ProfileHop)
	if err := tunnel.FakeTCPSupported(); err != nil {
		log.Info("faketcp mode is off here", "why", err)
	} else {
		serveKCP("the faketcp port (TCP "+strconv.Itoa(extra.FakeTCP)+")", func() (net.PacketConn, error) {
			return tunnel.ListenFakeTCP(extra.FakeTCP)
		}, tunnel.ProfileFakeTCP)
	}
	if err := tunnel.ICMPSupported(); err != nil {
		log.Info("icmp mode is off here", "why", err)
	} else {
		serveKCP("the icmp mode's socket", func() (net.PacketConn, error) { return tunnel.ListenICMP("", sc.Secret) }, tunnel.ProfileICMP)
	}
	if sc.DNSDomain != "" {
		serveKCP("the dns port (UDP 53)", func() (net.PacketConn, error) {
			pc, err := net.ListenPacket("udp", ":53")
			if err != nil {
				return nil, err
			}
			return tunnel.ListenDNS(pc, sc.DNSDomain), nil
		}, tunnel.ProfileDNSServer)
	}

	var l net.Listener
	if !keepTrying(ctx, log, "the tunnel port "+sc.Listen, func() (err error) {
		l, err = net.Listen("tcp", sc.Listen)
		return err
	}) {
		return nil
	}
	log.Info("server is up", "listen", sc.Listen, "kcp", extra.KCP, "hop", fmt.Sprintf("%d-%d", extra.HopLo, extra.HopHi), "faketcp", extra.FakeTCP, "dns", sc.DNSDomain != "", "camo", s.Camo)
	go func() {
		<-ctx.Done()
		s.Close()
	}()
	if err := s.Serve(l, cert); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

// listening is what the server should be listening on, for `pol status`.
func listening(sc *config.Server, e config.ExtraPorts) []string {
	p := strconv.Itoa(config.PortOf(sc.Listen))
	out := []string{"TCP " + p + " (tls, split, frag, shield, mux, obfs, camo, ws, xhttp, ssh)"}
	if !sc.NoQUIC {
		out = append(out, "UDP "+p+" (quic, turbo)")
	}
	out = append(out, "UDP "+strconv.Itoa(e.KCP)+" (kcp)", fmt.Sprintf("UDP %d-%d (hop)", e.HopLo, e.HopHi))
	if tunnel.FakeTCPSupported() == nil {
		out = append(out, "TCP "+strconv.Itoa(e.FakeTCP)+" (faketcp)")
	}
	if tunnel.ICMPSupported() == nil {
		out = append(out, "ping (icmp)")
	}
	if sc.DNSDomain != "" {
		out = append(out, "UDP 53 (dns for "+sc.DNSDomain+")")
	}
	return out
}

// ---------------------------------------------------------------- relay

// mode is one way to the server, as the relay keeps it.
type mode struct {
	d      relay.Dialer
	status func() tunnel.ModeStatus
	watch  func(context.Context) // keeps it warm once a port uses it; nil if nothing to do
	once   sync.Once
	on     bool
	avail  func() error // why it cannot be used here, if it cannot
}

// tunnels is everything the relay can reach the server through.
type tunnels struct {
	ctx     context.Context
	cancel  context.CancelFunc
	r       *config.Upstream
	log     *slog.Logger
	mu      sync.Mutex
	modes   map[string]*mode
	autos   map[string]*tunnel.Auto
	reverse *tunnel.ReverseListener // nil unless reverse mode is set up and listening
	mux     *tunnel.Client
}

// startTunnels sets up every way to one server; use then warms the modes
// its ports need.
func startTunnels(ctx context.Context, r *config.Upstream, dir string, log *slog.Logger) *tunnels {
	log = log.With("to", r.NameOf())
	ctx, cancel := context.WithCancel(ctx)
	host, _, _ := net.SplitHostPort(r.Server)
	extra := r.Extra.Resolve(config.PortOf(r.Server))
	t := &tunnels{ctx: ctx, cancel: cancel, r: r, log: log, modes: map[string]*mode{}, autos: map[string]*tunnel.Auto{}}
	add := func(name string, d relay.Dialer, status func() tunnel.ModeStatus, watch func(context.Context)) *mode {
		m := &mode{d: d, status: status, watch: watch}
		t.modes[name] = m
		return m
	}

	sni := tunnel.PickSNI(r.SNI, r.Secret, r.Camo)
	t.mux = tunnel.NewClient(r.Server, r.Fingerprint, r.Secret, sni, r.Conns, log)
	tls := tunnel.NewRawClient(r.Server, r.Fingerprint, r.Secret, sni, 2, log)
	splitConns := r.SplitConns
	if splitConns == 0 {
		splitConns = 4
	}
	split := tunnel.NewSplitClient(tls, r.Secret, splitConns)
	quic := tunnel.NewQUICClient(r.Server, r.Fingerprint, r.Secret, sni, log)
	obfs := tunnel.NewObfsClient(r.Server, r.Secret, 1, log)
	wc := tunnel.WSConfig{Server: r.Server, Fingerprint: r.Fingerprint, SNI: sni}
	if r.CDN != nil {
		wc.CDN, wc.CDNAddr, wc.CDNPort = r.CDN.Host, r.CDN.Addr, r.CDN.Port
	}
	ws := tunnel.NewWSClient(wc, r.Secret, 1, log)
	xh := tunnel.NewXHTTPClient(wc, r.Secret, 1, log)
	camo := tunnel.NewCamoClient(r.Server, r.Camo, r.Secret, 1, log)
	ssh := tunnel.NewSSHClient(r.Server, r.Fingerprint, r.Secret, sni, log)
	kcp := tunnel.NewKCPClient(net.JoinHostPort(host, strconv.Itoa(extra.KCP)), r.Secret, log)
	hop := tunnel.NewHopClient(host, extra.HopLo, extra.HopHi, r.Secret, log)
	frag := tunnel.NewFragClient(r.Server, r.Fingerprint, r.Secret, sni, 2, log)
	var speed config.Turbo
	if r.Turbo != nil {
		speed = *r.Turbo
	}
	turbo := tunnel.NewTurboClient(r.Server, r.Fingerprint, r.Secret, sni, speed.Down, speed.Up, log)
	icmp := tunnel.NewICMPClient(host, r.Secret, log)
	ftcp := tunnel.NewFakeTCPClient(host, extra.FakeTCP, r.Secret, log)

	// Every mode keeps connections ready only once a port uses it: kept
	// ready, each costs some traffic a day even with nobody on it. Until
	// then a mode connects when it is needed. tls and split share a pool.
	var tlsOnce sync.Once
	warmTLS := func(ctx context.Context) { tlsOnce.Do(func() { go tls.Watch(ctx) }) }
	add(config.ModeTLS, tls, tls.Status, warmTLS)
	add(config.ModeSplit, split, split.Status, warmTLS)
	add(config.ModeQUIC, quic, quic.Status, quic.Watch)
	add(config.ModeTurbo, turbo, turbo.Status, turbo.Watch)
	add(config.ModeFrag, frag, frag.Status, frag.Watch)
	add(config.ModeICMP, icmp, icmp.Status, icmp.Watch).avail = tunnel.ICMPSupported
	t.addTwin(config.ModeTwin)
	add(config.ModeMux, t.mux, t.mux.Mode, t.mux.Watch)
	add(config.ModeObfs, obfs, obfs.Status, obfs.Watch)
	add(config.ModeCamo, camo, camo.Status, camo.Watch)
	add(config.ModeWS, ws, func() tunnel.ModeStatus {
		st := ws.Status()
		st.Note = viaNote(r)
		return st
	}, ws.Watch)
	var xhOnce sync.Once
	warmXH := func(ctx context.Context) { xhOnce.Do(func() { go xh.Watch(ctx) }) }
	xhStatus := func() tunnel.ModeStatus {
		st := xh.Status()
		st.Note = viaNote(r)
		return st
	}
	add(config.ModeXHTTP, xh, xhStatus, warmXH)
	// The shield modes share tls's and xhttp's connections.
	add(config.ModeShield, tunnel.Shield{L: tls}, tls.Status, warmTLS)
	add(config.ModeShieldCDN, tunnel.Shield{L: xh}, xhStatus, warmXH)
	add(config.ModeSSH, ssh, ssh.Status, ssh.Watch)
	add(config.ModeKCP, kcp, kcp.Status, kcp.Watch)
	add(config.ModeHop, hop, hop.Status, hop.Watch)
	add(config.ModeFakeTCP, ftcp, ftcp.Status, ftcp.Watch).avail = tunnel.FakeTCPSupported
	if r.DNS != nil {
		dns := tunnel.NewDNSClient(r.DNS.Resolver, r.DNS.Domain, r.Secret, log)
		add(config.ModeDNS, dns, func() tunnel.ModeStatus {
			st := dns.Status()
			st.Note = r.DNS.Domain + " via " + r.DNS.Resolver
			return st
		}, dns.Watch)
	}
	direct := tunnel.Direct{Host: host}
	add(config.ModeDirect, direct, direct.Status, nil).on = true

	if r.Reverse != nil {
		if cert, err := certs.Load(dir); err != nil {
			log.Warn("reverse mode: no certificate", "err", err)
		} else {
			go keepTrying(ctx, log, "the reverse port "+r.Reverse.Listen, func() error {
				rl, err := tunnel.ListenReverse(r.Reverse.Listen, cert, r.Secret, log)
				if err != nil {
					return err
				}
				t.mu.Lock()
				t.reverse = rl
				t.mu.Unlock()
				context.AfterFunc(ctx, func() { rl.Close() })
				log.Info("reverse mode listening", "listen", r.Reverse.Listen)
				return nil
			})
		}
	}
	return t
}

func viaNote(r *config.Upstream) string {
	if r.CDN != nil {
		s := "through " + r.CDN.Host
		if r.CDN.Addr != "" {
			s += " at " + r.CDN.Addr
		}
		return s
	}
	return "straight to the server (no CDN set)"
}

// addTwin sets a twin spec up: "twin" or "twin:a,b".
func (t *tunnels) addTwin(spec string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.modes[spec] != nil {
		return
	}
	legs := config.TwinModes(spec)
	tw := &tunnel.Twin{Modes: legs, Log: t.log, Get: func(m string) tunnel.Dialer {
		if d := t.get(m); d != nil {
			return d
		}
		return nil
	}}
	t.modes[spec] = &mode{d: tw, status: func() tunnel.ModeStatus { return tw.Status(t.statusOf) }, watch: func(context.Context) {
		for _, m := range legs {
			t.use([]config.Forward{{Mode: m}})
		}
	}}
}

// statusOf is the status of a mode that makes up half of a twin.
func (t *tunnels) statusOf(name string) tunnel.ModeStatus {
	t.mu.Lock()
	m, rl := t.modes[name], t.reverse
	t.mu.Unlock()
	switch {
	case name == config.ModeReverse && rl != nil:
		return rl.Status()
	case m == nil || (m.avail != nil && m.avail() != nil):
		return tunnel.ModeStatus{Err: name + " is not set up here"}
	}
	return m.status()
}

// get is a mode's dialer, or nil when it cannot be used on this relay.
func (t *tunnels) get(name string) relay.Dialer {
	if name == config.ModeReverse {
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.reverse == nil {
			return nil
		}
		return t.reverse
	}
	t.mu.Lock()
	m := t.modes[name]
	t.mu.Unlock()
	if m == nil || (m.avail != nil && m.avail() != nil) {
		return nil
	}
	return m.d
}

// use warms the modes the ports use and sets up the auto pickers they name.
func (t *tunnels) use(ports []config.Forward) {
	for _, f := range ports {
		name := f.ModeOf()
		if strings.HasPrefix(name, config.ModeAuto) {
			t.mu.Lock()
			_, ok := t.autos[name]
			if !ok {
				a := &tunnel.Auto{Spec: name, Modes: config.AutoModes(name), Get: func(m string) tunnel.Dialer {
					if d := t.get(m); d != nil {
						return d
					}
					return nil
				}, Log: t.log}
				t.autos[name] = a
				go a.Watch(t.ctx)
			}
			t.mu.Unlock()
			continue
		}
		if config.IsTwin(name) {
			t.addTwin(name)
		}
		t.mu.Lock()
		m := t.modes[name]
		t.mu.Unlock()
		if m == nil || m.watch == nil {
			continue
		}
		if m.avail != nil && m.avail() != nil {
			continue
		}
		m.once.Do(func() {
			t.mu.Lock()
			m.on = true
			t.mu.Unlock()
			go m.watch(t.ctx)
		})
	}
}

func (t *tunnels) dialers() map[string]relay.Dialer {
	d := map[string]relay.Dialer{}
	t.mu.Lock()
	names := make([]string, 0, len(t.modes))
	for n := range t.modes {
		names = append(names, n)
	}
	autos := map[string]*tunnel.Auto{}
	for k, a := range t.autos {
		autos[k] = a
	}
	t.mu.Unlock()
	for _, n := range names {
		if x := t.get(n); x != nil {
			d[n] = x
		}
	}
	if x := t.get(config.ModeReverse); x != nil {
		d[config.ModeReverse] = x
	}
	for k, a := range autos {
		d[k] = a
	}
	return d
}

func (t *tunnels) status(r *config.Upstream) []tunnel.ModeStatus {
	var out []tunnel.ModeStatus
	t.mu.Lock()
	autos := make([]*tunnel.Auto, 0, len(t.autos))
	for _, a := range t.autos {
		autos = append(autos, a)
	}
	t.mu.Unlock()
	sort.Slice(autos, func(i, j int) bool { return autos[i].Spec < autos[j].Spec })
	for _, a := range autos {
		st := a.Status()
		st.Mode = a.Spec
		out = append(out, st)
	}
	names := append([]string(nil), config.Modes...)
	t.mu.Lock()
	var twins []string
	for name := range t.modes {
		if strings.HasPrefix(name, config.ModeTwin+":") {
			twins = append(twins, name)
		}
	}
	t.mu.Unlock()
	sort.Strings(twins)
	for _, name := range append(names, twins...) {
		if name == config.ModeAuto {
			continue
		}
		var st tunnel.ModeStatus
		switch name {
		case config.ModeReverse:
			t.mu.Lock()
			rl := t.reverse
			t.mu.Unlock()
			switch {
			case rl != nil:
				st = rl.Status()
			case r.Reverse != nil:
				st = tunnel.ModeStatus{Err: "cannot listen on " + r.Reverse.Listen + " - see `pol logs -e`"}
			default:
				st = tunnel.ModeStatus{Note: "not set up - `pol reverse`"}
			}
		default:
			t.mu.Lock()
			m := t.modes[name]
			on := m != nil && m.on
			t.mu.Unlock()
			switch {
			case m == nil && name == config.ModeDNS:
				st = tunnel.ModeStatus{Note: "not set up - `pol dns`"}
			case m == nil:
				continue
			case m.avail != nil && m.avail() != nil:
				st = tunnel.ModeStatus{Note: "not available here: " + m.avail().Error()}
			default:
				st = m.status()
				if config.IsTwin(name) && !on {
					st = tunnel.ModeStatus{Open: st.Open}
				}
				if !on && !st.Up && st.Err == "" && (st.Note == "" || name == config.ModeTurbo) {
					st.Note = "connects once a port uses it"
				}
			}
		}
		st.Mode = name
		out = append(out, st)
	}
	return out
}

func (t *tunnels) stop() {
	// The reverse port must be free before the new tunnels try to take it.
	t.mu.Lock()
	rl := t.reverse
	t.mu.Unlock()
	if rl != nil {
		rl.Close()
	}
	t.cancel()
	old := t.mux
	// Streams already open on the old tunnels finish on their own.
	time.AfterFunc(time.Minute, old.Close)
}

// fleet is the tunnels to every server abroad, the first one first.
type fleet struct {
	order []string
	by    map[string]*tunnels
}

func startFleet(ctx context.Context, r *config.Relay, dir string, log *slog.Logger) *fleet {
	f := &fleet{by: map[string]*tunnels{}}
	for _, u := range r.Servers() {
		t := startTunnels(ctx, u, dir, log)
		t.use(r.PortsOf(u.NameOf()))
		f.order = append(f.order, u.NameOf())
		f.by[u.NameOf()] = t
	}
	return f
}

// get is a server's tunnels; "" is the first server's.
func (f *fleet) get(name string) *tunnels {
	if name == "" && len(f.order) > 0 {
		name = f.order[0]
	}
	return f.by[name]
}

// dialers is every way out, keyed as config.Forward.Route keys them: the
// first server's by mode alone and by mode@name, the others' by mode@name.
func (f *fleet) dialers() map[string]relay.Dialer {
	out := map[string]relay.Dialer{}
	for i, name := range f.order {
		for k, d := range f.by[name].dialers() {
			out[k+"@"+name] = d
			if i == 0 {
				out[k] = d
			}
		}
	}
	return out
}

func (f *fleet) stop() {
	for _, t := range f.by {
		t.stop()
	}
}

func runRelay(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	started := time.Now().Unix()
	var mu sync.Mutex
	r := cfg.Relay
	fl := startFleet(ctx, r, cfg.Dir(), log)
	mgr := relay.New(fl.dialers(), log)
	mgr.Apply(routed(r))
	// A reverse listener comes up a moment after the rest; hand it to the
	// ports once it is there.
	watchReverse := func(t *tunnels) {
		for range 40 {
			time.Sleep(250 * time.Millisecond)
			if t.get(config.ModeReverse) != nil {
				mu.Lock()
				mgr.SetDialers(fl.dialers())
				mu.Unlock()
				return
			}
		}
	}
	for _, u := range r.Servers() {
		if u.Reverse != nil {
			go watchReverse(fl.get(u.NameOf()))
		}
	}
	modTime := func() time.Time {
		if fi, err := os.Stat(cfg.Path()); err == nil {
			return fi.ModTime()
		}
		return time.Time{}
	}
	lastMod := modTime()

	reload := func() error {
		c, err := config.Load(cfg.Path())
		if err != nil {
			return err
		}
		if c.Role != config.RoleRelay {
			return fmt.Errorf("the configuration is now for a %s - use `pol restart`", c.Role)
		}
		mu.Lock()
		defer mu.Unlock()
		nr := c.Relay
		// Reverse ports must be free before new tunnels try to take them,
		// so what goes is stopped before what comes is started.
		keep := map[string]*config.Upstream{}
		for _, u := range nr.Servers() {
			keep[u.NameOf()] = u
		}
		for name, t := range fl.by {
			if nu, ok := keep[name]; !ok || tunnelChanged(t.r, nu) {
				if ok {
					log.Info("tunnel settings changed, reconnecting", "to", name, "server", nu.Server)
				} else {
					log.Info("server removed", "to", name)
				}
				t.stop()
				delete(fl.by, name)
			}
		}
		nf := &fleet{by: map[string]*tunnels{}}
		for _, u := range nr.Servers() {
			name := u.NameOf()
			t, ok := fl.by[name]
			if !ok {
				t = startTunnels(ctx, u, cfg.Dir(), log)
				if u.Reverse != nil {
					defer func(t *tunnels) { go watchReverse(t) }(t)
				}
			}
			t.r = u
			t.use(nr.PortsOf(name))
			nf.order = append(nf.order, name)
			nf.by[name] = t
		}
		fl = nf
		mgr.SetDialers(fl.dialers())
		mgr.Apply(routed(nr))
		r = nr
		lastMod = modTime()
		return nil
	}

	speed := func(server, name string, mb, streams int) (float64, float64, error) {
		mu.Lock()
		cur := fl.get(server)
		mu.Unlock()
		if cur == nil {
			return 0, 0, errors.New("there is no server named " + server)
		}
		switch {
		case name == config.ModeDirect:
			return 0, 0, errors.New("direct mode goes straight to your service - nothing of pol's to measure")
		case name == config.ModeAuto:
			return 0, 0, errors.New("auto uses the other modes - measure those")
		}
		d := cur.get(name)
		if d == nil {
			switch name {
			case config.ModeReverse:
				return 0, 0, errors.New("reverse mode is not set up (`pol reverse`)")
			case config.ModeDNS:
				return 0, 0, errors.New("dns mode is not set up (`pol dns`)")
			case config.ModeFakeTCP:
				return 0, 0, tunnel.FakeTCPSupported()
			case config.ModeICMP:
				return 0, 0, tunnel.ICMPSupported()
			}
			return 0, 0, errors.New("unknown mode " + name)
		}
		if name == config.ModeDNS {
			mb, streams = 1, 1 // dns is far too slow for the usual test
		}
		return speedTest(d, mb, streams)
	}

	t := &tester{file: best.File(cfg.Dir()), log: log, now: func() (*config.Relay, *fleet) {
		mu.Lock()
		defer mu.Unlock()
		return r, fl
	}}
	go t.schedule(ctx)
	go func() {
		err := ctl.Serve(ctx, func() ctl.Status {
			mu.Lock()
			defer mu.Unlock()
			st := ctl.Status{Role: config.RoleRelay, Version: buildinfo.Version, Started: started, Target: r.Server, Ports: mgr.Status()}
			for _, name := range fl.order {
				t := fl.by[name]
				st.Servers = append(st.Servers, ctl.ServerStatus{Name: name, Target: t.r.Server, Modes: t.status(t.r)})
			}
			if len(st.Servers) > 0 {
				st.Modes = st.Servers[0].Modes
			}
			return st
		}, reload, speed, t.manual)
		if err != nil {
			log.Warn("control socket unavailable", "err", err)
		}
	}()
	log.Info("relay is up", "servers", strings.Join(r.Names(), ", "), "ports", len(r.Ports))

	// Edits made by hand are picked up too, a moment after the file changes.
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			mgr.Close()
			mu.Lock()
			fl.stop()
			mu.Unlock()
			return nil
		case <-tick.C:
			mu.Lock()
			changed := !modTime().Equal(lastMod)
			mu.Unlock()
			if changed {
				if err := reload(); err != nil {
					log.Warn("could not read the changed configuration; keeping the old one", "err", err)
					mu.Lock()
					lastMod = modTime()
					mu.Unlock()
				}
			}
		}
	}
}

// routed is the ports with their server always named, so a port's route
// stays the same when servers are reordered and only changes (cutting its
// users over) when it really goes through another server.
func routed(r *config.Relay) []config.Forward {
	out := make([]config.Forward, len(r.Ports))
	for i, f := range r.Ports {
		f.Server = r.ServerOf(f)
		out[i] = f
	}
	return out
}

// tunnelChanged reports whether a server's tunnels must be rebuilt.
func tunnelChanged(a, b *config.Upstream) bool {
	same := func(x, y any) bool { return fmt.Sprintf("%+v", x) == fmt.Sprintf("%+v", y) }
	if a.Server != b.Server || a.Fingerprint != b.Fingerprint || a.Secret != b.Secret || a.SNI != b.SNI || a.Conns != b.Conns || a.SplitConns != b.SplitConns || a.Camo != b.Camo {
		return true
	}
	return !same(a.CDN, b.CDN) || !same(a.Reverse, b.Reverse) || !same(a.DNS, b.DNS) || !same(a.Turbo, b.Turbo) || a.Extra != b.Extra
}

// speedTest moves mb megabytes each way over streams connections at once
// and returns bits per second down and up.
func speedTest(d relay.Dialer, mb, streams int) (float64, float64, error) {
	per := max(1, mb/streams)
	run := func(f func(context.Context, tunnel.Dialer, int) (int64, error)) (float64, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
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
				n, err := f(ctx, d, per)
				mu.Lock()
				total += n
				if err != nil && first == nil {
					first = err
				}
				mu.Unlock()
			}()
		}
		wg.Wait()
		if first != nil {
			return 0, first
		}
		return float64(total*8) / time.Since(start).Seconds(), nil
	}
	down, err := run(tunnel.SpeedDown)
	if err != nil {
		return 0, 0, err
	}
	up, err := run(tunnel.SpeedUp)
	return down, up, err
}
