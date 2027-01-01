// Package config reads and writes /etc/pol/config.json.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// DefaultPath is where the service and the command line look.
const DefaultPath = "/etc/pol/config.json"

// Roles.
const (
	RoleServer = "server" // abroad: where the forwarded services run
	RoleRelay  = "relay"  // Iran: where users connect
)

type Config struct {
	Role   string  `json:"role"`
	Server *Server `json:"server,omitempty"`
	Relay  *Relay  `json:"relay,omitempty"`

	path string
}

// Server is the end the tunnel arrives at.
type Server struct {
	Listen   string `json:"listen"`    // tunnel port, e.g. ":443"
	PublicIP string `json:"public_ip"` // what join tokens point relays at
	Secret   string `json:"secret"`
	SNI      string `json:"sni"` // the server name relays announce
	// AnyTarget lets relays reach other machines, not only this one.
	AnyTarget bool `json:"any_target,omitempty"`
	// NoQUIC stops the server answering quic mode on the tunnel port's
	// number over UDP.
	NoQUIC bool `json:"no_quic,omitempty"`
	// Links are relays the server keeps reverse-mode connections open to.
	Links []Link `json:"links,omitempty"`
	// Camo is the real website camo mode borrows the TLS of.
	Camo string `json:"camo,omitempty"`
	// DNSDomain, when set, makes the server answer dns mode for names under
	// it on UDP 53; its NS record must point at this server.
	DNSDomain string `json:"dns_domain,omitempty"`
	// Next, when set, makes this server a middle hop: it passes everything
	// on to the server in this token (`pol via`).
	Next *Next `json:"next,omitempty"`
	// Ports moves the extra ports the UDP and raw modes use.
	Extra ExtraPorts `json:"extra_ports,omitempty"`
}

// Next is the server a middle hop passes everything on to.
type Next struct {
	Token string `json:"token"`
	Mode  string `json:"mode,omitempty"` // how to reach it; tls if empty
}

// Link is a relay to keep reverse connections to (`pol link`).
type Link struct {
	Addr        string `json:"addr"`
	Fingerprint string `json:"fingerprint"`
	SNI         string `json:"sni,omitempty"`
}

// Relay is the end users connect to. It tunnels to one or more servers
// abroad: the first one's settings sit at the top level, where versions
// before 1.6 kept them, and the others are in More.
type Relay struct {
	Upstream
	Ports []Forward `json:"ports"`
	// More are the other servers abroad (`pol server add`).
	More []Upstream `json:"servers,omitempty"`
	// BestEvery tests every mode to every server each this many hours and
	// keeps the results (`pol best --every`); 0 is never.
	BestEvery int `json:"best_every_hours,omitempty"`
}

// Upstream is one server abroad and how the relay reaches it.
type Upstream struct {
	// Name tells the servers apart; the first one is "main" if unnamed.
	Name        string `json:"name,omitempty"`
	Server      string `json:"server"` // host:port of the tunnel
	Fingerprint string `json:"fingerprint"`
	Secret      string `json:"secret"`
	SNI         string `json:"sni"`
	Conns       int    `json:"conns"` // parallel tunnel connections
	// SplitConns is how many connections the split mode spreads each user
	// connection over (default 4).
	SplitConns int `json:"split_conns,omitempty"`
	// CDN, when set, sends the ws mode through a CDN such as Cloudflare.
	CDN *CDN `json:"cdn,omitempty"`
	// Reverse, when set, makes the relay accept the server's reverse-mode
	// connections.
	Reverse *Reverse `json:"reverse,omitempty"`
	// Camo is the website whose TLS camo mode borrows; it must be the same
	// as the server's.
	Camo string `json:"camo,omitempty"`
	// DNS sets up dns mode.
	DNS *DNS `json:"dns,omitempty"`
	// Turbo is turbo mode's speed; nil for the defaults.
	Turbo *Turbo `json:"turbo,omitempty"`
	// Ports moves the extra ports the UDP and raw modes use; they follow
	// the server's tunnel port unless set.
	Extra ExtraPorts `json:"extra_ports,omitempty"`
}

// MainName is the first server's name when it was not given one.
const MainName = "main"

// NameOf is the server's name, "main" for an unnamed first server.
func (u *Upstream) NameOf() string {
	if u.Name == "" {
		return MainName
	}
	return u.Name
}

// Servers is every server abroad, the first one first.
func (r *Relay) Servers() []*Upstream {
	out := []*Upstream{&r.Upstream}
	for i := range r.More {
		out = append(out, &r.More[i])
	}
	return out
}

// Multi reports whether the relay tunnels to more than one server.
func (r *Relay) Multi() bool { return len(r.More) > 0 }

// Lookup finds a server by name; "" is the first one.
func (r *Relay) Lookup(name string) *Upstream {
	if name == "" {
		return &r.Upstream
	}
	for _, u := range r.Servers() {
		if strings.EqualFold(u.NameOf(), name) {
			return u
		}
	}
	return nil
}

// Names is every server's name, in order.
func (r *Relay) Names() []string {
	var out []string
	for _, u := range r.Servers() {
		out = append(out, u.NameOf())
	}
	return out
}

// ServerOf is the name of the server a port goes through.
func (r *Relay) ServerOf(f Forward) string {
	if f.Server == "" {
		return r.NameOf()
	}
	if u := r.Lookup(f.Server); u != nil {
		return u.NameOf()
	}
	return f.Server
}

// PortsOf is the ports that go through the named server.
func (r *Relay) PortsOf(name string) []Forward {
	var out []Forward
	for _, f := range r.Ports {
		if strings.EqualFold(r.ServerOf(f), name) {
			out = append(out, f)
		}
	}
	return out
}

// Pin writes every port's server name out, so servers can be reordered,
// renamed or removed without ports changing server; Tidy undoes it.
func (r *Relay) Pin() {
	for i := range r.Ports {
		r.Ports[i].Server = r.ServerOf(r.Ports[i])
	}
}

// Tidy leaves the server out of ports that go through the first one, as
// versions before 1.6 had them.
func (r *Relay) Tidy() {
	for i := range r.Ports {
		if strings.EqualFold(r.Ports[i].Server, r.NameOf()) {
			r.Ports[i].Server = ""
		}
	}
}

// Remove takes a server out; the next one becomes first if it was first.
// Pin first: ports naming no server would move to the new first one.
func (r *Relay) Remove(name string) error {
	if !r.Multi() {
		return errors.New("the relay needs at least one server")
	}
	if strings.EqualFold(r.NameOf(), name) {
		r.Upstream, r.More = r.More[0], r.More[1:]
	} else {
		i := -1
		for j := range r.More {
			if strings.EqualFold(r.More[j].NameOf(), name) {
				i = j
			}
		}
		if i < 0 {
			return fmt.Errorf("there is no server named %q", name)
		}
		r.More = append(r.More[:i], r.More[i+1:]...)
	}
	if len(r.More) == 0 {
		r.More = nil
	}
	return nil
}

// MakeFirst moves a server to the front. Pin first.
func (r *Relay) MakeFirst(name string) {
	for i := range r.More {
		if strings.EqualFold(r.More[i].NameOf(), name) {
			old := r.Upstream
			old.Name = old.NameOf()
			rest := append([]Upstream{old}, r.More[:i]...)
			rest = append(rest, r.More[i+1:]...)
			r.Upstream, r.More = r.More[i], rest
			return
		}
	}
}

// CheckName says what is wrong with a new server name, if anything.
func (r *Relay) CheckName(name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	if r.Lookup(name) != nil {
		return fmt.Errorf("there is already a server named %q", name)
	}
	return nil
}

// ValidName says what is wrong with a server name's spelling, if anything.
func ValidName(name string) error {
	if name == "" {
		return errors.New("give the server a name, like de or germany")
	}
	if len(name) > 20 {
		return errors.New("keep the name to 20 letters at most")
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return fmt.Errorf("%q: use small English letters, digits, - and _ only", name)
		}
	}
	return nil
}

// DNS is the relay's side of dns mode.
type DNS struct {
	Domain   string `json:"domain"`   // the name the server answers for
	Resolver string `json:"resolver"` // a resolver this relay can reach, host or host:port
}

// ExtraPorts are the ports beside the tunnel port; zero means "the default,
// counted from the tunnel port".
type ExtraPorts struct {
	KCP     int `json:"kcp,omitempty"`      // UDP, tunnel port + 1
	FakeTCP int `json:"faketcp,omitempty"`  // TCP (raw), tunnel port + 2
	HopLo   int `json:"hop_from,omitempty"` // UDP range, tunnel port + 10
	HopHi   int `json:"hop_to,omitempty"`   //   to tunnel port + 29
}

// Resolve fills in the defaults counted from the tunnel port.
func (e ExtraPorts) Resolve(tunnelPort int) ExtraPorts {
	if e.KCP == 0 {
		e.KCP = tunnelPort + 1
	}
	if e.FakeTCP == 0 {
		e.FakeTCP = tunnelPort + 2
	}
	if e.HopLo == 0 || e.HopHi < e.HopLo {
		e.HopLo, e.HopHi = tunnelPort+10, tunnelPort+29
	}
	return e
}

// PortOf is the port number in a host:port or :port.
func PortOf(hostport string) int {
	_, p, err := net.SplitHostPort(hostport)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(p)
	return n
}

// Turbo is the speed turbo mode sends at, whatever the line loses, shared
// by all its users.
type Turbo struct {
	Down int `json:"down_mbit,omitempty"`
	Up   int `json:"up_mbit,omitempty"`
}

// CDN is the domain a CDN serves the server under, for the ws mode.
type CDN struct {
	Host string `json:"host"`           // the domain, proxied by the CDN to the server
	Addr string `json:"addr,omitempty"` // an IP or name to reach the CDN at; the domain if empty
	Port int    `json:"port,omitempty"` // 443 if empty
}

// Reverse is the relay's side of the reverse mode.
type Reverse struct {
	Listen   string `json:"listen"`    // e.g. ":8444"
	PublicIP string `json:"public_ip"` // what the server connects to
}

// Forward sends what arrives on Listen to Target on the server's side.
type Forward struct {
	Listen int    `json:"listen"`
	Target string `json:"target"` // host:port as the server sees it
	Mode   string `json:"mode,omitempty"`
	Proto  string `json:"proto,omitempty"` // "udp", or empty for TCP
	// Server is the name of the server abroad the port goes through;
	// empty is the first one.
	Server string `json:"server,omitempty"`
	// Limit caps the port's speed, in bits a second each way, shared by
	// all its users; 0 is no cap.
	Limit int64 `json:"limit,omitempty"`
}

// Route is what the relay looks the port's way out up by: its mode, and
// the server when it is not the first.
func (f Forward) Route() string {
	if f.Server == "" {
		return f.ModeOf()
	}
	return f.ModeOf() + "@" + f.Server
}

// SplitRoute undoes Route.
func SplitRoute(route string) (mode, server string) {
	mode, server, _ = strings.Cut(route, "@")
	return mode, server
}

// UDP reports whether the forward carries UDP.
func (f Forward) UDP() bool { return f.Proto == "udp" }

// ProtoName is "tcp" or "udp".
func (f Forward) ProtoName() string {
	if f.UDP() {
		return "udp"
	}
	return "tcp"
}

// Key tells forwards apart: a port number can be forwarded for TCP and UDP.
func (f Forward) Key() string { return strconv.Itoa(f.Listen) + "/" + f.ProtoName() }

// Load reads the file at path.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("pol is not set up on this machine yet - run `pol setup`")
		}
		return nil, err
	}
	c := &Config{path: path}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	switch c.Role {
	case RoleServer:
		if c.Server == nil {
			return nil, fmt.Errorf("%s: server section missing", path)
		}
	case RoleRelay:
		if c.Relay == nil {
			return nil, fmt.Errorf("%s: relay section missing", path)
		}
		for _, u := range c.Relay.Servers() {
			if u.Conns <= 0 {
				u.Conns = 2
			}
		}
	default:
		return nil, fmt.Errorf("%s: unknown role %q", path, c.Role)
	}
	return c, nil
}

// New starts an empty configuration that Save writes to path.
func New(path string) *Config { return &Config{path: path} }

// Path is the file this configuration lives in.
func (c *Config) Path() string { return c.path }

// Dir holds the certificate next to the configuration.
func (c *Config) Dir() string { return filepath.Dir(c.path) }

// Save writes the file atomically, readable by root only (it holds the secret).
func (c *Config) Save() error {
	if c.Relay != nil {
		sort.Slice(c.Relay.Ports, func(i, j int) bool { return c.Relay.Ports[i].Listen < c.Relay.Ports[j].Listen })
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return err
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.path)
}

// Find finds the forward listening on n for proto ("tcp" or "udp").
func (r *Relay) Find(n int, proto string) (int, bool) {
	for i, f := range r.Ports {
		if f.Listen == n && f.ProtoName() == proto {
			return i, true
		}
	}
	return 0, false
}

// ParseForwards reads what `pol add` is given:
//
//	2088              port 2088 here to port 2088 on the server
//	2088:443          port 2088 here to port 443 on the server
//	2088:10.0.0.5:443 port 2088 here to another machine the server can reach
//	2080-2085         each port in the range to the same port on the server
//	443/udp           a UDP port (any of the above can end in /udp)
//
// Several can be given at once, separated by spaces or commas.
func ParseForwards(args []string) ([]Forward, error) {
	var out []Forward
	for _, a := range args {
		for _, spec := range strings.FieldsFunc(a, func(r rune) bool { return r == ',' || r == ' ' }) {
			fs, err := parseForward(spec)
			if err != nil {
				return nil, err
			}
			out = append(out, fs...)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no port given")
	}
	return out, nil
}

func parseForward(spec string) ([]Forward, error) {
	proto := ""
	if s, ok := strings.CutSuffix(spec, "/udp"); ok {
		spec, proto = s, "udp"
	} else if s, ok := strings.CutSuffix(spec, "/tcp"); ok {
		spec = s
	}
	fs, err := parsePorts(spec)
	for i := range fs {
		fs[i].Proto = proto
	}
	return fs, err
}

func parsePorts(spec string) ([]Forward, error) {
	listen, target, hasTarget := strings.Cut(spec, ":")
	if lo, hi, isRange := strings.Cut(listen, "-"); isRange {
		if hasTarget {
			return nil, fmt.Errorf("%q: a range forwards each port to the same port; it cannot take a target", spec)
		}
		a, err1 := port(lo)
		b, err2 := port(hi)
		if err1 != nil || err2 != nil || b < a {
			return nil, fmt.Errorf("%q is not a port range", spec)
		}
		if b-a >= 1000 {
			return nil, fmt.Errorf("%q: at most 1000 ports in one range", spec)
		}
		out := make([]Forward, 0, b-a+1)
		for p := a; p <= b; p++ {
			out = append(out, Forward{Listen: p, Target: net.JoinHostPort("127.0.0.1", strconv.Itoa(p))})
		}
		return out, nil
	}
	l, err := port(listen)
	if err != nil {
		return nil, fmt.Errorf("%q: %w", spec, err)
	}
	f := Forward{Listen: l, Target: net.JoinHostPort("127.0.0.1", strconv.Itoa(l))}
	if hasTarget {
		if t, err := port(target); err == nil {
			f.Target = net.JoinHostPort("127.0.0.1", strconv.Itoa(t))
		} else {
			host, p, err := net.SplitHostPort(target)
			if err != nil || host == "" {
				return nil, fmt.Errorf("%q: the target must be a port or host:port", spec)
			}
			if _, err := port(p); err != nil {
				return nil, fmt.Errorf("%q: %w", spec, err)
			}
			f.Target = net.JoinHostPort(host, p)
		}
	}
	return []Forward{f}, nil
}

func port(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("%q is not a port (1-65535)", s)
	}
	return n, nil
}
