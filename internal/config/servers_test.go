package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// A configuration written before 1.6 has one server at the top level.
const oldRelay = `{
  "role": "relay",
  "relay": {
    "server": "1.2.3.4:443",
    "fingerprint": "fp",
    "secret": "s",
    "sni": "",
    "conns": 3,
    "ports": [{"listen": 2088, "target": "127.0.0.1:2088", "mode": "tls"}],
    "cdn": {"host": "cdn.example.com"}
  }
}`

func load(t *testing.T, body string) *Config {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestOldConfigStillLoads(t *testing.T) {
	c := load(t, oldRelay)
	r := c.Relay
	if r.Server != "1.2.3.4:443" || r.Conns != 3 || r.CDN == nil || r.CDN.Host != "cdn.example.com" {
		t.Fatalf("first server not read: %+v", r.Upstream)
	}
	if r.Multi() || len(r.Servers()) != 1 || r.NameOf() != MainName {
		t.Fatalf("want one server called main, got %v", r.Names())
	}
	if got := r.ServerOf(r.Ports[0]); got != MainName {
		t.Fatalf("port goes through %q", got)
	}
	if r.Ports[0].Route() != ModeTLS {
		t.Fatalf("route %q", r.Ports[0].Route())
	}
	// Saved again, it keeps the old layout: no names, no servers list.
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(c.Path())
	var raw struct{ Relay map[string]any }
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"servers", "name"} {
		if _, ok := raw.Relay[k]; ok {
			t.Errorf("a one-server config got %q written: %s", k, b)
		}
	}
	if raw.Relay["server"] != "1.2.3.4:443" {
		t.Errorf("server moved: %s", b)
	}
}

func TestSeveralServers(t *testing.T) {
	c := load(t, oldRelay)
	r := c.Relay
	if err := r.CheckName("main"); err == nil {
		t.Fatal("main is taken by the first server")
	}
	for _, bad := range []string{"", "De", "a b", "x/y", strings.Repeat("a", 21)} {
		if r.CheckName(bad) == nil {
			t.Errorf("%q accepted as a name", bad)
		}
	}
	r.More = append(r.More, Upstream{Name: "de", Server: "5.6.7.8:443", Secret: "s2"})
	r.Ports = append(r.Ports, Forward{Listen: 2089, Target: "127.0.0.1:2089", Mode: ModeQUIC, Server: "de"})
	if err := r.CheckName("de"); err == nil {
		t.Fatal("de is taken")
	}
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	c = load(t, mustRead(t, c.Path()))
	r = c.Relay
	if !reflect.DeepEqual(r.Names(), []string{"main", "de"}) {
		t.Fatalf("names %v", r.Names())
	}
	if r.More[0].Conns != 2 {
		t.Errorf("the second server's conns default: %d", r.More[0].Conns)
	}
	if got := r.PortsOf("de"); len(got) != 1 || got[0].Listen != 2089 {
		t.Fatalf("ports of de: %+v", got)
	}
	if r.Ports[1].Route() != "quic@de" {
		t.Fatalf("route %q", r.Ports[1].Route())
	}
	if m, s := SplitRoute("auto:tls,quic@de"); m != "auto:tls,quic" || s != "de" {
		t.Fatalf("split %q %q", m, s)
	}

	// Renaming the first server through Pin/Tidy keeps every port where it was.
	r.Pin()
	r.Name = "nl"
	for i := range r.Ports {
		if r.Ports[i].Server == MainName {
			r.Ports[i].Server = "nl"
		}
	}
	r.Tidy()
	if r.Ports[0].Server != "" || r.ServerOf(r.Ports[0]) != "nl" || r.ServerOf(r.Ports[1]) != "de" {
		t.Fatalf("after rename: %+v", r.Ports)
	}

	// Making de first: ports keep their servers.
	r.Pin()
	r.MakeFirst("de")
	r.Tidy()
	if !reflect.DeepEqual(r.Names(), []string{"de", "nl"}) {
		t.Fatalf("names %v", r.Names())
	}
	if r.ServerOf(r.Ports[0]) != "nl" || r.Ports[1].Server != "" || r.ServerOf(r.Ports[1]) != "de" {
		t.Fatalf("after first: %+v", r.Ports)
	}
	if r.Server != "5.6.7.8:443" || r.More[0].Server != "1.2.3.4:443" || r.More[0].CDN == nil {
		t.Fatalf("settings did not move with the server: %+v %+v", r.Upstream, r.More)
	}

	// Removing the first: the next becomes first, the ports pinned to it follow.
	r.Pin()
	r.Ports = r.Ports[:1] // only nl's port is left
	if err := r.Remove("de"); err != nil {
		t.Fatal(err)
	}
	r.Tidy()
	if r.Multi() || r.NameOf() != "nl" || r.Ports[0].Server != "" {
		t.Fatalf("after remove: %v %+v", r.Names(), r.Ports)
	}
	if r.Remove("nl") == nil {
		t.Fatal("the last server was removed")
	}
}

func mustRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
