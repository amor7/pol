package cli

import (
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"

	"github.com/amor7/pol/internal/buildinfo"
	"github.com/amor7/pol/internal/config"
	"github.com/amor7/pol/internal/ctl"
)

type item struct {
	label string
	run   func() error
}

// isTerminal reports whether someone is typing at stdin, so plain `pol`
// may open the menu instead of printing the help.
func isTerminal() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// cmdMenu is what plain `pol` opens: the common tasks by number, for
// whoever would rather not remember the commands.
func cmdMenu(path string) error {
	for {
		cfg, _ := config.Load(path)
		items, head := menuFor(path, cfg)
		fmt.Println()
		fmt.Println("   " + bold("pol") + " " + dim(buildinfo.Version) + "  " + head)
		fmt.Println()
		for i, it := range items {
			fmt.Printf("   %s %s\n", cyan(fmt.Sprintf("%2d)", i+1)), it.label)
		}
		fmt.Printf("   %s %s\n", cyan(" 0)"), "Exit")
		fmt.Println()
		choice := ask("Choose:", "")
		if inputClosed {
			fmt.Println()
			return nil
		}
		if choice == "0" || choice == "q" || choice == "" {
			if choice == "" {
				continue
			}
			return nil
		}
		var n int
		if _, err := fmt.Sscan(choice, &n); err != nil || n < 1 || n > len(items) {
			warnf("choose a number from the list")
			continue
		}
		fmt.Println()
		if err := items[n-1].run(); err != nil {
			errf("%v", err)
		}
		if _, err := os.Stat(binPath); err != nil && runtime.GOOS == "linux" {
			return nil // uninstalled
		}
		fmt.Println()
		ask(dim("Press Enter to go back to the menu"), "")
	}
}

func menuFor(path string, cfg *config.Config) ([]item, string) {
	if cfg == nil {
		return []item{
			{"Set up this machine as the " + bold("server") + " (abroad, where your services run)", func() error { return cmdSetup(path, []string{config.RoleServer}) }},
			{"Set up this machine as the " + bold("relay") + " (Iran, where users connect)", func() error { return cmdSetup(path, []string{config.RoleRelay}) }},
		}, yellow("not set up yet")
	}
	state := red("stopped")
	if _, err := ctl.Get(); err == nil {
		state = green("running")
	}
	common := []item{
		{"Logs (live - Ctrl+C to stop)", func() error { return followLogs() }},
		{"Restart", func() error { return cmdService("restart") }},
		{startStopLabel(state), func() error {
			if _, err := ctl.Get(); err == nil {
				return cmdService("stop")
			}
			return cmdService("start")
		}},
		{"Speed up the network (BBR)", cmdTune},
		{"Update pol", func() error { return cmdUpdate(nil) }},
		{"Set up again", func() error { return cmdSetup(path, nil) }},
		{red("Uninstall"), func() error { return cmdUninstall(path) }},
	}
	if cfg.Role == config.RoleServer {
		return append([]item{
			{"Status", func() error { return cmdStatus(path, nil) }},
			{"Show the token for the Iran server", func() error { return cmdToken(path, nil) }},
			{"Make a new token (old relays stop working)", func() error { return cmdToken(path, []string{"--new"}) }},
			{"Reverse mode: link a relay (paste its `pol reverse` token)", func() error {
				t := ask("Token from `pol reverse` on the relay (pol1r_...):", "")
				if strings.TrimSpace(t) == "" {
					return nil
				}
				return cmdLink(path, []string{t})
			}},
			{"Middle hop: pass everything on to another server (pol via)", func() error {
				t := ask("Token of the server behind this one (pol1_..., off to stop):", "")
				if strings.TrimSpace(t) == "" {
					return cmdVia(path, nil)
				}
				return cmdVia(path, []string{t})
			}},
			{"Camo: the website whose TLS is borrowed", func() error {
				site := ask("Website (empty keeps the current one):", "")
				if strings.TrimSpace(site) == "" {
					return cmdCamo(path, nil)
				}
				return cmdCamo(path, []string{site})
			}},
			{"DNS mode (emergency, slow): answer for a domain", func() error {
				d := ask("Domain whose NS points at this server (off to stop):", "")
				if strings.TrimSpace(d) == "" {
					return cmdDNS(path, nil)
				}
				return cmdDNS(path, []string{d})
			}},
			{"Reverse mode: unlink relays", func() error {
				for _, l := range cfg.Server.Links {
					info("linked: %s", l.Addr)
				}
				if len(cfg.Server.Links) == 0 {
					info("no relays linked")
					return nil
				}
				a := ask("Address to unlink (or all):", "")
				if strings.TrimSpace(a) == "" {
					return nil
				}
				return cmdUnlink(path, []string{a})
			}},
			{"This server's IP changed: point the token at the new one", func() error {
				ip := strings.TrimSpace(ask("New IP (auto = find it):", "auto"))
				return cmdIP(path, []string{ip})
			}},
		}, common...), "server · " + state
	}
	r := cfg.Relay
	// on asks which server a setting is for, when there are several.
	on := func(args []string) ([]string, bool) {
		name, ok := askServer(r, "Which server?")
		if !ok {
			return nil, false
		}
		if name != "" {
			args = append(args, "--server", name)
		}
		return args, true
	}
	servers := []item{
		{"Servers abroad: list, " + bold("add another") + ", move ports, new IP, remove", func() error { return serversMenu(path) }},
		{"Speed limit for ports", func() error {
			if err := cmdList(path); err != nil {
				return err
			}
			fmt.Println()
			spec := ask("Ports to limit:", "")
			if strings.TrimSpace(spec) == "" {
				return nil
			}
			v := ask("Most speed, shared by the port's users (50 = 50 Mbit/s; 500k, 1g, 10MB; off = no limit):", "")
			if strings.TrimSpace(v) == "" {
				return nil
			}
			return cmdLimit(path, append(strings.Fields(spec), v))
		}},
		{"Turbo mode: its speed", func() error {
			args, ok := on(nil)
			if !ok {
				return nil
			}
			if err := cmdTurbo(path, args); err != nil {
				return err
			}
			v := strings.Fields(ask("Download and upload in Mbit/s, e.g. 100 50 (empty keeps it):", ""))
			if len(v) == 0 {
				return nil
			}
			return cmdTurbo(path, append(v, args...))
		}},
	}
	return append([]item{
		{"Status", func() error { return cmdStatus(path, nil) }},
		{"Add ports", func() error {
			spec := ask("Ports to add (e.g. 2088, 2088:443, 2080-2085, or several with spaces):", "")
			if strings.TrimSpace(spec) == "" {
				return nil
			}
			server, ok := askServer(r, "Through which server?")
			if !ok {
				return nil
			}
			fmt.Println()
			fmt.Println("   1) TCP   2) UDP   3) both")
			proto := ask("Protocol:", "1")
			mode, ok := askMode()
			if !ok {
				return nil
			}
			args := append(strings.Fields(spec), "--mode", mode)
			if server != "" {
				args = append(args, "--server", server)
			}
			switch proto {
			case "2":
				args = append(args, "--udp")
			case "3":
				args = append(args, "--both")
			}
			return cmdAdd(path, args)
		}},
		{"Remove ports", func() error {
			if err := cmdList(path); err != nil {
				return err
			}
			fmt.Println()
			spec := ask("Ports to remove:", "")
			if strings.TrimSpace(spec) == "" {
				return nil
			}
			return cmdDel(path, strings.Fields(spec))
		}},
		{"List ports", func() error { return cmdList(path) }},
		{"Change the tunnel mode of ports", func() error {
			if err := cmdList(path); err != nil {
				return err
			}
			fmt.Println()
			spec := ask("Ports to change:", "")
			if strings.TrimSpace(spec) == "" {
				return nil
			}
			mode, ok := askMode()
			if !ok {
				return nil
			}
			return cmdMode(path, append(strings.Fields(spec), mode))
		}},
		{bold("Find the best tunnel") + " (tests every mode: ping and speed)", func() error { return bestMenu(path) }},
		{"Ping through the tunnel", func() error { return cmdPing(path, nil) }},
		{"All tunnel modes, what each is for and costs", cmdModes},
	}, append([]item{
		{"Reverse mode: set up (prints a line for the server)", func() error {
			args, ok := on(nil)
			if !ok {
				return nil
			}
			return cmdReverse(path, args)
		}},
		{"Camo: the website whose TLS is borrowed", func() error {
			args, ok := on(nil)
			if !ok {
				return nil
			}
			site := ask("Website (empty keeps the current one):", "")
			if strings.TrimSpace(site) != "" {
				args = append(args, site)
			}
			return cmdCamo(path, args)
		}},
		{"SNI: the server name the tunnel's TLS shows", func() error {
			args, ok := on(nil)
			if !ok {
				return nil
			}
			d := ask("Domain (best one of yours pointing at the server; default = automatic; empty keeps it):", "")
			if strings.TrimSpace(d) != "" {
				args = append(args, d)
			}
			return cmdSNI(path, args)
		}},
		{"DNS mode (emergency, slow): set up", func() error {
			args, ok := on(nil)
			if !ok {
				return nil
			}
			d := ask("Domain whose NS points at the server (off to stop):", "")
			if strings.TrimSpace(d) == "" {
				return nil
			}
			res := ask("A resolver this server can reach:", "8.8.8.8")
			return cmdDNS(path, append(args, d, "--resolver", res))
		}},
		{"CDN for ws and xhttp modes (Cloudflare)", func() error {
			name, ok := askServer(r, "Which server?")
			if !ok {
				return nil
			}
			u := r.Lookup(name)
			cur := ""
			if u.CDN != nil {
				cur = u.CDN.Host
			}
			d := ask("Domain on Cloudflare pointing at the server (off to stop):", cur)
			if strings.TrimSpace(d) == "" {
				return nil
			}
			args := []string{d}
			if name != "" {
				args = append(args, "--server", name)
			}
			return cmdCDN(path, args)
		}},
	}, append(servers, common...)...)...), "relay · " + state + serversHead(r)
}

func startStopLabel(state string) string {
	if strings.Contains(state, "running") {
		return "Stop"
	}
	return "Start"
}

// followLogs shows the live log until Ctrl+C, which ends the log and not
// the menu.
func followLogs() error {
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt)
	defer signal.Stop(c)
	_ = cmdLogs([]string{"-f"})
	return nil
}

// serversHead names the servers in the menu's head line when there are
// several.
func serversHead(r *config.Relay) string {
	if !r.Multi() {
		return ""
	}
	return dim(" · servers: " + strings.Join(r.Names(), ", "))
}

// serversMenu is the relay's servers abroad: one relay can tunnel to
// several, each port through the one it names.
func serversMenu(path string) error {
	cfg, err := loadRelay(path)
	if err != nil {
		return err
	}
	r := cfg.Relay
	if err := cmdServerList(path); err != nil {
		return err
	}
	items := []item{
		{"Add another server abroad (paste its token)", func() error { return cmdServerAdd(path, nil) }},
		{"A server's IP changed (same machine): give the new IP", func() error {
			name, ok := askServer(r, "Which server?")
			if !ok {
				return nil
			}
			ip := strings.TrimSpace(ask("New IP (or ip:port if the tunnel port changed too):", ""))
			if ip == "" {
				return nil
			}
			return cmdServerIP(path, []string{r.Lookup(name).NameOf(), ip})
		}},
		{"A server was set up again or replaced: give its new token", func() error {
			name, ok := askServer(r, "Which server?")
			if !ok {
				return nil
			}
			t := strings.TrimSpace(ask("Its new token (pol1_...):", ""))
			if t == "" {
				return nil
			}
			return cmdServerToken(path, []string{r.Lookup(name).NameOf(), t})
		}},
	}
	if r.Multi() {
		items = append(items,
			item{"Move ports to another server", func() error {
				fmt.Println()
				fmt.Println(portTable(r, nil))
				fmt.Println()
				spec := ask("Ports to move:", "")
				if strings.TrimSpace(spec) == "" {
					return nil
				}
				name, ok := askServer(r, "Move them to:")
				if !ok {
					return nil
				}
				return cmdServerMove(path, append(strings.Fields(spec), name))
			}},
			item{"Rename a server", func() error {
				name, ok := askServer(r, "Which server?")
				if !ok {
					return nil
				}
				n := strings.TrimSpace(ask("New name:", ""))
				if n == "" {
					return nil
				}
				return cmdServerRename(path, []string{name, n})
			}},
			item{"Choose the first server (ports added without one go through it)", func() error {
				name, ok := askServer(r, "Which server?")
				if !ok {
					return nil
				}
				return cmdServerFirst(path, []string{name})
			}},
			item{red("Remove a server"), func() error {
				name, ok := askServer(r, "Which server to remove?")
				if !ok {
					return nil
				}
				return cmdServerDel(path, []string{name})
			}},
		)
	}
	fmt.Println()
	for i, it := range items {
		fmt.Printf("   %s %s\n", cyan(fmt.Sprintf("%2d)", i+1)), it.label)
	}
	fmt.Printf("   %s %s\n", cyan(" 0)"), "Back")
	fmt.Println()
	var n int
	if _, err := fmt.Sscan(ask("Choose:", "0"), &n); err != nil || n < 1 || n > len(items) {
		return nil
	}
	fmt.Println()
	return items[n-1].run()
}
