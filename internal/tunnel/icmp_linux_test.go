package tunnel

import (
	"os/exec"
	"strings"
	"testing"
)

// The rule that keeps the kernel from answering pol's pings comes with the
// server and goes with it, and ordinary pings are still answered.
func TestICMPRule(t *testing.T) {
	t.Run("icmp", func(t *testing.T) {
		if ICMPSupported() != nil {
			t.Skip("needs root")
		}
		if exec.Command("iptables", "-t", "raw", "-S").Run() != nil {
			t.Skip("no iptables")
		}
		rule := func() bool {
			out, _ := exec.Command("iptables", "-t", "raw", "-S", "OUTPUT").Output()
			return strings.Contains(string(out), "129:65535")
		}
		pc, err := ListenICMP("127.0.0.1", "s")
		if err != nil {
			t.Fatal(err)
		}
		if !rule() {
			pc.Close()
			t.Fatal("no rule")
		}
		if out, err := exec.Command("ping", "-c", "1", "-W", "2", "127.0.0.1").CombinedOutput(); err != nil {
			t.Errorf("ping: %s", out)
		}
		if exec.Command("ping", "-c", "1", "-W", "1", "-s", "900", "127.0.0.1").Run() == nil {
			t.Error("the kernel still answers large pings")
		}
		pc.Close()
		if rule() {
			t.Error("the rule was left behind")
		}
	})
}
