package config

import "testing"

func TestParseRate(t *testing.T) {
	good := map[string]int64{
		"50": 50e6, "50m": 50e6, "50mbit": 50e6, "50Mbps": 50e6, "50 mbit/s": 50e6, "50mbits": 50e6,
		"500k": 500e3, "500kbps": 500e3, "1.5g": 1.5e9, "1gbit": 1e9,
		"10MB": 80e6, "10MB/s": 80e6, "2 mbyte": 16e6, "off": 0, "0": 0,
	}
	for in, want := range good {
		got, err := ParseRate(in)
		if err != nil || got != want {
			t.Errorf("ParseRate(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "fast", "-5", "50x", "10k" /* too slow */, "m"} {
		if _, err := ParseRate(bad); err == nil {
			t.Errorf("ParseRate(%q) accepted", bad)
		}
	}
	for bps, want := range map[int64]string{50e6: "50 Mbit/s", 1.5e9: "1.5 Gbit/s", 500e3: "500 kbit/s", 0: "no limit", 12_500_000: "12.5 Mbit/s"} {
		if got := FormatRate(bps); got != want {
			t.Errorf("FormatRate(%d) = %q, want %q", bps, got, want)
		}
	}
}
