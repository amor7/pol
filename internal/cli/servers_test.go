package cli

import "testing"

func TestNewAddress(t *testing.T) {
	for in, want := range map[string]string{
		"5.6.7.8":       "5.6.7.8:443",
		" 5.6.7.8 ":     "5.6.7.8:443",
		"5.6.7.8:8443":  "5.6.7.8:8443",
		"[2001:db8::1]": "[2001:db8::1]:443",
		"example.org":   "example.org:443",
	} {
		got, err := newAddress("1.2.3.4:443", in)
		if err != nil || got != want {
			t.Errorf("newAddress(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "5.6.7.8:0", "5.6.7.8:x", "a b"} {
		if _, err := newAddress("1.2.3.4:443", bad); err == nil {
			t.Errorf("newAddress(%q) accepted", bad)
		}
	}
}
