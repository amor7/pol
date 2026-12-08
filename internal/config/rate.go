package config

import (
	"fmt"
	"strconv"
	"strings"
)

// ParseRate reads a speed limit and returns bits a second:
//
//	50, 50m, 50mbit, 50mbps  50 megabits a second (megabits when no unit)
//	500k, 500kbit            500 kilobits
//	1.5g, 1gbit              gigabits
//	10MB, 10MB/s             10 megabytes a second (a capital B, or "byte", is bytes)
//	off, 0, none             no limit (0)
func ParseRate(s string) (int64, error) {
	in := strings.TrimSpace(s)
	low := strings.ToLower(in)
	switch low {
	case "off", "none", "0", "no", "unlimited":
		return 0, nil
	}
	i := 0
	for i < len(in) && (in[i] >= '0' && in[i] <= '9' || in[i] == '.') {
		i++
	}
	n, err := strconv.ParseFloat(in[:i], 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%q is not a speed - give it like 50 (Mbit/s), 500k, 1.5g or 10MB", s)
	}
	unit := strings.TrimSpace(in[i:])
	bytes := strings.Contains(unit, "B") || strings.Contains(strings.ToLower(unit), "byte")
	u := strings.ToLower(unit)
	for prev := ""; prev != u; {
		prev = u
		for _, suffix := range []string{"/s", "ps", "bits", "bytes", "bit", "byte", "b"} {
			u = strings.TrimSuffix(u, suffix)
		}
	}
	mult := 1e6
	switch u {
	case "", "m":
	case "k":
		mult = 1e3
	case "g":
		mult = 1e9
	default:
		return 0, fmt.Errorf("%q: unknown unit %q - use k, m or g (bits), or KB, MB, GB (bytes)", s, unit)
	}
	if bytes {
		mult *= 8
	}
	bps := int64(n * mult)
	if bps < 64e3 {
		return 0, fmt.Errorf("%q is too slow to be of use - the least is 64k", s)
	}
	return bps, nil
}

// FormatRate is bits a second as people read speed tests.
func FormatRate(bps int64) string {
	switch {
	case bps <= 0:
		return "no limit"
	case bps >= 1e9:
		return trimZero(float64(bps)/1e9) + " Gbit/s"
	case bps >= 1e6:
		return trimZero(float64(bps)/1e6) + " Mbit/s"
	}
	return trimZero(float64(bps)/1e3) + " kbit/s"
}

func trimZero(f float64) string {
	return strings.TrimSuffix(strings.TrimRight(strconv.FormatFloat(f, 'f', 2, 64), "0"), ".")
}
