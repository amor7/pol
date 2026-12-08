package relay

import (
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	if NewLimiter(0) != nil {
		t.Fatal("0 must mean no limiter")
	}
	l := NewLimiter(8_000_000) // 1 MB a second, 128 KB burst
	start := time.Now()
	for range 32 {
		l.Wait(32 << 10) // 1 MB in all
	}
	if d := time.Since(start); d < 750*time.Millisecond || d > 2*time.Second {
		t.Fatalf("1 MB at 1 MB/s took %v", d)
	}
	l = NewLimiter(8_000_000)
	if !l.Allow(100 << 10) {
		t.Fatal("the burst was refused")
	}
	if l.Allow(100 << 10) {
		t.Fatal("past the burst was allowed")
	}
	time.Sleep(150 * time.Millisecond)
	if !l.Allow(100 << 10) {
		t.Fatal("refilled tokens were refused")
	}
}
