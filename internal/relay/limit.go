package relay

import (
	"sync"
	"time"
)

// Limiter caps one direction of one port: every connection on the port
// shares it. TCP waits for its turn; UDP drops what is over, as a slower
// link would.
type Limiter struct {
	mu     sync.Mutex
	rate   float64 // bytes a second
	burst  float64
	tokens float64
	last   time.Time
}

// NewLimiter caps at bps bits a second; nil when bps is 0 (no cap).
func NewLimiter(bps int64) *Limiter {
	if bps <= 0 {
		return nil
	}
	rate := float64(bps) / 8
	// A tenth of a second's worth, and at least a couple of full reads, so
	// one large write does not wait on itself.
	burst := max(rate/10, 128<<10)
	return &Limiter{rate: rate, burst: burst, tokens: burst, last: time.Now()}
}

func (l *Limiter) refill(now time.Time) {
	l.tokens = min(l.burst, l.tokens+now.Sub(l.last).Seconds()*l.rate)
	l.last = now
}

// Wait takes n bytes, sleeping until they fit. Callers queue up in the
// order they came: each takes its share in advance and sleeps it off.
func (l *Limiter) Wait(n int) {
	l.mu.Lock()
	l.refill(time.Now())
	l.tokens -= float64(n)
	var d time.Duration
	if l.tokens < 0 {
		d = time.Duration(-l.tokens / l.rate * float64(time.Second))
	}
	l.mu.Unlock()
	if d > 0 {
		time.Sleep(d)
	}
}

// Allow takes n bytes if they fit now and reports whether they did.
func (l *Limiter) Allow(n int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refill(time.Now())
	if l.tokens < float64(n) {
		return false
	}
	l.tokens -= float64(n)
	return true
}

// limits is a port's caps, one for each direction.
type limits struct {
	bps      int64
	up, down *Limiter
}

func newLimits(bps int64) *limits {
	return &limits{bps: bps, up: NewLimiter(bps), down: NewLimiter(bps)}
}
