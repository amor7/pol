package tunnel

import (
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

// The turbo mode: quic mode at a speed the relay's owner sets. Ordinary
// congestion control (quic's, and the kernel's for every TCP mode) takes
// lost packets for a full line and slows down; on a path that loses packets
// whatever the speed, that leaves a fraction of what the line can carry.
// Turbo sends at the set speed regardless, and a little faster to make up
// for what is lost. Set above what the line carries it only adds loss, so
// the speed is the owner's to choose.
//
// It shares quic mode's port. Once connected, the relay asks the server for
// its download speed with the target @turbo:<Mbit/s>.

const (
	turboPrefix = "@turbo:"
	// The speeds used until `pol turbo` sets others, in Mbit/s.
	TurboDown = 100
	TurboUp   = 50
	TurboMax  = 10000
)

// NewTurboClient is the turbo mode's relay side: down and up in Mbit/s, 0
// for the defaults.
func NewTurboClient(server, fingerprint, secret, sni string, down, up int, log *slog.Logger) *QUICClient {
	if down <= 0 {
		down = TurboDown
	}
	if up <= 0 {
		up = TurboUp
	}
	q := NewQUICClient(server, fingerprint, secret, sni, log)
	q.name, q.down, q.up = "turbo", down, up
	return q
}

// startTurbo sets the speed of both ends of a new connection.
func (q *QUICClient) startTurbo(c *quic.Conn) error {
	c.SetCongestionControl(newFixedRate(q.up))
	st, err := c.OpenStream()
	if err != nil {
		return err
	}
	qs := &quicStream{Stream: st, conn: c}
	defer qs.Close()
	target := turboPrefix + strconv.Itoa(q.down)
	err = startLine(qs, "POL1 "+q.secret+" "+target, target)
	if errors.Is(err, ErrRejected) {
		return errors.New("the server does not know turbo mode - update it with `pol update`")
	}
	return err
}

// turboRate sets a connection's sending speed when target asks for it; ok
// says whether it did.
func turboRate(c *quic.Conn, target string) (ok bool) {
	v, is := strings.CutPrefix(target, turboPrefix)
	if !is {
		return false
	}
	mbit, err := strconv.Atoi(v)
	if err != nil || mbit < 1 {
		return false
	}
	c.SetCongestionControl(newFixedRate(min(mbit, TurboMax)))
	return true
}

// fixedRate is a congestion control that does not control: it paces packets
// at a set rate, raised by the share lately lost (to a quarter more at
// most, so a line that is simply full is not flooded further).
type fixedRate struct {
	rate float64 // bytes a second to deliver
	size congestion.ByteCount
	rtt  congestion.RTTStatsProvider

	// What was acknowledged and lost in each of the last seconds.
	slots [5]struct {
		sec         int64
		acked, lost int
	}
	arrives float64 // share of packets that arrive, never below minArrives

	tokens float64 // bytes that may be sent now
	last   monotime.Time
}

const (
	minArrives   = 0.8
	lossSamples  = 50 // fewer packets than this say nothing about loss
	burstFor     = 4 * time.Millisecond
	burstPackets = 10
)

func newFixedRate(mbit int) *fixedRate {
	f := &fixedRate{rate: float64(mbit) * 1e6 / 8, size: congestion.InitialPacketSize, arrives: 1}
	f.tokens = f.burst()
	return f
}

func (f *fixedRate) pace() float64 { return f.rate / f.arrives }
func (f *fixedRate) burst() float64 {
	return max(f.pace()*burstFor.Seconds(), burstPackets*float64(f.size))
}

func (f *fixedRate) budget(now monotime.Time) float64 {
	if f.last.IsZero() {
		return f.burst()
	}
	return min(f.burst(), f.tokens+f.pace()*now.Sub(f.last).Seconds())
}

func (f *fixedRate) SetRTTStatsProvider(r congestion.RTTStatsProvider) { f.rtt = r }
func (f *fixedRate) SetMaxDatagramSize(n congestion.ByteCount)         { f.size = n }

func (f *fixedRate) HasPacingBudget(now monotime.Time) bool { return f.budget(now) >= float64(f.size) }

func (f *fixedRate) TimeUntilSend(congestion.ByteCount) monotime.Time {
	short := float64(f.size) - f.tokens
	if short <= 0 {
		return 0
	}
	wait := time.Duration(short/f.pace()*1e9) + 1
	return f.last.Add(max(wait, congestion.MinPacingDelay))
}

func (f *fixedRate) OnPacketSent(now monotime.Time, _ congestion.ByteCount, _ congestion.PacketNumber, n congestion.ByteCount, _ bool) {
	f.tokens = max(0, f.budget(now)-float64(n))
	f.last = now
}

// The window only stops a dead path from being sent into for ever: two
// round trips' worth.
func (f *fixedRate) GetCongestionWindow() congestion.ByteCount {
	const first = 32 * congestion.InitialPacketSize
	if f.rtt == nil || f.rtt.SmoothedRTT() <= 0 {
		return first
	}
	return max(first, congestion.ByteCount(2*f.pace()*f.rtt.SmoothedRTT().Seconds()))
}

func (f *fixedRate) CanSend(inFlight congestion.ByteCount) bool {
	return inFlight <= f.GetCongestionWindow()
}

func (f *fixedRate) OnCongestionEventEx(_ congestion.ByteCount, at monotime.Time, acked []congestion.AckedPacketInfo, lost []congestion.LostPacketInfo) {
	f.count(int64(time.Duration(at)/time.Second), len(acked), len(lost))
}

func (f *fixedRate) count(sec int64, acked, lost int) {
	s := &f.slots[sec%int64(len(f.slots))]
	if s.sec != sec {
		s.sec, s.acked, s.lost = sec, 0, 0
	}
	s.acked += acked
	s.lost += lost
	a, l := 0, 0
	for _, s := range f.slots {
		if sec-s.sec < int64(len(f.slots)) {
			a += s.acked
			l += s.lost
		}
	}
	f.arrives = 1
	if a+l >= lossSamples {
		f.arrives = max(minArrives, float64(a)/float64(a+l))
	}
}

func (f *fixedRate) OnPacketAcked(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount, monotime.Time) {
}
func (f *fixedRate) OnCongestionEvent(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount) {
}
func (f *fixedRate) OnRetransmissionTimeout(bool) {}
func (f *fixedRate) MaybeExitSlowStart()          {}
func (f *fixedRate) InSlowStart() bool            { return false }
func (f *fixedRate) InRecovery() bool             { return false }

var _ congestion.CongestionControl = (*fixedRate)(nil)

// turboNote is the speeds as `pol status` shows them.
func (q *QUICClient) note() string {
	if q.down == 0 {
		return ""
	}
	return fmt.Sprintf("set to %d down, %d up Mbit/s", q.down, q.up)
}
