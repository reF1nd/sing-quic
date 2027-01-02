package congestion

import (
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	"github.com/sagernet/sing/common/logger"
)

type stubRTTStats struct {
	smoothedRTT time.Duration
}

func (s *stubRTTStats) MinRTT() time.Duration                       { return s.smoothedRTT }
func (s *stubRTTStats) LatestRTT() time.Duration                    { return s.smoothedRTT }
func (s *stubRTTStats) SmoothedRTT() time.Duration                  { return s.smoothedRTT }
func (s *stubRTTStats) MeanDeviation() time.Duration                { return 0 }
func (s *stubRTTStats) MaxAckDelay() time.Duration                  { return 25 * time.Millisecond }
func (s *stubRTTStats) PTO(includeMaxAckDelay bool) time.Duration   { return s.smoothedRTT }
func (s *stubRTTStats) UpdateRTT(sendDelta, ackDelay time.Duration) {}
func (s *stubRTTStats) SetMaxAckDelay(mad time.Duration)            {}
func (s *stubRTTStats) SetInitialRTT(t time.Duration)               {}

func TestBrutalSenderMinimumCongestionWindow(t *testing.T) {
	t.Parallel()

	const bps = 12_500_000 // 100 Mbps

	cases := []struct {
		name            string
		bps             uint64
		maxDatagramSize congestion.ByteCount
		rtt             time.Duration
		wantCWND        congestion.ByteCount
	}{
		{
			name:            "zero-rtt-startup-window",
			bps:             bps,
			maxDatagramSize: 1280,
			rtt:             0,
			wantCWND:        10240,
		},
		{
			name:            "negative-rtt-startup-window",
			bps:             bps,
			maxDatagramSize: 1280,
			rtt:             -time.Millisecond,
			wantCWND:        10240,
		},
		{
			name:            "low-rtt-10us-1200",
			bps:             bps,
			maxDatagramSize: 1200,
			rtt:             10 * time.Microsecond,
			wantCWND:        2400,
		},
		{
			name:            "low-rtt-20us-1280",
			bps:             bps,
			maxDatagramSize: 1280,
			rtt:             20 * time.Microsecond,
			wantCWND:        2560,
		},
		{
			name:            "low-rtt-50us-1280",
			bps:             bps,
			maxDatagramSize: 1280,
			rtt:             50 * time.Microsecond,
			wantCWND:        2560,
		},
		{
			name:            "low-rtt-50us-1452",
			bps:             bps,
			maxDatagramSize: 1452,
			rtt:             50 * time.Microsecond,
			wantCWND:        2904,
		},
		{
			name:            "truncated-zero-bdp-clamped",
			bps:             1000,
			maxDatagramSize: 1280,
			rtt:             time.Microsecond,
			wantCWND:        2560,
		},
		{
			name:            "normal-rtt-1ms-unclamped",
			bps:             bps,
			maxDatagramSize: 1280,
			rtt:             time.Millisecond,
			wantCWND:        25000,
		},
		{
			name:            "large-rtt-50ms-unclamped",
			bps:             bps,
			maxDatagramSize: 1280,
			rtt:             50 * time.Millisecond,
			wantCWND:        1_250_000,
		},
		{
			name:            "non-positive-datagram-size-preserves-raw",
			bps:             bps,
			maxDatagramSize: 0,
			rtt:             20 * time.Microsecond,
			wantCWND:        500,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sender := NewBrutalSender(tc.bps, tc.maxDatagramSize, false, logger.NOP())
			sender.SetRTTStatsProvider(&stubRTTStats{smoothedRTT: tc.rtt})

			got := sender.GetCongestionWindow()
			if got != tc.wantCWND {
				t.Fatalf("GetCongestionWindow() = %d, want %d", got, tc.wantCWND)
			}

			if tc.maxDatagramSize > 0 && tc.rtt > 0 && tc.wantCWND == minCongestionWindowPackets*tc.maxDatagramSize {
				m := tc.maxDatagramSize
				if !sender.CanSend(0) {
					t.Fatalf("CanSend(0) = false, want true")
				}
				if !sender.CanSend(m) {
					t.Fatalf("CanSend(%d) = false, want true for second packet", m)
				}
				if !sender.CanSend(2*m - 1) {
					t.Fatalf("CanSend(%d) = false, want true", 2*m-1)
				}
				if sender.CanSend(2 * m) {
					t.Fatalf("CanSend(%d) = true, want false at window limit", 2*m)
				}
			}
		})
	}
}

func TestBrutalSenderMinimumCongestionWindowFollowsMaxDatagramSizeAndAckRate(t *testing.T) {
	t.Parallel()

	const bps = 12_500_000 // 100 Mbps
	rttStats := &stubRTTStats{smoothedRTT: 20 * time.Microsecond}
	sender := NewBrutalSender(bps, 1280, false, logger.NOP())
	sender.SetRTTStatsProvider(rttStats)

	if got := sender.GetCongestionWindow(); got != 2560 {
		t.Fatalf("initial GetCongestionWindow() = %d, want 2560", got)
	}

	sender.SetMaxDatagramSize(1452)
	if got := sender.GetCongestionWindow(); got != 2904 {
		t.Fatalf("after SetMaxDatagramSize(1452), GetCongestionWindow() = %d, want 2904", got)
	}
	if !sender.CanSend(1452) {
		t.Fatalf("CanSend(1452) = false after SetMaxDatagramSize(1452), want true")
	}
	if sender.CanSend(2904) {
		t.Fatalf("CanSend(2904) = true after SetMaxDatagramSize(1452), want false")
	}

	// Drive ackRate to minAckRate (0.8) with >= minSampleCount samples.
	acked := make([]congestion.AckedPacketInfo, 30)
	lost := make([]congestion.LostPacketInfo, 30)
	sender.OnCongestionEventEx(0, monotime.Time(10*time.Second), acked, lost)

	// At tiny RTT, even with 0.8 ackRate compensation (625 B), floor stays 2*1452 = 2904.
	if got := sender.GetCongestionWindow(); got != 2904 {
		t.Fatalf("low RTT with 0.8 ackRate: GetCongestionWindow() = %d, want 2904", got)
	}

	// At normal RTT (10 ms), raw formula (12_500_000 * 0.01 * 2 / 0.8 = 312_500) is preserved.
	rttStats.smoothedRTT = 10 * time.Millisecond
	if got := sender.GetCongestionWindow(); got != 312_500 {
		t.Fatalf("normal RTT with 0.8 ackRate: GetCongestionWindow() = %d, want 312500", got)
	}
}

func TestBrutalSenderPacerStillLimitsWhenClamped(t *testing.T) {
	t.Parallel()

	const (
		bps             = 1_250_000 // 10 Mbps
		maxDatagramSize = congestion.ByteCount(1280)
	)
	sender := NewBrutalSender(bps, maxDatagramSize, false, logger.NOP())
	sender.SetRTTStatsProvider(&stubRTTStats{smoothedRTT: 20 * time.Microsecond})

	if got := sender.GetCongestionWindow(); got != 2*maxDatagramSize {
		t.Fatalf("GetCongestionWindow() = %d, want %d", got, 2*maxDatagramSize)
	}

	now := monotime.Time(time.Second)
	if !sender.HasPacingBudget(now) {
		t.Fatalf("expected initial pacing budget to be available")
	}

	// Exhaust the initial burst budget in one timestamp.
	for range maxBurstPackets {
		sender.OnPacketSent(now, 0, 0, maxDatagramSize, true)
	}
	if !sender.CanSend(0) {
		t.Fatalf("expected CWND to still allow send with 0 bytes in flight")
	}
	if sender.HasPacingBudget(now) {
		t.Fatalf("expected pacer budget to be exhausted immediately after burst")
	}
	nextSend := sender.TimeUntilSend(0)
	if nextSend <= now {
		t.Fatalf("TimeUntilSend() = %v, want > %v", nextSend, now)
	}
	if !sender.HasPacingBudget(nextSend) {
		t.Fatalf("expected pacing budget to replenish by TimeUntilSend() = %v", nextSend)
	}
}
