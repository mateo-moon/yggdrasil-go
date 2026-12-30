package core

import (
	"bytes"
	"encoding/binary"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
	"github.com/yggdrasil-network/yggdrasil-go/src/config"
	"testing"
	"time"
)

func testPacer() *bulkPacer {
	return &bulkPacer{stats: func() quic.ConnectionStats {
		return quic.ConnectionStats{CongestionWindow: 80000, SmoothedRTT: 100 * time.Millisecond}
	}}
}

func TestAdaptiveQueue(t *testing.T) {
	const base = 65536
	p := testPacer()
	a, b := newBulkLane(p, base, QUICBulkScheduling{AdaptiveQueue: true}), newBulkLane(p, base, QUICBulkScheduling{AdaptiveQueue: true})
	now := time.Now()
	for i, tc := range []struct {
		after, age   time.Duration
		bytes, limit uint64
	}{
		{0, 0, base / 2, base},
		{0, 110 * time.Millisecond, base, base}, // standing queue
		{0, 2 * time.Millisecond, base, 2 * base},
		{0, 5 * time.Millisecond, 2 * base, 4 * base},
		{0, 10 * time.Millisecond, 5 * base, 4 * base},
		{time.Second, 0, base + 1, 4 * base}, // no forced eviction
		{0, 0, base / 2, 2 * base},
		{time.Millisecond, 0, 0, 2 * base},
		{quietPeriod, 0, 1024, base},
		{time.Second, 0, 1024, base},
	} {
		now = now.Add(tc.after)
		if got := a.resize(now, tc.bytes, now.Add(-tc.age)); got != tc.limit {
			t.Fatalf("step %d: cap %d, want %d", i, got, tc.limit)
		}
	}
	info := a.snapshot()
	require_True(t, info.Grows == 2 && info.Shrinks == 2 && info.MaxLimit == 4*base)
	require_True(t, b.limit == base && b.snapshot().Grows == 0)
}

func TestAdaptivePacing(t *testing.T) {
	p := testPacer()
	now := time.Now()
	rate := windowRate(p.stats(), 0)
	require_Equal(t, rate, uint64(1000000))
	require_Equal(t, windowRate(p.stats(), 125), rate)
	require_Equal(t, windowRate(p.stats(), 90), uint64(720000))
	require_Equal(t, windowRate(quic.ConnectionStats{}, 90), uint64(minBulkRate))
	require_Equal(t, windowRate(quic.ConnectionStats{CongestionWindow: 1 << 25, SmoothedRTT: 1}, 150), uint64(maxBulkRate))
	for _, ms := range []int{0, 0, 8, 16, 24, 32, 40, 48, 50, 50} {
		require_Equal(t, p.reserve(now, 8000, rate), time.Duration(ms)*time.Millisecond)
	}
	require_Equal(t, p.reserve(now.Add(time.Second), 8000, rate), time.Duration(0))
	a, b := newBulkLane(p, 65536, QUICBulkScheduling{Pacing: true}), newBulkLane(p, 65536, QUICBulkScheduling{Pacing: true})
	stop := make(chan struct{})
	close(stop)
	a.Pace(1024, nil)
	a.Pace(8192, stop)
	p.stop = stop
	b.Pace(8192, nil)
	require_True(t, a.snapshot().Frames == 1 && a.snapshot().Waits == 0 && b.snapshot().Waits == 0)
	p.stop = nil
	p.next = time.Now().Add(5 * time.Millisecond)
	b.Pace(8192, nil)
	require_True(t, b.snapshot().Waits == 1 && b.snapshot().WaitUS > 0)
}

func TestAdaptiveStreamOffsets(t *testing.T) {
	s := new(streamSends)
	for _, tc := range [][2]int64{{0, 800}, {800, 400}, {100, 200}, {1000, 400}, {0, 1400}} {
		s.RecordEvent(qlog.PacketSent{Frames: []qlog.Frame{{Frame: &qlog.StreamFrame{StreamID: 4, Offset: tc[0], Length: tc[1]}}}})
	}
	require_Equal(t, *s.snapshot(1), StreamSendInfo{Unique: 1400, Repeated: 1800})
	s.RecordEvent(qlog.PacketSent{Frames: []qlog.Frame{{Frame: &qlog.StreamFrame{StreamID: 0, Offset: 12, Length: 1}}}})
	require_Equal(t, s.snapshot(0).Gaps, uint64(1))
}

func TestAdaptiveConfig(t *testing.T) {
	cfg := config.GenerateConfig()
	require_NoError(t, cfg.GenerateSelfSignedCertificate())
	for _, opts := range [][]SetupOption{{QUICStreams(4), QUICAdaptiveBulk(true)}, {QUICStreams(1), QUICStreamStats(true)}, {QUICStreams(4), QUICBulkScheduling{Pacing: true}}, {QUICStreams(4), QUICBulkScheduling{AdaptiveQueue: true}}} {
		c, err := New(cfg.Certificate, nil, opts...)
		if err == nil {
			c.Stop()
			t.Fatal("accepted invalid option")
		}
	}
}

func TestAdaptiveSwitches(t *testing.T) {
	for _, adaptive := range []bool{false, true} {
		for _, pacing := range []bool{false, true} {
			opts := QUICBulkScheduling{AdaptiveQueue: adaptive, Pacing: pacing}
			p := testPacer()
			calls := 0
			prev := p.stats
			p.stats = func() quic.ConnectionStats { calls++; return prev() }
			l := newBulkLane(p, 65536, opts)
			limit := l.QueueLimit(65536, time.Now())
			require_True(t, (limit == 131072) == adaptive && (limit == 65536) == !adaptive)
			require_True(t, (calls > 0) == adaptive)
			calls = 0
			l.Pace(8200, nil)
			require_True(t, (calls > 0) == pacing)
			info := l.snapshot()
			require_True(t, (info.Frames == 1) == pacing && (info.Grows == 1) == adaptive)
			require_True(t, (info.HardLimit == 262144) == adaptive && info.QUICBulkScheduling == opts)
		}
	}
}

func TestBulkTuningBounds(t *testing.T) {
	cfg := config.GenerateConfig()
	require_NoError(t, cfg.GenerateSelfSignedCertificate())
	for _, tc := range []struct {
		base                  uint64
		pct                   uint
		adaptive, pace, valid bool
	}{
		{524288, 0, false, false, true},
		{524289, 0, false, false, false},
		{131072, 70, true, true, true},
		{131073, 70, true, true, false},
		{65536, 90, false, false, false},
		{65536, 69, false, true, false},
		{65536, 150, false, true, true},
		{65536, 151, false, true, false},
	} {
		s := QUICBulkScheduling{AdaptiveQueue: tc.adaptive, Pacing: tc.pace, PacePercent: tc.pct}
		c, err := New(cfg.Certificate, nil, QUICStreams(4), s, QUICReservation{"8443", tc.base})
		if err == nil {
			c.Stop()
		}
		if (err == nil) != tc.valid {
			t.Errorf("unexpected configuration result for %+v: %v", tc, err)
		}
	}
}

func TestAdaptiveConnection(t *testing.T) {
	for _, tc := range []struct {
		name             string
		adaptive, pacing bool
		opt              SetupOption
	}{
		{"fixed", false, false, QUICBulkScheduling{}},
		{"recheck", false, false, QUICRecheckStartup(true)},
		{"queue", true, false, QUICBulkScheduling{AdaptiveQueue: true}},
		{"pace", false, true, QUICBulkScheduling{Pacing: true}},
		{"both", true, true, QUICBulkScheduling{AdaptiveQueue: true, Pacing: true}},
		{"legacy", true, true, QUICAdaptiveBulk(true)},
	} {
		t.Run(tc.name, func(t *testing.T) { checkBulkPolicy(t, tc.adaptive, tc.pacing, tc.opt) })
	}
}

func checkBulkPolicy(t *testing.T, adaptive, pacing bool, option SetupOption) {
	opts := []SetupOption{QUICReservation{"8443", 65536}, option, QUICStreamStats(true)}
	a, b := newQuicTestNode(t, 4, opts...), newQuicTestNode(t, 4, opts...)
	waitQuicPair(t, a, b, 4)
	toA, toB := quicTestReader(a), quicTestReader(b)
	for n := range 12 {
		data := testIPv6Flow(uint16(31000+n%4), 6, 1400, n)
		if n%4 == 0 {
			binary.BigEndian.PutUint16(data[42:], 8443)
		}
		for _, direction := range []struct {
			from, to *Core
			got      <-chan []byte
		}{{a, b, toB}, {b, a, toA}} {
			_, err := direction.from.WriteTo(data, direction.to.LocalAddr())
			require_NoError(t, err)
			select {
			case got := <-direction.got:
				require_True(t, bytes.Equal(data, got))
			case <-time.After(4 * time.Second):
				t.Fatal("missing packet")
			}
		}
	}
	for _, node := range []*Core{a, b} {
		for i, s := range node.GetPeers()[0].QUICStreams {
			require_True(t, s.Packets == 3 && s.QueueDrops == 0)
			require_True(t, (s.Connection != nil) == (i == 0))
			if i == 0 {
				_, recheck := option.(QUICRecheckStartup)
				require_True(t, s.Connection.Recheck == recheck)
				require_True(t, node.links.quic.quicconfig.Clone().RecheckSlowStart == recheck)
				require_True(t, s.Connection.Sent > 0 && s.Connection.Window > 0)
				require_True(t, s.Adaptive == nil && s.QueueLimit == 131070)
			} else if !adaptive && !pacing {
				require_True(t, s.Adaptive == nil && s.QueueLimit == 65536)
			} else {
				ctrl := s.Adaptive
				require_True(t, ctrl != nil && ctrl.AdaptiveQueue == adaptive && ctrl.Pacing == pacing)
				if pacing {
					require_True(t, ctrl.Frames >= 3)
				} else {
					require_True(t, ctrl.Frames == 0 && ctrl.Waits == 0 && ctrl.Rate == 0)
				}
				if adaptive {
					require_True(t, ctrl.HardLimit == 262144)
				} else {
					require_True(t, ctrl.HardLimit == 65536 && ctrl.Grows == 0 && s.QueueLimit == 65536)
				}
			}
			if node == b {
				require_True(t, s.Sends != nil && s.Sends.Unique >= 4200 && s.Sends.Gaps == 0)
			} else {
				require_True(t, s.Sends == nil)
			}
		}
	}
}
