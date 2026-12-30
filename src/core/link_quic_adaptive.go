package core

import (
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// One scheduler per outbound direction. A separate budget per stream
// would multiply the connection's congestion window by the stream count.
type bulkPacer struct {
	mu    sync.Mutex
	next  time.Time
	stats func() quic.ConnectionStats
	stop  <-chan struct{}
}

const (
	maxBulkQueue = 512 << 10 // same memory ceiling for fixed and 4x adaptive queues
	minBulkRate  = 256 << 10 // bytes/s, keeps a probe rate when cwnd is tiny
	maxBulkRate  = 1 << 30
	maxPaceWait  = 50 * time.Millisecond
	quietPeriod  = 500 * time.Millisecond
)

// Default to 25% headroom above the observed window rate. A lower
// percentage can leave room for interactive writes on a shared connection.
// The QUIC congestion controller always makes the final send decision.
func windowRate(s quic.ConnectionStats, percent uint) uint64 {
	if s.SmoothedRTT <= 0 || s.CongestionWindow == 0 {
		return minBulkRate
	}
	if percent == 0 {
		percent = 125
	}
	rate := (float64(percent) / 100) * float64(s.CongestionWindow) / s.SmoothedRTT.Seconds()
	return uint64(max(float64(minBulkRate), min(float64(maxBulkRate), rate)))
}

// reserve runs with mu held. Allow one extra frame of burst credit after
// idle time. Never accumulate an unbounded line of future reservations:
// after 50 ms leave the remaining backpressure to QUIC.
func (p *bulkPacer) reserve(now time.Time, size int, rate uint64) time.Duration {
	step := time.Duration(uint64(size) * uint64(time.Second) / rate)
	if p.next.Before(now.Add(-step)) {
		p.next = now.Add(-step)
	}
	wait := max(time.Duration(0), p.next.Sub(now))
	p.next = p.next.Add(step)
	if p.next.After(now.Add(maxPaceWait)) {
		p.next = now.Add(maxPaceWait)
	}
	return min(wait, maxPaceWait)
}

// A lane owns its queue bound. All changes to the lane and shared clock
// use the same short lock. No timer or write runs under this lock.
type bulkLane struct {
	pacer       *bulkPacer
	base, limit uint64
	lastBusy    time.Time
	info        BulkInfo
}

type BulkInfo struct {
	QUICBulkScheduling        // immutable for the lifetime of the lane
	HardLimit          uint64 `json:"hard_limit"`
	MaxLimit           uint64 `json:"max_limit"`
	Grows              uint64 `json:"grows"`
	Shrinks            uint64 `json:"shrinks"`
	Frames             uint64 `json:"frames"`
	Waits              uint64 `json:"waits"`
	WaitUS             uint64 `json:"wait_us"`
	MinRate            uint64 `json:"min_bytes_per_sec"`
	MaxRate            uint64 `json:"max_bytes_per_sec"`
	Rate               uint64 `json:"bytes_per_sec"`
}

func newBulkLane(p *bulkPacer, base uint64, opts QUICBulkScheduling) *bulkLane {
	hard := base
	if opts.AdaptiveQueue {
		hard *= 4
	}
	return &bulkLane{pacer: p, base: base, limit: base,
		info: BulkInfo{QUICBulkScheduling: opts, HardLimit: hard, MaxLimit: base}}
}

func (l *bulkLane) snapshot() *BulkInfo {
	l.pacer.mu.Lock()
	defer l.pacer.mu.Unlock()
	info := l.info
	return &info
}

func (l *bulkLane) QueueLimit(queued uint64, oldest time.Time) uint64 {
	if !l.info.AdaptiveQueue {
		return l.base
	}
	l.pacer.mu.Lock()
	defer l.pacer.mu.Unlock()
	return l.resize(time.Now(), queued, oldest)
}

// Grow before a young burst overflows. Do not grow into persistent
// congestion. At low occupancy, release one step of spare capacity at a
// time. Shrinking never evicts a queued packet. No periodic idle work.
func (l *bulkLane) resize(now time.Time, queued uint64, oldest time.Time) uint64 {
	if queued >= l.limit/2 {
		l.lastBusy = now
		if queued >= l.limit*7/8 && l.limit < l.info.HardLimit {
			budget := min(150*time.Millisecond, max(30*time.Millisecond, l.pacer.stats().SmoothedRTT))
			if now.Sub(oldest) < budget {
				for queued >= l.limit*7/8 && l.limit < l.info.HardLimit {
					l.limit *= 2
					l.info.Grows++
				}
				l.info.MaxLimit = max(l.limit, l.info.MaxLimit)
			}
		}
	} else if l.limit > l.base && queued <= l.limit/4 && now.Sub(l.lastBusy) >= quietPeriod {
		l.limit /= 2
		l.info.Shrinks++
		l.lastBusy = now
	}
	return l.limit
}

func (l *bulkLane) Pace(size int, done <-chan struct{}) {
	if !l.info.Pacing || size <= 1024 { // keep small replies and most inner TCP ACKs fast
		return
	}
	p := l.pacer
	p.mu.Lock()
	rate := windowRate(p.stats(), l.info.PacePercent)
	wait := p.reserve(time.Now(), size, rate)
	l.info.Frames++
	l.info.Rate = rate
	if l.info.MinRate == 0 || rate < l.info.MinRate {
		l.info.MinRate = rate
	}
	l.info.MaxRate = max(l.info.MaxRate, rate)
	p.mu.Unlock()
	if wait < 250*time.Microsecond {
		return // retain the debt but avoid a timer for tiny intervals
	}
	start := time.Now()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-done:
		return
	case <-p.stop:
		return
	case <-timer.C:
	}
	elapsed := time.Since(start)
	p.mu.Lock()
	l.info.Waits++
	l.info.WaitUS += uint64(elapsed.Microseconds())
	p.mu.Unlock()
}
