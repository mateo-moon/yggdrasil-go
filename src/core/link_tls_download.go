package core

import (
	"sync/atomic"
	"time"

	iwn "github.com/Arceliar/ironwood/network"
)

const (
	tlsDownloadBytesPerSecond = 160_000_000 / 8
	tlsDownloadByteTime       = time.Second / tlsDownloadBytesPerSecond
	tlsDownloadBurst          = (48 << 10) * tlsDownloadByteTime
)

// TLSDownloadInfo counts the entire inbound group. Bytes include Ironwood
// framing and exclude TLS/TCP overhead. WaitUS sums individual writer waits.
type TLSDownloadInfo struct {
	Frames   uint64 `json:"frames"`
	Bytes    uint64 `json:"bytes"`
	Waits    uint64 `json:"waits"`
	WaitUS   uint64 `json:"wait_us"`
	Skipped  uint64 `json:"skipped"`
	Canceled uint64 `json:"canceled"`
}

// Share a 160 Mbit/s budget across the eight outgoing bulk writers on a TLS listener.
// Only the writer holding turn can spend credit. This gives the group one
// timer at most, without building a backlog of stale future reservations.
// Readers, queue actors, diagnostics and the primary and ACK lanes never wait.
type tlsDownloadPacer struct {
	stop   <-chan struct{}
	turn   chan struct{}
	last   time.Time
	credit time.Duration

	frames, bytes, waits, waitUS, skipped, canceled atomic.Uint64
}

var _ iwn.BulkController = (*tlsDownloadPacer)(nil)

func newTLSDownloadPacer(stop <-chan struct{}) *tlsDownloadPacer {
	return &tlsDownloadPacer{
		stop: stop, turn: make(chan struct{}, 1),
		last: time.Now(), credit: tlsDownloadBurst,
	}
}

func (p *tlsDownloadPacer) QueueLimit(uint64, time.Time) uint64 {
	return 2 << 20
}

func (p *tlsDownloadPacer) Pace(size int, done <-chan struct{}) {
	if size <= 512 {
		p.skipped.Add(1)
		return
	}
	start := time.Now()
	select {
	case p.turn <- struct{}{}:
	case <-done:
		p.canceled.Add(1)
		return
	case <-p.stop:
		p.canceled.Add(1)
		return
	}
	defer func() { <-p.turn }()

	now := time.Now()
	cost := time.Duration(size) * tlsDownloadByteTime
	available := min(tlsDownloadBurst, p.credit+now.Sub(p.last))
	if cost > available {
		timer := time.NewTimer(cost - available)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-done:
			p.canceled.Add(1)
			return
		case <-p.stop:
			p.canceled.Add(1)
			return
		}
		// Cap catch-up after a late wake. A single frame larger than the
		// bucket may earn its full cost, but leaves no credit behind.
		granted := time.Now()
		available = min(max(tlsDownloadBurst, cost), available+granted.Sub(now))
		now = granted
	}
	// A cancellation can coincide with acquiring the turn or a timer wake.
	select {
	case <-p.stop:
		p.canceled.Add(1)
		return
	case <-done:
		p.canceled.Add(1)
		return
	default:
	}
	p.last, p.credit = now, available-cost
	p.frames.Add(1)
	p.bytes.Add(uint64(size))
	if us := now.Sub(start).Microseconds(); us > 0 {
		p.waits.Add(1)
		p.waitUS.Add(uint64(us))
	}
}

func (p *tlsDownloadPacer) snapshot() *TLSDownloadInfo {
	if p == nil {
		return nil
	}
	return &TLSDownloadInfo{
		Frames: p.frames.Load(), Bytes: p.bytes.Load(),
		Waits: p.waits.Load(), WaitUS: p.waitUS.Load(),
		Skipped: p.skipped.Load(), Canceled: p.canceled.Load(),
	}
}
