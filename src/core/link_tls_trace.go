package core

import (
	"sync"
	"time"
)

const (
	tracePeriod    = 25 * time.Millisecond
	traceMaxEvents = 24
)

// laneHistory covers one admin sampling interval. Lanes are indexed in socket
// order (primary first). TCP counters are deltas, including TLS framing. CA
// residence times use the previous sample until the next observation. Short
// transitions can be missed; e.g. max_lost is a gauge, not a count of losses.
// Linux leaves unsupported trailing TCP_INFO fields (e.g. total_rto) zero.
type laneHistory struct {
	StartMS       int64          `json:"start_ms"`
	EndMS         int64          `json:"end_ms"`
	Samples       int            `json:"samples"`
	MaxGapMS      int64          `json:"max_gap_ms"`
	Errors        int            `json:"errors"`
	Lanes         []laneInterval `json:"lanes"`
	Events        []laneEvent    `json:"events"`
	DroppedEvents int            `json:"dropped_events"`
}

type laneCounters struct {
	DataSegsOut        uint32 `json:"data_segs_out"`
	TotalRetrans       uint32 `json:"total_retrans"`
	BytesSent          uint64 `json:"bytes_sent"`
	BytesRetrans       uint64 `json:"bytes_retrans"`
	BytesAcked         uint64 `json:"bytes_acked"`
	DeliveredCE        uint32 `json:"delivered_ce"`
	DSACKDups          uint32 `json:"dsack_dups"`
	TotalRTO           uint16 `json:"total_rto"`
	TotalRTORecoveries uint16 `json:"total_rto_recoveries"`
	TotalRTOTimeMS     uint32 `json:"total_rto_time_ms"`
	RwndLimitedUS      uint64 `json:"rwnd_limited_us"`
}

type laneInterval struct {
	laneCounters
	// TCP_CA_Open, Disorder, CWR, Recovery, Loss in kernel enum order.
	CAMS              [5]int64 `json:"ca_ms"`
	CwndStart         uint32   `json:"cwnd_start"`
	CwndMin           uint32   `json:"cwnd_min"`
	CwndMax           uint32   `json:"cwnd_max"`
	CwndEnd           uint32   `json:"cwnd_end"`
	SsthreshStart     uint32   `json:"ssthresh_start"`
	SsthreshEnd       uint32   `json:"ssthresh_end"`
	PostLossCwndMin   uint32   `json:"post_loss_cwnd_min"`
	PostLossLimitedMS int64    `json:"post_loss_limited_ms"`
	MaxAckGapMS       int64    `json:"max_ack_gap_ms"`
	MaxLost           uint32   `json:"max_lost"`
	MaxUnacked        uint32   `json:"max_unacked"`
	MaxNotsentBytes   uint32   `json:"max_notsent_bytes"`
	MaxRTOUS          uint32   `json:"max_rto_us"`
	MaxBackoff        uint8    `json:"max_backoff"`
	MaxRetransmits    uint8    `json:"max_retransmits"`
	MaxRTTUS          uint32   `json:"max_rtt_us"`
}

type laneEvent struct {
	MS           int64  `json:"ms"`
	Lane         int    `json:"lane"`
	CA           uint8  `json:"ca"`
	Cwnd         uint32 `json:"cwnd"`
	Unacked      uint32 `json:"unacked"`
	Sacked       uint32 `json:"sacked"`
	Lost         uint32 `json:"lost"`
	NotsentBytes uint32 `json:"notsent_bytes"`
	Retrans      uint32 `json:"retrans"`     // increment since previous sample
	RTO          uint16 `json:"rto"`         // increment since previous sample, if available
	Retransmits  uint8  `json:"retransmits"` // current timeout count
	RTOUS        uint32 `json:"rto_us"`
	AckGapMS     int64  `json:"ack_gap_ms"`
}

// Keep a bounded, time-ordered set. Retain the sparse primary and timeout
// events preferentially if a busy bulk lane overflows the event budget.
// All events, even those discarded here, contribute to the interval stats.
func (e laneEvent) priority() int {
	switch {
	case e.Lane == 0:
		return 3
	case e.CA == 4 || e.RTO != 0 || e.Retransmits != 0:
		return 2
	case e.AckGapMS >= 150:
		return 1
	}
	return 0
}

func (h *laneHistory) add(e laneEvent) {
	if len(h.Events) == traceMaxEvents {
		h.DroppedEvents++
		i := 0
		for j := range h.Events {
			if h.Events[j].priority() < h.Events[i].priority() {
				i = j
			}
		}
		if e.priority() < h.Events[i].priority() {
			return
		}
		h.Events = append(h.Events[:i], h.Events[i+1:]...)
	}
	h.Events = append(h.Events, e)
}

// lanePoint is the subset of Linux TCP_INFO needed for one observation.
type lanePoint struct {
	sendCW, sendWindow, sendBuffer uint32
	laneCounters
	ca                                    uint8
	cwnd, ssthresh, unacked, sacked, lost uint32
	retrans, notsent, rtoUS, rttUS        uint32
	backoff, retransmits                  uint8
}

func (p lanePoint) pending() bool { return p.unacked != 0 || p.notsent != 0 }

func (s *laneInterval) gauges(p lanePoint) {
	if s.CwndStart == 0 {
		s.CwndStart, s.CwndMin = p.cwnd, p.cwnd
		s.SsthreshStart = p.ssthresh
	}
	s.CwndMin = min(s.CwndMin, p.cwnd)
	s.CwndMax = max(s.CwndMax, p.cwnd)
	s.CwndEnd = p.cwnd
	s.SsthreshEnd = p.ssthresh
	s.MaxLost = max(s.MaxLost, p.lost)
	s.MaxUnacked = max(s.MaxUnacked, p.unacked)
	s.MaxNotsentBytes = max(s.MaxNotsentBytes, p.notsent)
	s.MaxRTOUS = max(s.MaxRTOUS, p.rtoUS)
	s.MaxBackoff = max(s.MaxBackoff, p.backoff)
	s.MaxRetransmits = max(s.MaxRetransmits, p.retransmits)
	s.MaxRTTUS = max(s.MaxRTTUS, p.rttUS)
}

type traceLane struct {
	read      func() (lanePoint, bool)
	prev      lanePoint
	last, ack time.Time
	target    uint32
}

func (l *traceLane) observe(h *laneHistory, i int, now time.Time, p lanePoint) {
	s := &h.Lanes[i]
	s.gauges(p)
	if l.last.IsZero() {
		l.prev, l.last, l.ack = p, now, now
		return
	}
	q := l.prev
	// Subtract in the kernel counter's native width so wraps are harmless.
	s.DataSegsOut += p.DataSegsOut - q.DataSegsOut
	s.TotalRetrans += p.TotalRetrans - q.TotalRetrans
	s.BytesSent += p.BytesSent - q.BytesSent
	s.BytesRetrans += p.BytesRetrans - q.BytesRetrans
	s.BytesAcked += p.BytesAcked - q.BytesAcked
	s.DeliveredCE += p.DeliveredCE - q.DeliveredCE
	s.DSACKDups += p.DSACKDups - q.DSACKDups
	s.TotalRTO += p.TotalRTO - q.TotalRTO
	s.TotalRTORecoveries += p.TotalRTORecoveries - q.TotalRTORecoveries
	s.TotalRTOTimeMS += p.TotalRTOTimeMS - q.TotalRTOTimeMS
	s.RwndLimitedUS += p.RwndLimitedUS - q.RwndLimitedUS

	// Estimate time with queued data and flight at least the reduced cwnd.
	// This is an observable proxy, not a claim that cwnd was the only limit.
	dt := now.UnixMilli() - l.last.UnixMilli()
	if int(q.ca) < len(s.CAMS) {
		s.CAMS[q.ca] += dt
	}
	if q.notsent > 0 && q.cwnd < l.target &&
		int64(q.unacked)+int64(q.retrans)-int64(q.sacked)-int64(q.lost) >= int64(q.cwnd) {
		s.PostLossLimitedMS += dt
	}
	recovery := p.ca == 3 || p.ca == 4
	if recovery || p.lost != 0 || p.TotalRTO != q.TotalRTO || (p.TotalRetrans != q.TotalRetrans && p.cwnd < q.cwnd) {
		l.target = max(l.target, q.cwnd)
	}
	if l.target != 0 {
		if s.PostLossCwndMin == 0 || p.cwnd < s.PostLossCwndMin {
			s.PostLossCwndMin = p.cwnd
		}
		if !p.pending() || (!recovery && p.cwnd >= l.target) {
			l.target = 0
		}
	}

	// Track continuous lack of cumulative ACK progress, even across snapshots.
	// Never charge idle time before or after a sparse write to the ACK gap.
	if !p.pending() || !q.pending() || p.BytesAcked != q.BytesAcked {
		l.ack = now
	}
	gap := now.Sub(l.ack).Milliseconds()
	s.MaxAckGapMS = max(s.MaxAckGapMS, gap)
	if p.TotalRetrans != q.TotalRetrans || p.TotalRTO != q.TotalRTO ||
		p.retransmits > q.retransmits || (recovery && p.ca != q.ca) ||
		(gap >= 150 && l.last.Sub(l.ack).Milliseconds() < 150) {
		h.add(laneEvent{
			MS: now.UnixMilli(), Lane: i, CA: p.ca, Cwnd: p.cwnd, Unacked: p.unacked,
			Sacked: p.sacked, Lost: p.lost, NotsentBytes: p.notsent,
			Retrans: p.TotalRetrans - q.TotalRetrans, RTO: p.TotalRTO - q.TotalRTO,
			Retransmits: p.retransmits, RTOUS: p.rtoUS, AckGapMS: gap,
		})
	}
	l.prev, l.last = p, now
}

type laneTrace struct {
	mu      sync.Mutex
	lanes   []traceLane
	history *laneHistory
	last    time.Time
}

func (t *laneTrace) reset(now time.Time) {
	t.history = &laneHistory{StartMS: now.UnixMilli(), Lanes: make([]laneInterval, len(t.lanes)), Events: make([]laneEvent, 0, traceMaxEvents)}
	for i, l := range t.lanes {
		if !l.last.IsZero() {
			t.history.Lanes[i].gauges(l.prev)
		}
	}
}

// sample is serialized with Snapshot. No locks on the data path are needed.
func (t *laneTrace) sample(now time.Time) {
	if t.history == nil {
		t.reset(now)
	} else {
		t.history.MaxGapMS = max(t.history.MaxGapMS, now.Sub(t.last).Milliseconds())
	}
	t.history.Samples++
	t.history.EndMS = now.UnixMilli()
	for i := range t.lanes {
		l := &t.lanes[i]
		if p, ok := l.read(); ok {
			l.observe(t.history, i, now, p)
		} else {
			t.history.Errors++
		}
	}
	t.last = now
}

// Snapshot takes an immediate sample and hands off a completed interval.
// No returned fields or slices are shared with the next interval.
func (t *laneTrace) Snapshot() *laneHistory {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	t.sample(now)
	h := t.history
	t.reset(now)
	return h
}
