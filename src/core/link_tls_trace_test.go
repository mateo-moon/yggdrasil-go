package core

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestLaneTraceRecovery(t *testing.T) {
	p := lanePoint{cwnd: 100, ssthresh: 2147483647}
	p.DataSegsOut, p.TotalRTO = ^uint32(0)-1, ^uint16(0)
	p.TotalRetrans = 50
	trace := &laneTrace{lanes: []traceLane{{read: func() (lanePoint, bool) { return p, true }}}}
	start := time.Unix(42, 0)
	trace.sample(start)
	// Three seconds of inactivity must not contribute to any ACK gap.
	p.unacked, p.notsent = 5, 8000
	p.BytesSent += 7500
	p.DataSegsOut += 5
	trace.sample(start.Add(3 * time.Second))
	for n := 1; n <= 6; n++ {
		trace.sample(start.Add(3*time.Second + time.Duration(n)*tracePeriod))
	}
	p.ca, p.cwnd, p.ssthresh = 4, 1, 50
	p.lost, p.retrans, p.retransmits = 5, 1, 1
	p.TotalRetrans++
	p.TotalRTO++
	p.BytesRetrans += 1500
	trace.sample(start.Add(3175 * time.Millisecond))
	p.ca, p.cwnd = 0, 50
	p.lost, p.retrans, p.retransmits, p.unacked, p.notsent = 0, 0, 0, 0, 0
	p.BytesAcked += 7500
	trace.sample(start.Add(3200 * time.Millisecond))
	h := trace.history
	s := h.Lanes[0]
	if s.TotalRetrans != 1 || s.BytesRetrans != 1500 || s.DataSegsOut != 5 || s.TotalRTO != 1 || s.BytesAcked != 7500 {
		t.Fatalf("bad delta (including counter wrap): %+v", s)
	}
	if s.CwndStart != 100 || s.CwndMin != 1 || s.CwndEnd != 50 || s.CwndMax != 100 || s.SsthreshEnd != 50 || s.SsthreshStart != 2147483647 {
		t.Fatalf("bad window: %+v", s)
	}
	if s.MaxAckGapMS != 175 || s.CAMS[4] != 25 || s.PostLossLimitedMS != 25 || s.PostLossCwndMin != 1 {
		t.Fatalf("bad recovery: %+v", s)
	}
	if len(h.Events) != 2 || h.Events[0].AckGapMS != 150 || h.Events[1].MS != 45175 || h.Events[1].RTO != 1 {
		t.Fatalf("bad event timeline: %+v", h.Events)
	}
}

func TestLaneTraceSnapshot(t *testing.T) {
	var disabled *laneTrace
	if disabled.Snapshot() != nil {
		t.Fatal("disabled trace should not report an interval")
	}
	p := lanePoint{cwnd: 10}
	tr := &laneTrace{lanes: []traceLane{
		{read: func() (lanePoint, bool) { return p, true }},
		{read: func() (lanePoint, bool) { return lanePoint{}, false }},
	}}
	tr.sample(time.Now())
	p.TotalRetrans, p.cwnd = 1, 7
	a := tr.Snapshot()
	p.TotalRetrans, p.cwnd = 3, 5
	b := tr.Snapshot()
	if a.EndMS != b.StartMS || b.Lanes[0].CwndStart != 7 || b.Lanes[0].TotalRetrans != 2 || b.Errors != 1 {
		t.Fatalf("wrong interval boundary: %+v", b)
	}
	if a.Lanes[0].TotalRetrans != 1 || a.Lanes[0].CwndEnd != 7 || len(a.Events) != 1 || a.Events[0].Retrans != 1 {
		t.Fatalf("previous snapshot changed: %+v", a)
	}
}

func TestLaneTraceEventBudget(t *testing.T) {
	h := &laneHistory{Lanes: make([]laneInterval, 10)}
	h.add(laneEvent{Lane: 0, MS: 1})
	h.add(laneEvent{Lane: 2, MS: 2, RTO: 1})
	for i := 3; i <= 100; i++ {
		h.add(laneEvent{Lane: 1, MS: int64(i), Retrans: 1})
	}
	if len(h.Events) != traceMaxEvents || h.DroppedEvents != 100-traceMaxEvents || h.Events[0].MS != 1 || h.Events[1].MS != 2 || h.Events[traceMaxEvents-1].MS != 100 {
		t.Fatalf("bad retention: %+v", h.Events)
	}
	h.Lanes[0].TotalRetrans = 2
	raw, err := json.Marshal(h)
	if err != nil || len(raw) >= 15*1024 || !bytes.Contains(raw, []byte(`"total_retrans":2`)) {
		t.Fatalf("unexpected JSON, size %d, error %v", len(raw), err)
	}
}
