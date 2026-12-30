package core

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestRecoveryIdle(t *testing.T) {
	var p [5]lanePoint
	var queued [5]bool
	r := &laneRecovery{queued: func(i int) bool { return queued[i] }}
	r.info.BulkSelection = true
	for i := range p {
		p[i].cwnd = 10
		p[i].ssthresh = 2147483647
		r.read = append(r.read, func() (lanePoint, bool) { return p[i], true })
	}
	f := flowTable{count: 5, ack: 5, ports: map[uint16]bool{8443: true}, recovery: r}
	start := time.Now()
	check := func(k flowKey, ms int, ack bool, want int) {
		t.Helper()
		if got := f.carrier(k, 80, true, start.Add(time.Duration(ms)*time.Millisecond), ack); got != want {
			t.Fatalf("at %d got lane %d, want %d", ms, got, want)
		}
	}
	a, b, i, u := flowKey{6, 1}, flowKey{6, 2}, flowKey{6, 3}, flowKey{17, 1}
	binary.BigEndian.PutUint16(i[33:], 8443)
	check(i, 0, false, 0)
	check(a, 0, false, 1)
	check(b, 0, false, 2)
	check(u, 0, false, 3)
	p[1].cwnd = 3
	p[2].TotalRetrans = 1
	p[2].ssthresh = 4
	check(a, 990, false, 1)
	check(a, 1490, true, 5)
	check(a, 2000, false, 3)
	check(b, 2001, false, 4)
	check(i, 2111, false, 0)
	p[1].cwnd = 10
	check(a, 2900, false, 3)
	p[3].cwnd = 3
	p[3].unacked = 1
	check(a, 4000, false, 3)
	p[3].unacked = 0
	queued[3] = true
	check(a, 5100, false, 3)
	queued[3] = false
	check(a, 6200, false, 1)
	check(u, 6201, false, 3)
	p[4].cwnd = 1
	p[1].cwnd = 4
	check(b, 7300, false, 4)
	if r.info.Moved != 3 || r.info.Busy != 2 || r.info.NoSpare != 1 || f.assigned[1] != 1 {
		t.Fatal(r.info)
	}
}
func TestRecoveryGate(t *testing.T) {
	c := new(linkConn)
	if c.RecoveryEnabled() || c.RecoveryProbe(true) {
		t.Fatal("unconfigured")
	}
	p := lanePoint{unacked: 1}
	r := &laneRecovery{read: []func() (lanePoint, bool){func() (lanePoint, bool) { return p, true }}}
	c.aux.Store(&streamPeer{flows: flowTable{recovery: r}})
	r.info.TailProbes = true
	if !c.RecoveryEnabled() || !c.RecoveryProbe(true) {
		t.Fatal("unacked")
	}
	p.BytesAcked++
	if c.RecoveryProbe(false) {
		t.Fatal("probing despite ACK progress")
	}
	for _, q := range []lanePoint{{}, {unacked: 1, notsent: 1}, {unacked: 1, ca: 3}, {unacked: 1, backoff: 1}} {
		p = q
		if c.RecoveryProbe(true) {
			t.Fatal("unwanted probe")
		}
	}
	if r.probes.Load() != 1 {
		t.Fatal("probe counter")
	}
}
