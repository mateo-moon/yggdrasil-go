package core

import (
	"testing"
	"time"
)

func TestMobileCarrierSwap(t *testing.T) {
	start := time.Unix(100, 0)
	var samples [9]lanePoint
	var queue [9]bool
	r := &laneRecovery{balanceIdle: true, queued: func(i int) bool { return queue[i] }}
	r.info.BulkSelection = true
	r.info.HomeLanes = true
	for i := range samples {
		samples[i] = lanePoint{cwnd: 40, rttUS: 100000, sendCW: 64000, sendWindow: 512000}
		r.read = append(r.read, func() (lanePoint, bool) { return samples[i], true })
		if i > 0 {
			r.info.Carrier[i-1] = i
		}
	}
	f := flowTable{recovery: r, count: 9, ack: 9, ports: map[uint16]bool{8443: true}}
	send := func(id int, dt time.Duration, n, want int) {
		t.Helper()
		k := flowKey{6, byte(id)}
		if got := f.route(k, n+60, true, start.Add(dt), n == 0, n); got != want {
			t.Fatalf("id %d got lane %d, want %d", id, got, want)
		}
	}
	for i := 1; i <= 8; i++ {
		send(i, 0, 0, 9)
	}
	samples[3].sendCW = 350000
	samples[5].sendCW = 420000
	samples[5].unacked = 1
	samples[7].sendCW = 410000
	queue[7] = true
	samples[8].sendCW = 400000
	samples[8].ca = 3
	send(1, time.Second, 1024, 3)
	samples[1].sendCW = 64000
	send(1, 1100*time.Millisecond, 1024, 3)
	send(1, 1200*time.Millisecond, 0, 9)
	for i := 2; i <= 8; i++ {
		want := i
		if i == 3 {
			want = 1
		}
		send(i, 1250*time.Millisecond, 1024, want)
	}
	if r.info.Moved != 1 || r.info.Carrier != [8]int{3, 2, 1, 4, 5, 6, 7, 8} {
		t.Fatal(r.info)
	}
	samples[3].sendCW = 250000
	samples[1].sendCW = 450000
	samples[3].unacked = 1
	send(1, 4*time.Second, 1024, 3)
	samples[3].unacked = 0
	queue[3] = true
	send(1, 6*time.Second, 1024, 3)
	queue[3] = false
	send(1, 8*time.Second, 31, 3)
	send(1, 10*time.Second, 1024, 1)
	if r.info.Moved != 2 {
		t.Fatal(r.info)
	}
}
func TestMobileCarrierHealth(t *testing.T) {
	p := lanePoint{sendCW: 100000, sendWindow: 40000, rttUS: 100000}
	if uploadRate(p) != 400000 {
		t.Fatal("peer window")
	}
	p.rttUS = 0
	if uploadRate(p) != 0 {
		t.Fatal("unknown RTT")
	}
	p.rttUS = 100000
	p.lost = 1
	if uploadRate(p) != 0 {
		t.Fatal("loss")
	}
}
