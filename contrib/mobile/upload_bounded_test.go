package mobile

import (
	"testing"
	"time"
)

func TestUploadWindowBounded(t *testing.T) {
	w := &uploadWindow{bounded: true}
	now := time.Unix(100, 0)
	for i := range 8 {
		windowTestOpen(t, w, now, i, 1000, 3)
	}
	windowTestUpload(t, w, now, 0, 1001, 1430)
	windowTestCheck(t, w, now, 0, 2431, 65535, 8192, 31)
	now = now.Add(90 * time.Millisecond)
	windowTestCheck(t, w, now, 0, 2431, 65535, 16384, 31)
	for i := 1; i < 8; i++ {
		windowTestUpload(t, w, now, i, 1001, 1430)
		windowTestCheck(t, w, now, i, 2431, 65535, 8192, 0)
	}
	// Previous solo right edge survives, rounded upward to the scale unit.
	windowTestCheck(t, w, now, 0, 3432, 65535, 16384-125, 0)
	now = now.Add(350 * time.Millisecond)
	windowTestUpload(t, w, now, 6, 330000, 1430)
	now = now.Add(150 * time.Millisecond)
	windowTestCheck(t, w, now, 6, 331430, 65535, 8192, 31)
	windowTestCheck(t, w, now, 6, 331430, 0, 0, 0)
	now = now.Add(65 * time.Second)
	for i := range 8 {
		windowTestUpload(t, w, now, i, 400000, 1430)
	}
	for i := range 8 {
		windowTestCheck(t, w, now.Add(90*time.Millisecond), i, 401430, 65535, 8192, 0)
	}
	st := w.snapshot()
	if st.Largest != 128<<10 || st.GroupCaps == 0 || st.SoloCaps == 0 || st.Deferred == 0 {
		t.Fatal(st)
	}
}

func TestUploadWindowDelivery(t *testing.T) {
	for _, isn := range []uint32{1000, 0xffff6000} {
		w := &uploadWindow{bounded: true}
		start := time.Unix(100, 0)
		windowTestOpen(t, w, start, 0, isn, 3)
		seq := isn + 1
		send := func(ms, total int) {
			for total > 0 {
				n := min(total, 8192)
				windowTestUpload(t, w, start.Add(time.Duration(ms)*time.Millisecond), 0, seq, n)
				seq += uint32(n)
				total -= n
			}
		}
		check := func(ms, completed, credit int) {
			windowTestCheck(t, w, start.Add(time.Duration(ms)*time.Millisecond), 0, isn+1+uint32(completed), 65535, uint16(credit/8), 0)
		}
		send(0, 48<<10)
		check(80, 16<<10, 160<<10)
		send(81, 128<<10)
		check(120, 128<<10, 176<<10)
		send(121, 128<<10)
		check(128, 132<<10, 256<<10)
		send(130, 80<<10)
		check(240, 320<<10, 192<<10)
		send(241, 128<<10)
		check(250, 324<<10, 316<<10)
		send(251, 128<<10)
		check(260, 340<<10, 384<<10)
		// Slower ACKs lower the target but cannot retract the right edge.
		check(400, 344<<10, 380<<10)
		check(410, 560<<10, 192<<10)
		check(420, 640<<10, 128<<10)
		windowTestCheck(t, w, start.Add(425*time.Millisecond), 0, seq, 0, 0, 0)
		send(65000, 16<<10)
		check(65001, 644<<10, 64<<10)
		if s := w.snapshot(); s.Largest != soloLimit || s.Grown == 0 || s.Samples != 3 {
			t.Fatal(s)
		}
	}
}
