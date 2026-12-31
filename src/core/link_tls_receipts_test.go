package core

import (
	"encoding/binary"
	"testing"
	"time"
)

func receiptTestPacket(ack uint32, size int, flags byte) []byte {
	p := make([]byte, 60+size)
	p[0], p[6], p[52], p[53] = 0x60, 6, 0x50, flags
	binary.BigEndian.PutUint16(p[4:], uint16(len(p)-40))
	binary.BigEndian.PutUint32(p[48:52], ack)
	return p
}
func TestTLSReceiptCredit(t *testing.T) {
	var c receiptCredit
	l := new(receiptLimiter)
	now := time.Unix(1, 0)
	apply := func(ack uint32, n int, flags byte, want bool) {
		t.Helper()
		if c.use(receiptTestPacket(ack, n, flags), now, l) != want {
			t.Fatal(ack, n, flags, want, c)
		}
	}
	apply(^uint32(0)-2047, 0, 16, false)
	apply(0, 31, 24, true)
	apply(0, 31, 24, false)
	now = now.Add(time.Second)
	apply(8192, 0, 16, false)
	apply(8192, 1200, 24, false)
	apply(16384, 31, 24, false)
	now = now.Add(time.Second)
	apply(32768, 31, 24, true)
	apply(32768, 63, 24, true)
	apply(32768, 192, 24, true)
	apply(32768, 193, 24, false)
	for _, flags := range []byte{1, 2, 4, 0x11, 0x12, 0x14, 0x30} {
		apply(32768+8192, 1, flags, false)
	}
	for i := 0; i <= 61; i++ {
		if c.use(make([]byte, i), now, l) {
			t.Fatal("invalid")
		}
	}
}
func TestTLSReceiptRoute(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		f := flowTable{count: 3, ack: 3, ports: map[uint16]bool{8443: true}, recovery: &laneRecovery{}}
		if enabled {
			f.replies = new(receiptLimiter)
		}
		k := flowKey{6, 1}
		now := time.Unix(10, 0)
		check := func(ack uint32, n, want int) {
			t.Helper()
			p := receiptTestPacket(ack, n, 16)
			if lane := f.routePacket(k, len(p), true, now, pureTCPAck(p), n, p); lane != want {
				t.Fatal(enabled, lane, want)
			}
		}
		check(0, 0, 3)
		want := 1
		if enabled {
			want = 3
		}
		for i := 1; i <= 128; i++ {
			check(uint32(i*8192), 31, want)
		}
		if enabled && (f.recovery.info.Receipts != 128 || f.recovery.info.ReceiptBytes != 128*91) {
			t.Fatal(f.recovery.info)
		}
		check(130*8192, 1428, 1)
		check(131*8192, 31, 1)
		check(132*8192, 0, 3)
		binary.BigEndian.PutUint16(k[33:35], 8443)
		check(0, 0, 0)
		check(8192, 31, 0)
	}
}
func TestTLSReceiptBudget(t *testing.T) {
	l := new(receiptLimiter)
	now := time.Unix(10, 0)
	if !l.allow(now, receiptBurst) || l.allow(now, 1) || l.allow(now.Add(-time.Millisecond), 1) {
		t.Fatal("burst")
	}
	if !l.allow(now.Add(time.Second), receiptBurst) || l.allow(now.Add(time.Second), 1) {
		t.Fatal("refill")
	}
}

// Short replies before the end of the hold must not starve a sustained upload.
// A new full-size segment still restarts the hold and resets reply credit.
func TestTLSReceiptRearm(t *testing.T) {
	var c receiptCredit
	l := new(receiptLimiter)
	apply := func(ms int, ack uint32, n int, want bool) {
		t.Helper()
		got := c.use(receiptTestPacket(ack, n, 0x10), time.Unix(1, 0).Add(time.Duration(ms)*time.Millisecond), l)
		if got != want {
			t.Fatalf("%d ms, ack %d, payload %d: priority=%v, expected %v", ms, ack, n, got, want)
		}
	}
	apply(0, 0, 31, false)
	for i := 1; i < 30; i++ {
		apply(i*10, uint32(i*8192), 31, false)
	}
	apply(300, 30*8192, 31, true)
	apply(301, 31*8192, 1428, false)
	apply(598, 32*8192, 31, false)
	apply(600, 33*8192, 193, false)
	apply(899, 34*8192, 31, false)
	apply(900, 35*8192, 31, true)
	apply(901, 35*8192, 0, false)
	apply(902, 35*8192, 193, false)
	apply(1202, 35*8192, 31, false)
	apply(1502, 35*8192, 31, false)
}
