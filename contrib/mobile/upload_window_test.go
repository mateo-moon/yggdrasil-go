package mobile

import (
	"bytes"
	"encoding/binary"
	"sync"
	"testing"
	"time"
)

// Recompute the IPv6 pseudo-header and entire TCP checksum from scratch.
// Include the checksum field so a valid received packet returns zero.
func windowTestSum(p []byte) uint16 {
	total := uint32(len(p)-40) + 6
	for i := 8; i < len(p); i += 2 {
		total += uint32(p[i]) << 8
		if i+1 < len(p) {
			total += uint32(p[i+1])
		}
	}
	for total>>16 != 0 {
		total = total&65535 + total>>16
	}
	return ^uint16(total)
}

func windowTestPacket(id int, inbound bool, flags byte, seq, ack uint32, wnd uint16, options []byte, payload int) []byte {
	p := make([]byte, 60+len(options)+payload)
	p[0], p[6], p[7] = 0x60, 6, 64
	be := binary.BigEndian
	be.PutUint16(p[4:], uint16(len(p)-40))
	src, dst := byte(1), byte(2)
	sport, dport := uint16(31000+id), uint16(39761)
	if inbound {
		src, dst = dst, src
		sport, dport = dport, sport
	}
	p[8], p[23], p[24], p[39] = 2, src, 2, dst
	be.PutUint16(p[40:], sport)
	be.PutUint16(p[42:], dport)
	be.PutUint32(p[44:], seq)
	be.PutUint32(p[48:], ack)
	p[52], p[53] = byte((20+len(options))/4)<<4, flags
	be.PutUint16(p[54:], wnd)
	copy(p[60:], options)
	for i := 60 + len(options); i < len(p); i++ {
		p[i] = byte(i * 31)
	}
	be.PutUint16(p[56:], windowTestSum(p))
	return p
}

func windowTestOpen(t *testing.T, w *uploadWindow, now time.Time, id int, isn uint32, scale byte) {
	t.Helper()
	syn := windowTestPacket(id, false, 2, isn, 0, 65535, []byte{2, 4, 5, 160, 1, 3, 3, 6}, 0)
	synAck := windowTestPacket(id, true, 0x12, 7700, isn+1, 61440, []byte{2, 4, 31, 196, 1, 3, 3, scale}, 0)
	for i, p := range [][]byte{syn, synAck, windowTestPacket(id, false, 16, isn+1, 7701, 65000, nil, 0)} {
		before := bytes.Clone(p)
		if i == 1 {
			w.incoming(p, now)
		} else {
			w.outgoing(p, now)
		}
		if !bytes.Equal(before, p) {
			t.Fatalf("handshake packet %d was modified", i)
		}
	}
}

func windowTestUpload(t *testing.T, w *uploadWindow, now time.Time, id int, seq uint32, n int) {
	t.Helper()
	p := windowTestPacket(id, false, 16, seq, 7701, 49000, nil, n)
	before := bytes.Clone(p)
	w.outgoing(p, now)
	if !bytes.Equal(p, before) {
		t.Fatal("outgoing packet was modified")
	}
}

func windowTestCheck(t *testing.T, w *uploadWindow, now time.Time, id int, ack uint32, peer, want uint16, payload int) {
	t.Helper()
	p := windowTestPacket(id, true, 16, 7701, ack, peer, []byte{1, 1, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8}, payload)
	before := bytes.Clone(p)
	w.incoming(p, now)
	if got := binary.BigEndian.Uint16(p[54:]); got != want {
		t.Errorf("flow %d ack %d window %d, want %d (peer %d)", id, ack, got, want, peer)
	}
	if windowTestSum(p) != 0 {
		t.Error("bad TCP checksum after processing")
	}
	if !bytes.Equal(p[:54], before[:54]) || !bytes.Equal(p[58:], before[58:]) {
		t.Error("modified bytes outside window/checksum")
	}
}

func TestUploadWindowActiveSenders(t *testing.T) {
	var w uploadWindow
	now := time.Unix(42, 0)
	for i := range 8 {
		windowTestOpen(t, &w, now, i, 1000, 3)
		windowTestUpload(t, &w, now, i, 1001, 0)  // pure ACK
		windowTestUpload(t, &w, now, i, 1001, 31) // small echo
	}
	// Idle sockets do not claim a share. A data-bearing ACK still needs
	// the same treatment and checksum, including odd-length data.
	windowTestCheck(t, &w, now, 0, 1032, 65535, 8192, 1371)
	for i := range 8 {
		windowTestUpload(t, &w, now, i, 1032, 512)
		// Check the newly active flow so previous large grants do not
		// mask the new division of the shared budget.
		want := uint16(min(65535, (524288/(i+1))/8))
		windowTestCheck(t, &w, now, i, 1544, 65535, want, 0)
	}
	for i := range 8 {
		windowTestCheck(t, &w, now, i, 600000, 65535, 8192, 0)
	}
	// Only flow 0 continues to upload. Pure ACKs do not renew leases.
	now = now.Add(390 * time.Millisecond)
	for i := range 8 {
		windowTestUpload(t, &w, now, i, 600000, 0)
	}
	windowTestUpload(t, &w, now, 0, 600000, 1430)
	windowTestCheck(t, &w, now, 0, 601430, 65535, 8192, 0)
	windowTestCheck(t, &w, now.Add(20*time.Millisecond), 0, 601430, 65535, 65535, 0)
	windowTestCheck(t, &w, now.Add(time.Second), 0, 1200000, 65535, 8192, 0)
}

func TestUploadWindowRightEdge(t *testing.T) {
	for _, isn := range []uint32{999, 0xfffffdff} {
		var w uploadWindow
		now := time.Unix(42, 0)
		for i := range 8 {
			windowTestOpen(t, &w, now, i, isn, 3)
		}
		windowTestUpload(t, &w, now, 0, isn+1, 1400)
		ack := isn + 1 + 256
		windowTestCheck(t, &w, now, 0, ack, 65535, 65535, 0)
		for i := 1; i < 8; i++ {
			windowTestUpload(t, &w, now, i, isn+1, 1400)
		}
		// Rounding down the new grant here would retract the right
		// edge by one byte. The ACK may cross the 32-bit boundary.
		windowTestCheck(t, &w, now, 0, ack+1001, 65535, 65535-125, 0)
		windowTestCheck(t, &w, now, 0, ack+524280, 65535, 8192, 0)
		windowTestCheck(t, &w, now, 0, ack+524281, 300, 300, 0)
		windowTestCheck(t, &w, now, 0, ack+524282, 0, 0, 0)
	}
}

func TestUploadWindowHandshake(t *testing.T) {
	now := time.Unix(42, 0)
	var w uploadWindow
	windowTestUpload(t, &w, now, 0, 1001, 1024)
	windowTestCheck(t, &w, now, 0, 2025, 65535, 65535, 0)
	windowTestOpen(t, &w, now, 0, 3000, 3)
	windowTestCheck(t, &w, now, 0, 3001, 65535, 8192, 0)
	windowTestUpload(t, &w, now, 0, 3001, 1400)
	windowTestCheck(t, &w, now, 0, 4401, 65535, 65535, 0)
	// Same four-tuple, new initial sequence and peer scale. No old
	// window or activity from the previous connection may leak in.
	windowTestOpen(t, &w, now, 0, 5000, 2)
	windowTestCheck(t, &w, now, 0, 5001, 65535, 16384, 0)
}

func TestUploadWindowSkip(t *testing.T) {
	now := time.Unix(42, 0)
	ack := func(opt []byte) []byte { return windowTestPacket(0, true, 16, 7701, 1001, 65535, opt, 0) }
	cases := map[string][]byte{
		"nil": nil, "short": ack(nil)[:59], "truncated": ack([]byte{1, 1, 1, 1})[:60],
		"bad length": ack([]byte{2, 0, 0, 0}), "overrun": ack([]byte{8, 10, 0, 0}),
		"TCP MD5":  ack(append([]byte{19, 18}, make([]byte, 18)...)),
		"TCP AO":   ack(append([]byte{29, 16}, make([]byte, 14)...)),
		"fragment": ack(nil), "version": ack(nil), "data offset": ack(nil),
		"other peer": ack(nil), "other port": ack(nil),
	}
	cases["fragment"][6] = 44
	cases["version"][0] = 0x40
	cases["data offset"][52] = 0xf0
	cases["other peer"][23]++
	cases["other port"][41]++
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			var w uploadWindow
			windowTestOpen(t, &w, now, 0, 1000, 3)
			before := bytes.Clone(p)
			w.incoming(p, now)
			w.outgoing(p, now)
			if !bytes.Equal(p, before) {
				t.Fatal("unsupported packet was modified")
			}
		})
	}
}

func TestUploadWindowConcurrent(t *testing.T) {
	var w uploadWindow
	now := time.Unix(42, 0)
	var wg sync.WaitGroup
	for i := range 8 {
		windowTestOpen(t, &w, now, i, 1000, 3)
		wg.Go(func() {
			for j := range 50 {
				seq := uint32(1001 + 1024*j)
				w.outgoing(windowTestPacket(i, false, 16, seq, 7701, 32000, nil, 1024), now)
				p := windowTestPacket(i, true, 16, 7701, seq+1024, 65535, nil, 0)
				w.incoming(p, now)
				if windowTestSum(p) != 0 {
					t.Error("concurrent update broke TCP checksum")
					return
				}
			}
		})
	}
	wg.Wait()
	for i := range 8 {
		windowTestCheck(t, &w, now, i, 600000, 65535, 8192, 0)
	}
}

// When a sixth uploader starts, its exact share is not representable in
// eight-byte window units. The old right edge still has to be respected.
func TestUploadWindowFractionalShare(t *testing.T) {
	var w uploadWindow
	now := time.Unix(42, 0)
	for i := range 6 {
		windowTestOpen(t, &w, now, i, 1000, 3)
	}
	windowTestUpload(t, &w, now, 0, 1001, 1024)
	windowTestCheck(t, &w, now, 0, 2025, 65535, 65535, 0)
	for i := 1; i < 6; i++ {
		windowTestUpload(t, &w, now, i, 1001, 1024)
	}
	const left = 524288 / 6
	windowTestCheck(t, &w, now, 0, 2025+524280-left, 65535, (left+7)/8, 0)
}

func TestUploadWindowInvalidHandshake(t *testing.T) {
	now := time.Unix(42, 0)
	scaled := []byte{1, 3, 3, 3}
	for _, tc := range []struct {
		name               string
		syn, reply         []byte
		synData, replyData int
		ack                uint32
	}{
		{"wrong acknowledgment", scaled, scaled, 0, 0, 1002},
		{"no offered scaling", nil, scaled, 0, 0, 1001},
		{"no returned scaling", scaled, nil, 0, 0, 1001},
		{"bad scaling", scaled, []byte{1, 3, 3, 15}, 0, 0, 1001},
		{"duplicate scaling", scaled, []byte{1, 3, 3, 3, 1, 3, 3, 1}, 0, 0, 1001},
		{"SYN with payload", scaled, scaled, 1, 0, 1002},
		{"SYN-ACK with payload", scaled, scaled, 0, 1, 1001},
		{"unknown option", scaled, []byte{1, 3, 3, 3, 253, 4, 0, 1}, 0, 0, 1001},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var w uploadWindow
			w.outgoing(windowTestPacket(0, false, 2, 1000, 0, 65535, tc.syn, tc.synData), now)
			w.incoming(windowTestPacket(0, true, 18, 7700, tc.ack, 65535, tc.reply, tc.replyData), now)
			windowTestCheck(t, &w, now, 0, 1005, 65535, 65535, 0)
		})
	}
}

func TestUploadWindowCloseAndMinimum(t *testing.T) {
	var w uploadWindow
	now := time.Unix(42, 0)
	for i := range 40 {
		windowTestOpen(t, &w, now, i, 1000, 3)
		windowTestUpload(t, &w, now, i, 1001, 1024)
	}
	windowTestCheck(t, &w, now, 0, 70000, 65535, 2048, 0)
	for i := 1; i < 40; i++ {
		if i%2 == 0 {
			w.outgoing(windowTestPacket(i, false, 17, 2025, 7701, 65000, nil, 0), now)
		} else {
			w.incoming(windowTestPacket(i, true, 20, 7701, 2025, 0, nil, 0), now)
		}
		windowTestCheck(t, &w, now, i, 80000, 65535, 65535, 0)
	}
	windowTestCheck(t, &w, now, 0, 80000, 65535, 65535, 0)
}
