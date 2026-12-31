package core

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
func startDownload(w *downloadWindow, now time.Time, id int, scale byte) {
	w.incoming(windowTestPacket(id, false, 2, 1000, 0, 65535, []byte{1, 3, 3, scale}, 0), now)
	w.outgoing(windowTestPacket(id, true, 0x12, 7700, 1001, 61440, []byte{1, 3, 3, 3}, 0), now)
}
func TestDownloadCredit(t *testing.T) {
	w := &downloadWindow{reserved: map[uint16]bool{31008: true}}
	now := time.Unix(100, 0)
	for i := range 9 {
		startDownload(w, now, i, 6)
	}
	startDownload(w, now, 9, 0)
	send := func(i int) { w.outgoing(windowTestPacket(i, true, 0x18, 7701, 1001, 65535, nil, 1428), now) }
	check := func(id int, ack uint32, offered, want uint16) {
		t.Helper()
		p := windowTestPacket(id, false, 16, 1001, ack, offered, []byte{1, 1, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8}, 15)
		orig := bytes.Clone(p)
		w.incoming(p, now)
		if got := binary.BigEndian.Uint16(p[54:]); got != want || windowTestSum(p) != 0 || !bytes.Equal(p[:54], orig[:54]) || !bytes.Equal(p[58:], orig[58:]) {
			t.Fatalf("id=%d got %d want %d", id, got, want)
		}
	}
	check(0, 7701, 65535, 4096)
	send(0)
	check(0, 7801, 65535, 24576)
	for i := 1; i < 8; i++ {
		send(i)
	}
	check(0, 7865, 65535, 24575)
	for i := range 8 {
		check(i, 1900000, 65535, 4096)
	}
	check(5, 1900001, 12, 12)
	check(6, 1900002, 0, 0)
	check(7, 1800000, 65535, 65535)
	check(8, 8000, 65535, 65535)
	check(9, 8000, 65535, 65535)
	now = now.Add(65 * time.Second)
	send(1)
	check(1, 1901000, 65535, 24576)
	s := w.snapshot()
	if s.Negotiated != 8 || s.ActiveMax != 8 || s.Largest != 1536<<10 || s.Deferred == 0 || s.Limited == 0 {
		t.Fatal(s)
	}
	p := windowTestPacket(1, false, 16, 1001, 2000000, 65535, []byte{29, 4, 0, 0}, 0)
	before := bytes.Clone(p)
	w.incoming(p, now)
	if !bytes.Equal(before, p) {
		t.Fatal("authenticated option changed")
	}
}
func TestDownloadConcurrent(t *testing.T) {
	w := new(downloadWindow)
	var g sync.WaitGroup
	for i := range 8 {
		g.Go(func() {
			startDownload(w, time.Now(), i, 6)
			for j := range 128 {
				seq := uint32(7701 + j*1428)
				w.outgoing(windowTestPacket(i, true, 0x18, seq, 1001, 65535, nil, 1428), time.Now())
				p := windowTestPacket(i, false, 16, 1001, seq+1428, 65535, nil, 0)
				w.incoming(p, time.Now())
				if windowTestSum(p) != 0 {
					t.Error("bad checksum")
				}
				_ = w.snapshot()
			}
		})
	}
	g.Wait()
	if w.snapshot().Negotiated != 8 {
		t.Fatal(w.snapshot())
	}
}
func TestDownloadLanePair(t *testing.T) {
	t.Setenv("YGG_TLS_DOWNLOAD", "1")
	a, b, _ := tlsLanePair(t, 8, 8, "")
	toA, toB := quicTestReader(a), quicTestReader(b)
	tlsLaneWait(t, "all 10 TLS lanes", 20*time.Second, func() bool {
		for _, n := range []*Core{a, b} {
			p := n.GetPeers()
			if len(p) != 1 || !p[0].Up || !allReady(p[0].TLSLanes, 10) {
				return false
			}
		}
		return true
	})
	send := func(reverse bool, p []byte, want uint16) {
		t.Helper()
		from, dest, ch := b, a, toA
		if reverse {
			from, dest, ch = a, b, toB
		}
		before := bytes.Clone(p)
		if n, err := from.WriteTo(p, dest.LocalAddr()); err != nil || n != len(p) {
			t.Fatal(err)
		}
		select {
		case got := <-ch:
			if len(got) != len(p) || binary.BigEndian.Uint16(got[54:]) != want || windowTestSum(got) != 0 || !bytes.Equal(got[:54], before[:54]) || !bytes.Equal(got[58:], before[58:]) {
				t.Fatalf("unexpected packet, wanted window %d", want)
			}
		case <-time.After(4 * time.Second):
			t.Fatal("no packet")
		}
	}
	for i := range 8 {
		send(false, windowTestPacket(i, false, 2, 1000, 0, 65535, []byte{1, 3, 3, 6}, 0), 65535)
		send(true, windowTestPacket(i, true, 0x12, 7700, 1001, 61440, []byte{1, 3, 3, 3}, 0), 61440)
		send(false, windowTestPacket(i, false, 16, 1001, 7701, 65535, nil, 0), 4096)
	}
	for i := range 8 {
		send(true, windowTestPacket(i, true, 0x18, 7701, 1001, 65535, nil, 1428), 65535)
	}
	send(false, windowTestPacket(7, false, 16, 1001, 9129, 65535, nil, 0), 4096)
	state := a.GetPeers()[0].TLSLanes[0]
	if state.DownloadWindow == nil || state.DownloadWindow.Negotiated != 8 || state.DownloadPacer == nil || state.DownloadPacer.Frames < 8 {
		t.Fatal(state)
	}
	if b.GetPeers()[0].TLSLanes[0].DownloadPacer != nil {
		t.Fatal("dialer paced")
	}
	t.Logf("8 flows, limiter %+v, pacer %+v", state.DownloadWindow, state.DownloadPacer)
}
func TestDownloadHalfClose(t *testing.T) {
	w := new(downloadWindow)
	now := time.Unix(1, 0)
	startDownload(w, now, 1, 6)
	w.incoming(windowTestPacket(1, false, 0x11, 1001, 7701, 65535, nil, 0), now)
	w.outgoing(windowTestPacket(1, true, 0x18, 7701, 1002, 65535, nil, 1428), now)
	p := windowTestPacket(1, false, 16, 1002, 9129, 65535, nil, 0)
	w.incoming(p, now)
	if binary.BigEndian.Uint16(p[54:]) != 24576 || windowTestSum(p) != 0 {
		t.Fatal("half-closed receiver lost its limit")
	}
	w.outgoing(windowTestPacket(1, true, 0x11, 9129, 1002, 65535, nil, 0), now)
	if len(w.conns) != 0 || w.active != 0 {
		t.Fatal("server FIN retained credit")
	}
	startDownload(w, now, 2, 6)
	w.incoming(windowTestPacket(2, false, 4, 0, 0, 0, nil, 0), now)
	if len(w.conns) != 0 {
		t.Fatal("reset retained credit")
	}
}
