//go:build darwin

package core

import (
	"golang.org/x/sys/unix"
	"testing"
)

func TestDarwinBoth2(t *testing.T) {
	v := unix.TCPConnectionInfo{Maxseg: 1400, Snd_cwnd: 14000, Snd_ssthresh: 140000, Snd_wnd: 20000, Rto: 120, Srtt: 31, Txbytes: 4096}
	p, ok := darwinPoint(&v)
	if !ok || p.cwnd != 10 || p.ssthresh != 100 || p.rttUS != 31000 || p.rtoUS != 120000 || impaired(p) || p.pending() {
		t.Fatal(p)
	}
	v.Flags = 1
	v.Snd_sbbytes = 1410
	v.Txretransmitpackets = 1
	p, ok = darwinPoint(&v)
	if !ok || p.unacked != 2 || p.notsent == 0 || !impaired(p) || !p.pending() {
		t.Fatal(p)
	}
	v.Flags = 0
	v.Snd_sbbytes = 30
	p, _ = darwinPoint(&v)
	if p.notsent != 0 || p.unacked != 1 || p.BytesAcked != 4066 {
		t.Fatal(p)
	}
	v.Snd_wnd = 0
	if p, _ = darwinPoint(&v); p.notsent == 0 {
		t.Fatal("zero send window must inhibit tail probes")
	}
	v.Maxseg = 0
	if _, ok = darwinPoint(&v); ok {
		t.Fatal("missing TCP stats accepted")
	}
}
