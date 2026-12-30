package core

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestRecoveryIndependentControls(t *testing.T) {
	for _, c := range []struct {
		name, legacy, selectBulk, probes string
		wantSelection, wantProbes        bool
	}{
		{"off", "", "", "", false, false}, {"bulk", "", "1", "", true, false}, {"probes", "", "", "1", false, true},
		{"both", "", "1", "1", true, true}, {"original", "1", "", "", true, true}, {"other", "yes", "0", "no", false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("YGG_RECOVERY", c.legacy)
			t.Setenv("YGG_BULK_SELECTION", c.selectBulk)
			t.Setenv("YGG_TAIL_PROBES", c.probes)
			opts := recoveryOptions()
			if opts.BulkSelection != c.wantSelection || opts.TailProbes != c.wantProbes {
				t.Fatal(opts)
			}
			p := [3]lanePoint{{unacked: 1}, {cwnd: 4}, {cwnd: 10, ssthresh: 2147483647}}
			r := &laneRecovery{info: opts, queued: func(int) bool { return false }}
			for i := range p {
				r.read = append(r.read, func() (lanePoint, bool) { return p[i], true })
			}
			d := &streamPeer{flows: flowTable{count: 3, ack: 3, ports: map[uint16]bool{8443: true}, payloads: new(lanePayloads)}}
			if opts.BulkSelection || opts.TailProbes {
				d.flows.recovery = r
			}
			link := new(linkConn)
			link.aux.Store(d)
			if link.RecoveryEnabled() != c.wantProbes || link.RecoveryProbe(true) != c.wantProbes {
				t.Fatal("primary probe gate")
			}
			f := &d.flows
			k := flowKey{6, 1}
			now := time.Now()
			if f.route(k, 80, true, now, false, 0) != 1 {
				t.Fatal("initial")
			}
			if f.route(k, 72, true, now.Add(time.Second), true, 0) != 3 {
				t.Fatal("pure ACK placement")
			}
			expected := 1
			if c.wantSelection {
				expected = 2
			}
			if f.route(k, 1072, true, now.Add(2*time.Second), false, 1000) != expected {
				t.Fatal("wrong carrier")
			}
			if (r.info.Checked > 0) != c.wantSelection || (r.info.Moved > 0) != c.wantSelection {
				t.Fatal("unexpected selection counters")
			}
			p[1].cwnd = 10
			f.route(k, 72, true, now.Add(5*time.Second), false, 0)
			if f.payloads[0][expected-1] != 1000 || f.payloads[0][2-expected] != 0 {
				t.Fatal("empty close changed attribution")
			}
		})
	}
}
func TestRecoveryPayloadAccounting(t *testing.T) {
	b := make([]byte, 96)
	b[0] = 0x60
	b[6] = 6
	b[52] = 8 << 4
	binary.BigEndian.PutUint16(b[4:], 56)
	if tcpPayloadSize(b) != 24 {
		t.Fatal("TCP options")
	}
	for _, p := range [][]byte{b[:32], b[:84], nil} {
		if tcpPayloadSize(p) != 0 {
			t.Fatal("bad length")
		}
	}
	b[52] = 4 << 4
	if tcpPayloadSize(b) != 0 {
		t.Fatal("short header")
	}
	b[52] = 15 << 4
	if tcpPayloadSize(b) != 0 {
		t.Fatal("long header")
	}
	b[52] = 5 << 4
	b[6] = 17
	if tcpPayloadSize(b) != 0 {
		t.Fatal("UDP")
	}
}
