package core

import (
	"strings"
	"testing"
	"time"
)

func TestTLSHomeLanesOption(t *testing.T) {
	for _, args := range [][]SetupOption{
		{TLSHomeLanes(true)},
		{Both2("8443"), TLSBulkLanes(4), TLSHomeLanes(true)},
	} {
		if _, err := New(nil, nil, args...); err == nil || !strings.Contains(err.Error(), "TLS home lanes") {
			t.Fatalf("expected profile validation, got %v", err)
		}
	}
	var pinned, standard Core
	require_NoError(t, pinned._applyOption(TLSHomeLanes(true)))
	for _, c := range []*Core{&pinned, &standard} {
		require_NoError(t, c._applyOption(Both2("8443")))
	}
	if !pinned.tlsRecoveryOptions().HomeLanes || standard.tlsRecoveryOptions().HomeLanes {
		t.Fatal("home lane selection must be local to the configured core")
	}
	require_NoError(t, pinned._applyOption(TLSHomeLanes(false)))
	if pinned.tlsRecoveryOptions() != standard.tlsRecoveryOptions() {
		t.Fatal("explicitly disabling home lanes must match the default")
	}
}

func TestTLSHomeLanesEightFlows(t *testing.T) {
	for _, tc := range []struct {
		name string
		home bool
	}{
		{"default", false},
		{"pinned", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c Core
			require_NoError(t, c._applyOption(Both2("8443")))
			if tc.home {
				require_NoError(t, c._applyOption(TLSHomeLanes(true)))
			}
			d := &streamPeer{lanes: make([]streamLane, 10)}
			for i := range d.lanes {
				d.lanes[i].conn = new(linkConn)
			}
			main := d.lanes[0].conn
			main.aux.Store(d)
			f := &d.flows
			f.count, f.ack, f.ports = 9, 9, c.config.interactivePorts
			f.payloads = new(lanePayloads)
			r := &laneRecovery{info: c.tlsRecoveryOptions(), queued: func(i int) bool { return i == 8 }}
			f.recovery = r
			var samples [9]lanePoint
			for i := range samples {
				samples[i].cwnd = 100
				r.read = append(r.read, func() (lanePoint, bool) { return samples[i], true })
				if i > 0 {
					r.info.Carrier[i-1] = i
				}
			}
			samples[0].unacked = 1
			if !main.RecoveryEnabled() || !main.RecoveryProbe(true) {
				t.Fatal("primary probes disabled")
			}
			start := time.Now()
			send := func(id, size int, at time.Duration, want int) {
				t.Helper()
				p := shiftPacket(id, 1, 0x10, size, false)
				key, ok := identifyFlow(p)
				if !ok {
					t.Fatal("unrecognized test flow")
				}
				got := f.route(key, len(p), true, start.Add(at), pureTCPAck(p), tcpPayloadSize(p))
				if got != want {
					t.Fatalf("flow %d at %v took lane %d, want %d", id, at, got, want)
				}
			}
			send(0, 72, 0, 0)
			for id := 1; id <= 8; id++ {
				send(id, 72, 0, 9) // ACK first still reserves a data lane.
				send(id, 1072, 0, id)
			}
			// A previously healthy lane starts the next burst impaired.
			// Default recovery borrows 2 even though 2 has its own flow.
			samples[1].cwnd = 3
			carrier := 2
			if tc.home {
				carrier = 1
			}
			send(0, 1072, 65*time.Second, 0)
			for id := 1; id <= 8; id++ {
				want := id
				if id == 1 {
					want = carrier
				}
				send(id, 72, 65*time.Second, 9)
				send(id, 1072, 65*time.Second, want)
			}
			status := main.streamInfo()
			info := status[0].Recovery
			if info == nil || info.HomeLanes != tc.home || !info.BulkSelection || !info.TailProbes ||
				info.Probes != 1 || info.Checked != 8 || info.Impaired != 1 || info.Busy != 1 ||
				info.Carrier[0] != carrier || info.Moved != uint64(carrier-1) || info.Diverted[0] != info.Moved {
				t.Fatalf("unexpected recovery counters: %+v", info)
			}
			if status[0].Packets != 2 || status[9].Packets != 16 || status[9].Flows != 0 {
				t.Fatal("interactive or pure ACK traffic escaped its dedicated lane")
			}
			for i := 1; i <= 8; i++ {
				if status[i].Flows != 1 || tc.home && status[i].Packets != 2 {
					t.Fatalf("wrong assignment on lane %d: %+v", i, status[i])
				}
				if tc.home && (info.Carrier[i-1] != i || info.Diverted[i-1] != 0 ||
					status[0].Payloads[i-1][i-1] != 2000) {
					t.Fatalf("flow %d left its home lane", i)
				}
			}
			samples[1].cwnd = 100
			send(1, 1072, 67*time.Second, 1)
			send(9, 1072, 67*time.Second, 1) // round robin wraps at eight.
			if tc.home && r.info.Moved != 0 {
				t.Fatal("recovered flow switched physical carriers")
			}
		})
	}
}
