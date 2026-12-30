package core

import (
	"testing"
	"time"
)

func TestBulkReceive(t *testing.T) {
	for _, state := range []string{"", "1"} {
		t.Run("enabled_"+state, func(t *testing.T) {
			t.Setenv("YGG_LANE_TRACE", "1")
			t.Setenv("YGG_BULK_RECEIVE", state)
			a, b, u := tlsLanePair(t, 2, 2, "")
			_ = quicTestReader(a)
			out := quicTestReader(b)
			tlsLaneWait(t, "ready for delivery", 20*time.Second, func() bool {
				for _, node := range []*Core{a, b} {
					p := node.GetPeers()
					if len(p) != 1 || !p[0].Up || !allReady(p[0].TLSLanes, 4) {
						return false
					}
				}
				return true
			})
			for _, n := range []int{8192, 72, 32768} {
				p := shiftPacket(1, 1, 0x10, n, false)
				_, err := a.WriteTo(p, b.LocalAddr())
				require_NoError(t, err)
				select {
				case data := <-out:
					if string(data) != string(p) {
						t.Fatal("delivery mismatch")
					}
				case <-time.After(5 * time.Second):
					t.Fatal("missing packet")
				}
			}
			got := b.GetPeers()[0].TLSLanes
			if got[0].Receive != nil || got[0].Delivery != nil {
				t.Fatal("shared primary")
			}
			for i, l := range got[1:] {
				want := uint64(131070)
				if i < 2 && state == "1" {
					want = bulkReceiveBytes
				}
				if l.Receive == nil || l.Delivery == nil || l.Receive.Limit != want || l.Receive.Drops != 0 || l.QueueLimit != 2<<20 {
					t.Fatalf("lane %d %+v", i+1, l)
				}
			}
			if *got[1].Delivery != (laneReceived{2, 40960, 40816}) || *got[3].Delivery != (laneReceived{1, 72, 0}) {
				t.Fatal(got[1].Delivery, got[3].Delivery)
			}
			require_NoError(t, b.RemovePeer(u, ""))
		})
	}
}
