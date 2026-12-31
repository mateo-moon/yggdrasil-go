package core

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestTLSReceiptIntegration(t *testing.T) {
	for _, enabled := range []string{"0", "1"} {
		t.Run(enabled, func(t *testing.T) {
			t.Setenv("YGG_TLS_RECEIPTS", enabled)
			t.Setenv("YGG_TLS_DOWNLOAD", "1")
			t.Setenv("YGG_BULK_SELECTION", "1")
			t.Setenv("YGG_TAIL_PROBES", "1")
			a, b, _ := tlsLanePair(t, 8, 8, "")
			_ = quicTestReader(a)
			out := quicTestReader(b)
			tlsLaneWait(t, "all 10 TLS lanes", 20*time.Second, func() bool {
				for _, node := range []*Core{a, b} {
					p := node.GetPeers()
					if len(p) != 1 || !p[0].Up || !allReady(p[0].TLSLanes, 10) {
						return false
					}
				}
				return true
			})
			var packets [10]uint64
			// The first acknowledgement establishes a baseline. Each TLS
			// receipt following it advances the cumulative ACK by 8 KiB.
			for j := 0; j < 20; j++ {
				frames := map[string]bool{}
				for i := 0; i <= 8; i++ {
					n := 103
					if j == 0 {
						n = 72
					}
					if j == 17 {
						n = 1500
					}
					if j == 19 {
						n = 72
					}
					p := shiftPacket(i, j, 0x10, n, true)
					binary.BigEndian.PutUint32(p[48:52], uint32(8192*j))
					frames[string(p)] = true
					sent, err := a.WriteTo(p, b.LocalAddr())
					require_NoError(t, err)
					require_Equal(t, sent, n)
					lane := i
					if i != 0 && (n == 72 || (enabled == "1" && j > 0 && j < 17)) {
						lane = 9
					}
					packets[lane]++
				}
				timeout := time.After(5 * time.Second)
				for len(frames) != 0 {
					select {
					case p := <-out:
						if !frames[string(p)] {
							t.Fatal("corrupt or repeated frame")
						}
						delete(frames, string(p))
					case <-timeout:
						t.Fatal("missing frame")
					}
				}
			}
			lanes := a.GetPeers()[0].TLSLanes
			for i, l := range lanes {
				if packets[i] != l.Packets {
					t.Fatalf("lane %d got %d expected %d", i, l.Packets, packets[i])
				}
			}
			r := lanes[0].Recovery
			if r == nil {
				t.Fatal("missing recovery metrics")
			}
			if r.ReceiptPriority != (enabled == "1") || lanes[0].DownloadPacer == nil || lanes[0].DownloadPacer.Frames == 0 {
				t.Fatal("listener feature mismatch", r)
			}
			client := b.GetPeers()[0].TLSLanes[0]
			if client.DownloadPacer != nil || client.Recovery == nil || client.Recovery.ReceiptPriority {
				t.Fatal("unexpected dialer state", client.Recovery)
			}
			if enabled == "1" {
				require_Equal(t, r.Receipts, uint64(128))
				require_Equal(t, r.ReceiptBytes, uint64(13184))
			} else {
				require_Equal(t, r.Receipts, uint64(0))
			}
			t.Logf("180 frames received intact, %d receipts prioritized, %d bytes", r.Receipts, r.ReceiptBytes)
		})
	}
}
