package core

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
	"time"
)

// Synthetic TCP header shapes. id zero belongs to the interactive port.
func shiftPacket(id, seq int, flags byte, size int, reverse bool) []byte {
	p := testIPv6Flow(uint16(20000+id), 6, size, seq)
	dest := uint16(39761)
	if id == 0 {
		dest = 8443
	}
	binary.BigEndian.PutUint16(p[42:], dest)
	if reverse {
		p[23], p[39] = p[39], p[23]
		p[40], p[41], p[42], p[43] = p[42], p[43], p[40], p[41]
	}
	p[52], p[53] = 0x80, flags
	// 12 bytes TCP options: two NOPs and timestamps.
	copy(p[60:], []byte{1, 1, 8, 10})
	return p
}

func TestShiftHeaderShape(t *testing.T) {
	for _, n := range []int{60, 64, 72, 100} {
		p := testIPv6Flow(31000, 6, n, 1)
		p[52] = byte((n-40)/4) << 4
		for flag := 0; flag < 256; flag++ {
			p[53] = byte(flag)
			want := flag == 0x10 || flag == 0x50 || flag == 0x90 || flag == 0xd0
			if pureTCPAck(p) != want {
				t.Fatalf("size=%d flags=%x", n, flag)
			}
		}
		p[53] = 0x10
		p[52] |= 1 // AE bit
		require_True(t, pureTCPAck(p))
		p[52] |= 2
		require_True(t, !pureTCPAck(p))
	}
	for _, n := range []int{72, 73, 8192} {
		p := shiftPacket(1, 1, 0x10, n, false)
		require_Equal(t, pureTCPAck(p), n == 72)
		for _, cut := range []int{0, 41, 59, 60, n - 1} {
			require_True(t, !pureTCPAck(p[:cut]))
		}
	}
	for _, change := range [][2]byte{{0, 0x40}, {6, 17}, {6, 44}, {6, 0}, {52, 0x40}, {52, 0x90}, {5, 40}} {
		p := shiftPacket(1, 1, 0x10, 72, true)
		p[change[0]] = change[1]
		require_True(t, !pureTCPAck(p))
	}
	require_Equal(t, tlsLaneProtocol(10), "ygg-tls-shift-10-v1")
}

func TestShiftAssignment(t *testing.T) {
	f := flowTable{count: 9, ack: 9, ports: map[uint16]bool{8443: true}}
	now := time.Now()
	for i := 1; i <= maxFlows; i++ {
		k, _ := identifyFlow(shiftPacket(i, 1, 0x10, 72, false))
		// Even when the first observation is an ACK, reserve a data lane.
		require_Equal(t, f.carrier(k, 72, false, now, true), 9)
		require_Equal(t, f.lane(k, 1024, false, now), 1+(i-1)%8)
	}
	extra, _ := identifyFlow(shiftPacket(maxFlows+1, 1, 0x10, 72, false))
	priority, _ := identifyFlow(shiftPacket(0, 1, 0x10, 72, false))
	require_Equal(t, f.carrier(extra, 72, true, now, true), 9)
	require_Equal(t, f.carrier(priority, 72, true, now, true), 0)
	require_Equal(t, f.assigned[9], uint64(0))
	require_Equal(t, f.packets[9], uint64(maxFlows+1))
	require_Equal(t, len(f.entries), maxFlows)
	// An ACK refreshes the lifetime, without consuming another assignment.
	key, _ := identifyFlow(shiftPacket(2, 1, 0x10, 72, false))
	require_Equal(t, f.carrier(key, 72, true, now.Add(flowTTL-time.Second), true), 9)
	require_Equal(t, f.lane(key, 1200, true, now.Add(flowTTL+10*time.Second)), 2)
	require_Equal(t, len(f.entries), 1)
	require_Equal(t, f.next, 0)
}

func TestShiftDelivery(t *testing.T) {
	a, b, u := tlsLanePair(t, 8, 8, "")
	toA, toB := quicTestReader(a), quicTestReader(b)
	tlsLaneWait(t, "both shift peers", 20*time.Second, func() bool {
		for _, node := range []*Core{a, b} {
			peers := node.GetPeers()
			if len(peers) != 1 || !peers[0].Up || !allReady(peers[0].TLSLanes, 10) {
				return false
			}
		}
		return true
	})
	for _, d := range []struct {
		src, dst *Core
		out      <-chan []byte
		reverse  bool
	}{{a, b, toB, false}, {b, a, toA, true}} {
		// Check each phase before starting the next. There is deliberately
		// no ordering guarantee between the data and ACK connections.
		var packets, sizes [10]uint64
		for seq, spec := range []struct {
			flags byte
			size  int
			shift bool
		}{
			{0x02, 72, false}, {0x12, 72, false}, {0x10, 72, true}, {0x50, 72, true},
			{0x10, 8192, false}, {0x10, 72, true}, {0x11, 72, false}, {0x14, 72, false},
		} {
			frames := make(map[string]bool)
			for i := 0; i <= 8; i++ {
				p := shiftPacket(i, seq, spec.flags, spec.size, d.reverse)
				n, err := d.src.WriteTo(p, d.dst.LocalAddr())
				require_NoError(t, err)
				require_Equal(t, n, len(p))
				frames[string(p)] = true
				lane := i
				if spec.shift && i != 0 {
					lane = 9
				}
				packets[lane]++
				sizes[lane] += uint64(len(p))
			}
			timeout := time.After(5 * time.Second)
			for len(frames) != 0 {
				select {
				case data := <-d.out:
					if !frames[string(data)] {
						t.Fatalf("phase %d corrupt or duplicate delivery length %d", seq, len(data))
					}
					delete(frames, string(data))
				case <-timeout:
					t.Fatal("missing inner traffic")
				}
			}
			got := d.src.GetPeers()[0].TLSLanes
			require_True(t, allReady(got, 10))
			for i, l := range got {
				flows := uint64(1)
				if i == 9 {
					flows = 0
				}
				if l.Flows != flows || l.Packets != packets[i] || l.IPBytes != sizes[i] || l.QueueDrops != 0 {
					t.Fatalf("phase %d lane %d counts=%d/%d/%d", seq, i, l.Flows, l.Packets, l.IPBytes)
				}
			}
		}
		p := tlsLanePeer(d.src, d.dst)
		if p == nil || !bytes.Equal(p.lanes[9].key[:], d.dst.PublicKey()) {
			t.Fatal("ACK peer key")
		}
		t.Log(fmt.Sprintf("reverse=%v offers=%v", d.reverse, packets))
	}
	require_NoError(t, b.RemovePeer(u, ""))
}
