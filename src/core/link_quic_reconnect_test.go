package core

import (
	"bytes"
	"testing"
	"time"
)

// Send real traffic in both directions as soon as a replacement is visible.
// Four 768-byte frames leave room for encapsulation in the downstream
// queue. The fifth exceeds the startup budget by exactly its type byte.
func TestReservedColdReconnect(t *testing.T) {
	opt := QUICReservation{"8443", 4096}
	a, b := newQuicTestNode(t, 4, opt), newQuicTestNode(t, 4, opt)
	toA, toB := quicTestReader(a), quicTestReader(b)
	connectQuic(t, a, b, a.PublicKey())
	var oldA, oldB *streamPeer
	waitNew := func(local, remote *Core, old *streamPeer) *streamPeer {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if v, ok := local.multi.peers.Load(keyArray(remote.PublicKey())); ok && v != old {
				d := v.(*streamPeer)
				if d.lanes[1].ready.Load() {
					t.Fatal("missed cold lane")
				}
				return d
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("no new multistream peer")
		return nil
	}
	for cycle := range 2 {
		left, right := waitNew(a, b, oldA), waitNew(b, a, oldB)
		for _, step := range []struct {
			src, dst *Core
			peer     *streamPeer
			port     uint16
		}{{a, b, left, 25001}, {b, a, right, 25002}} {
			for i := range 5 {
				size := 767
				if i == 4 {
					size = 1024
				}
				p := testIPv6Flow(step.port, 6, size, cycle*10+i)
				n, err := step.src.WriteTo(p, step.dst.LocalAddr())
				require_NoError(t, err)
				require_Equal(t, n, len(p))
				clear(p) // WriteTo must have taken a copy
			}
			s := step.peer.lanes[0].conn.streamInfo()[1]
			if s.Ready || s.QueuePeak != 3072 || s.Queued != 3072 || s.QueueDrops != 1 {
				t.Fatalf("cycle %d cold queue not bounded: %+v", cycle, s)
			}
		}
		for _, direction := range []struct {
			ch   chan []byte
			port uint16
		}{{toA, 25002}, {toB, 25001}} {
			for i := range 4 {
				select {
				case p := <-direction.ch:
					if !bytes.Equal(p, testIPv6Flow(direction.port, 6, 767, cycle*10+i)) {
						t.Fatalf("cycle %d missing or reordered packet %d", cycle, i)
					}
				case <-time.After(12 * time.Second):
					t.Fatalf("cycle %d timed out on packet %d", cycle, i)
				}
			}
		}
		for _, peer := range []*streamPeer{left, right} {
			lane := &peer.lanes[1]
			lane.startup.Lock()
			ok := lane.ready.Load() && lane.pending == nil && lane.waiting == 0
			lane.startup.Unlock()
			if !ok {
				t.Fatalf("cycle %d held frames after activation", cycle)
			}
		}
		if cycle == 0 {
			oldA, oldB = left, right
			_ = right.lanes[0].conn.Close()
		}
	}
}
