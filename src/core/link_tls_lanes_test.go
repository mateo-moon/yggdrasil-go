package core

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/config"
)

// The TLS listener and outbound URI use opposite public keys. Deliberately
// generate a third key for negative cases so rejection isn't a self-dial.
func tlsLanePair(t *testing.T, incoming, outgoing int, reject string) (*Core, *Core, *url.URL) {
	t.Helper()
	return tlsLanePairWithQueue(t, incoming, outgoing, reject, false)
}

func tlsLanePairWithQueue(t *testing.T, incoming, outgoing int, reject string, queue bool) (*Core, *Core, *url.URL) {
	t.Helper()
	return tlsLanePairProfile(t, incoming, outgoing, reject, queue, false)
}

func tlsLanePairProfile(t *testing.T, incoming, outgoing int, reject string, queue, responsive bool) (*Core, *Core, *url.URL) {
	t.Helper()
	ca, cb := config.GenerateConfig(), config.GenerateConfig()
	require_NoError(t, ca.GenerateSelfSignedCertificate())
	require_NoError(t, cb.GenerateSelfSignedCertificate())
	public := func(cfg *config.NodeConfig) ed25519.PublicKey {
		return ed25519.PrivateKey(cfg.PrivateKey).Public().(ed25519.PublicKey)
	}
	allow, pin := public(cb), public(ca)
	switch reject {
	case "allowlist":
		allow = public(config.GenerateConfig())
	case "pin":
		pin = public(config.GenerateConfig())
	}
	node := func(cfg *config.NodeConfig, allowed ed25519.PublicKey, count int) *Core {
		t.Helper()
		opts := []SetupOption{AllowedPublicKey(allowed), GroupPassword("test-tls-lanes")}
		if queue {
			require_Equal(t, count, 8)
			opts = append(opts, Both2("8443"), TLSRouteQueue(true), TLSAckQueue(responsive), TLSMobileUplink(responsive))
		} else {
			opts = append(opts, TLSBulkLanes(count), QUICReservation{"8443", 2 << 20})
		}
		c, err := New(cfg.Certificate, nil, opts...)
		require_NoError(t, err)
		t.Cleanup(c.Stop)
		return c
	}
	a, b := node(ca, allow, incoming), node(cb, public(ca), outgoing)
	u, err := url.Parse("tls://127.0.0.1:0")
	require_NoError(t, err)
	l, err := a.Listen(u, "")
	require_NoError(t, err)
	remote, err := url.Parse(fmt.Sprintf("tls://%s?key=%x", l.Addr(), pin))
	require_NoError(t, err)
	if reject == "unpinned" {
		remote.RawQuery = ""
	}
	require_NoError(t, b.AddPeer(remote, ""))
	return a, b, remote
}

func tlsLaneWait(t *testing.T, what string, timeout time.Duration, condition func() bool) {
	t.Helper()
	until := time.Now().Add(timeout)
	for time.Now().Before(until) {
		if condition() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timed out waiting for " + what)
}

func tlsLanePeer(local, remote *Core) *streamPeer {
	if local.multi != nil {
		if p, ok := local.multi.peers.Load(keyArray(remote.PublicKey())); ok {
			return p.(*streamPeer)
		}
	}
	return nil
}

// Synthetic IPv6 frames traverse the complete authenticated peer stack.
// Reverse traffic reverses both the addresses and ports.
func tlsLanePayload(id, seq int, reverse bool) []byte {
	return tlsLanePayloadSized(id, seq, reverse, 120+31*id+seq)
}

func tlsLanePayloadSized(id, seq int, reverse bool, size int) []byte {
	proto := byte(6)
	if id%2 == 1 {
		proto = 17
	}
	b := testIPv6Flow(uint16(20000+id), proto, size, seq)
	port := uint16(39761)
	if id == 0 {
		port = 8443
	}
	binary.BigEndian.PutUint16(b[42:], port)
	if reverse {
		b[23], b[39] = b[39], b[23]
		b[40], b[41], b[42], b[43] = b[42], b[43], b[40], b[41]
	}
	return b
}

func TestTLSLanesConnection(t *testing.T) {
	for _, count := range []int{3, 8} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			a, b, remote := tlsLanePair(t, count, count, "")
			toA, toB := quicTestReader(a), quicTestReader(b)
			ready := func(local, other *Core, inbound bool) bool {
				p := local.GetPeers()
				if len(p) != 1 || !p[0].Up || p[0].Inbound != inbound || !bytes.Equal(p[0].Key, other.PublicKey()) ||
					len(p[0].QUICStreams) != 0 || !allReady(p[0].TLSLanes, count+2) {
					return false
				}
				peer := tlsLanePeer(local, other)
				return peer != nil && len(peer.lanes) == count+2 && peer.ready() && len(local.GetTree()) > 1
			}
			tlsLaneWait(t, "both TLS peers and all lanes", 20*time.Second, func() bool {
				return ready(a, b, true) && ready(b, a, false)
			})
			// Every lane is a separate connection to the same loopback listener.
			endpoints := make(map[string]bool)
			left, right := tlsLanePeer(a, b), tlsLanePeer(b, a)
			for i := range count + 2 {
				src, dst := right.lanes[i].conn, left.lanes[i].conn
				addr := src.LocalAddr().String()
				if endpoints[addr] || addr != dst.RemoteAddr().String() || src.RemoteAddr().String() != dst.LocalAddr().String() {
					t.Fatalf("unpaired or reused TLS connection on lane %d", i)
				}
				endpoints[addr] = true
			}

			// More than two rounds of new assignments, then revisit the
			// established flows in reverse order. A per-packet scheduler
			// would change the observed assignments.
			const rounds = 4
			flows := count*2 + 2
			want := make([]struct{ flows, packets, bytes uint64 }, count+2)
			for _, dir := range []struct {
				src, dst *Core
				out      <-chan []byte
				reverse  bool
			}{{a, b, toB, false}, {b, a, toA, true}} {
				peer := tlsLanePeer(dir.src, dir.dst)
				next := make([]int, flows)
				deadline := time.After(7 * time.Second)
				for seq := range rounds {
					for j := range flows {
						id := j
						if seq%2 != 0 {
							id = flows - j - 1
						}
						frame := tlsLanePayload(id, seq, dir.reverse)
						n, err := dir.src.WriteTo(frame, dir.dst.LocalAddr())
						require_NoError(t, err)
						require_Equal(t, n, len(frame))
						key, ok := identifyFlow(frame)
						require_True(t, ok)
						peer.flows.Lock()
						entry, ok := peer.flows.entries[key]
						peer.flows.Unlock()
						expected := 0
						if id != 0 {
							expected = 1 + (id-1)%count
						}
						if !dir.reverse {
							counters := &want[expected]
							if seq == 0 {
								counters.flows++
							}
							counters.packets++
							counters.bytes += uint64(len(frame))
						}
						if !ok || entry.lane != expected {
							t.Fatalf("flow %d sequence %d expected lane %d, got %d (found %v)", id, seq, expected, entry.lane, ok)
						}
					}
					// Warm each path before pipelining the remaining rounds.
					if seq != 0 && seq != rounds-1 {
						continue
					}
					total := flows
					if seq != 0 {
						total *= (rounds - 1)
					}
					for range total {
						select {
						case got := <-dir.out:
							if len(got) < 48 {
								t.Fatal("short frame or closed peer")
							}
							port := 40
							if dir.reverse {
								port = 42
							}
							id := int(binary.BigEndian.Uint16(got[port:])) - 20000
							if id < 0 || id >= flows || next[id] > seq || !bytes.Equal(got, tlsLanePayload(id, next[id], dir.reverse)) {
								t.Fatalf("unexpected TLS frame or ordering on flow %d at round %d", id, seq)
							}
							next[id]++
						case <-deadline:
							t.Fatalf("TLS transfer stalled, per-flow counts %v", next)
						}
					}
				}
				for _, n := range next {
					require_Equal(t, n, rounds)
				}
			}

			for _, node := range []*Core{a, b} {
				peers := node.GetPeers()
				require_Equal(t, len(peers), 1)
				require_True(t, allReady(peers[0].TLSLanes, count+2))
				for i, lane := range peers[0].TLSLanes {
					require_Equal(t, lane.Flows, want[i].flows)
					require_Equal(t, lane.Packets, want[i].packets)
					require_Equal(t, lane.IPBytes, want[i].bytes)
					require_True(t, lane.TX > 0 && lane.RX > 0 && lane.QueueDrops == 0 && lane.QueuePeak <= lane.QueueLimit)
					if i == 0 {
						require_True(t, lane.Role == "interactive" && lane.QueueLimit == 131070)
					} else if i == count+1 {
						require_True(t, lane.Role == "ack" && lane.QueueLimit == 2<<20)
					} else {
						require_True(t, lane.Role == "bulk" && lane.QueueLimit == 2<<20)
					}
				}
			}
			// An active auxiliary socket failure must invalidate the entire
			// old group. RemovePeer also stops the persistent redial.
			{
				failed := count
				if count == 8 {
					failed++ // the ACK lane is required too
				}
				require_NoError(t, left.lanes[failed].conn.Close())
				tlsLaneWait(t, "retirement after TLS lane failure", 6*time.Second, func() bool {
					return tlsLanePeer(a, b) != left && tlsLanePeer(b, a) != right
				})
			}
			require_NoError(t, b.RemovePeer(remote, ""))
			tlsLaneWait(t, "TLS auxiliary route teardown", 6*time.Second, func() bool {
				for _, side := range []*streamPeer{left, right} {
					for i := 1; i <= count+1; i++ {
						if !side.lanes[i].pc.IsClosed() {
							return false
						}
					}
				}
				return tlsLanePeer(a, b) == nil && tlsLanePeer(b, a) == nil &&
					len(a.GetPeers()) == 0 && len(b.GetPeers()) == 0
			})
		})
	}
}

func TestTLSLanesOptions(t *testing.T) {
	cfg := config.GenerateConfig()
	require_NoError(t, cfg.GenerateSelfSignedCertificate())
	c, err := New(cfg.Certificate, nil, TLSBulkLanes(8), QUICReservation{"8443", 2 << 20})
	require_NoError(t, err)
	c.Stop()
	reserve := QUICReservation{"8443", 262144}
	for _, options := range [][]SetupOption{
		{TLSBulkLanes(-1), reserve},
		{TLSUplinkPacing(true)},
		{TLSBulkLanes(8), QUICReservation{"8443", (2 << 20) + 1}},
		{QUICStreams(4), QUICReservation{"8443", 2 << 20}},
		{TLSBulkLanes(9), reserve},
		{TLSBulkLanes(3)},
		{TLSBulkLanes(3), reserve, QUICStreams(4)},
		{TLSBulkLanes(3), reserve, QUICBulkScheduling{Pacing: true}},
	} {
		if c, err := New(cfg.Certificate, nil, options...); err == nil {
			c.Stop()
			t.Fatalf("accepted conflicting TLS lane options %v", options)
		}
	}
}

func TestTLSLanesReject(t *testing.T) {
	for _, tc := range []struct {
		reason             string
		incoming, outgoing int
	}{{"pin", 3, 3}, {"unpinned", 3, 3}, {"allowlist", 3, 3}, {"fewer", 3, 8}, {"more", 8, 3}} {
		t.Run(tc.reason, func(t *testing.T) {
			a, b, _ := tlsLanePair(t, tc.incoming, tc.outgoing, tc.reason)
			tlsLaneWait(t, "TLS rejection", 8*time.Second, func() bool {
				for _, c := range []*Core{a, b} {
					for _, p := range c.GetPeers() {
						if p.Up || len(p.TLSLanes) != 0 {
							t.Fatal("unexpected authenticated TLS peer or lanes")
						}
					}
				}
				p := b.GetPeers()
				return len(p) == 1 && !p[0].Up && p[0].LastError != nil
			})
			require_True(t, tlsLanePeer(a, b) == nil && tlsLanePeer(b, a) == nil)
		})
	}
}

// An identical group ID from another authenticated peer cannot complete
// the group. Retrying an occupied index does not replace the first socket.
func TestTLSLanesAssembly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := &tlsLaneListener{ctx: ctx, groups: make(chan *tlsLaneGroup)}
	parts := make(chan laneFragment)
	done := make(chan struct{})
	go func() { defer close(done); l.assemble(parts, 4) }()
	add := func(peer byte, index int) (net.Conn, net.Conn) {
		t.Helper()
		a, b := net.Pipe()
		t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
		select {
		case parts <- laneFragment{peer: keyArray{peer}, id: [32]byte{99}, index: index, conn: a}:
		case <-l.groups:
			t.Fatal("premature group")
		case <-time.After(2 * time.Second):
			t.Fatal("assembly blocked")
		}
		return a, b
	}
	closed := func(c net.Conn) {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("socket not released: %v", err)
		}
	}
	first, _ := add(1, 0)
	_, dup := add(1, 0)
	closed(dup)
	_, unrelated := add(2, 1)
	last, _ := add(1, 3)
	third, _ := add(1, 2)
	second, _ := add(1, 1)
	select {
	case g := <-l.groups:
		defer g.Close()
		if g.peer != (keyArray{1}) || g.Conn != first || len(g.sockets) != 4 {
			t.Fatal("wrong assembled identity or primary socket")
		}
		for i, s := range []net.Conn{first, second, third, last} {
			if g.sockets[i] != s {
				t.Fatalf("wrong socket for lane %d", i)
			}
		}
	case <-time.After(2 * time.Second):
		t.Fatal("complete group did not arrive")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("assembly did not exit")
	}
	closed(unrelated)
}

// TestTLSRouteQueueExpiry exercises actual TLS auxiliary lanes on loopback.
// Neither endpoint sends traffic during the idle period. Avoid changing
// protocol timers to make sure the default session and path expiries interact.
func TestTLSRouteQueueExpiry(t *testing.T) {
	if testing.Short() {
		t.Skip("uses real 60-second inactivity timers")
	}
	a, b, _ := tlsLanePairWithQueue(t, 8, 8, "", true)
	toA, toB := quicTestReader(a), quicTestReader(b)
	ready := func(n *Core) bool {
		peers := n.GetPeers()
		if len(peers) != 1 || !peers[0].Up || !allReady(peers[0].TLSLanes, 10) {
			return false
		}
		for i, l := range peers[0].TLSLanes {
			if (l.Pending != nil) != (i != 0) {
				t.Fatalf("unexpected queue registration at lane %d", i)
			}
		}
		return true
	}
	tlsLaneWait(t, "queue peers", 20*time.Second, func() bool { return ready(a) && ready(b) })
	burst := func(src, dst *Core, got <-chan []byte, id int, reverse bool) {
		t.Helper()
		var want [][]byte
		// A single burst must exercise more than the old 128 KiB budget.
		for seq := range 240 {
			frame := tlsLanePayloadSized(id, seq, reverse, 1500)
			n, err := src.WriteTo(frame, dst.LocalAddr())
			require_NoError(t, err)
			require_Equal(t, n, len(frame))
			want = append(want, frame)
		}
		deadline := time.After(5 * time.Second)
		for i, x := range want {
			select {
			case y := <-got:
				if !bytes.Equal(x, y) {
					t.Fatalf("cold flow %d out of order or missing at packet %d", id, i+1)
				}
			case <-deadline:
				t.Fatalf("timed out at packet %d", i+1)
			}
		}
	}
	burst(a, b, toB, 1, false)
	burst(b, a, toA, 2, true)
	before := a.GetPeers()[0].TLSLanes[1].Pending
	time.Sleep(63 * time.Second)
	if !ready(a) || !ready(b) {
		t.Fatal("TLS connection closed while idle")
	}
	burst(a, b, toB, 1, false)
	burst(b, a, toA, 2, true)
	after := a.GetPeers()[0].TLSLanes[1].Pending
	if after.SessionQueued <= before.SessionQueued || after.SessionQueued != after.SessionFlushed || after.PathQueued <= before.PathQueued || after.PathQueued != after.PathFlushed || after.SessionDropped != 0 || after.PathDropped != 0 {
		t.Fatalf("before %+v after %+v", before, after)
	}
}

// Keep only the primary active across the real path and session timers.
// All bulk sockets should still have a return route on the next transfer.
func TestTLSActiveRefresh(t *testing.T) {
	if testing.Short() {
		t.Skip("uses real 60-second inactivity timers")
	}
	a, b, _ := tlsLanePairProfile(t, 8, 8, "", true, true)
	tlsLaneWait(t, "responsive peers", 20*time.Second, func() bool {
		for _, n := range []*Core{a, b} {
			p := n.GetPeers()
			if len(p) != 1 || !p[0].Up || !allReady(p[0].TLSLanes, 10) {
				return false
			}
		}
		return true
	})
	toA, toB := quicTestReader(a), quicTestReader(b)
	burst := func(n, dst *Core, got <-chan []byte, id, size, count int) {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for i := range count {
			data := tlsLanePayloadSized(id, i, false, size)
			_, err := n.WriteTo(data, dst.LocalAddr())
			require_NoError(t, err)
		}
		for i := range count {
			select {
			case data := <-got:
				if !bytes.Equal(data, tlsLanePayloadSized(id, i, false, size)) {
					t.Fatalf("flow %d sequence %d", id, i)
				}
			case <-deadline:
				t.Fatalf("timed out waiting for %d", i)
			}
		}
	}
	pending := func(n *Core) uint64 {
		var admissions uint64
		lanes := n.GetPeers()[0].TLSLanes
		for i, l := range lanes[1:] {
			size := uint64(2 << 20)
			if i == 8 {
				size = 512 << 10
			}
			if l.Receive == nil || l.Receive.Limit != size || l.Receive.Drops != 0 || l.Pending == nil || l.Pending.PathDropped+l.Pending.SessionDropped != 0 {
				t.Fatalf("lane %d rx %+v pending %+v", i+1, l.Receive, l.Pending)
			}
			admissions += l.Pending.PathQueued + l.Pending.SessionQueued
		}
		return admissions
	}
	burst(b, a, toA, 1, 1500, 240)
	burst(a, b, toB, 1, 1500, 240)
	before := pending(a) + pending(b)
	for range 22 {
		burst(b, a, toA, 0, 120, 1)
		time.Sleep(3 * time.Second)
	}
	burst(b, a, toA, 1, 1500, 240)
	burst(a, b, toB, 1, 1500, 240)
	l := b.GetPeers()[0].TLSLanes[0]
	after := pending(a) + pending(b)
	t.Logf("before %d after %d refreshes %d paced %+v", before, after, l.Refreshes, l.Uplink)
	if after != before || l.Refreshes < 14 || l.Uplink == nil || l.Uplink.Waits == 0 || l.Uplink.Frames < 480 || a.GetPeers()[0].TLSLanes[0].Uplink != nil {
		t.Fatal("unexpected lane refresh, pacing, or new route lookup")
	}
}
