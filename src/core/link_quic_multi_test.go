package core

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/config"
)

func testIPv6Flow(port uint16, next byte, size int, seq int) []byte {
	b := make([]byte, size)
	b[0] = 0x60
	b[6] = next
	b[23], b[39] = 1, 2
	binary.BigEndian.PutUint16(b[4:], uint16(size-40))
	binary.BigEndian.PutUint16(b[40:], port)
	binary.BigEndian.PutUint16(b[42:], 443)
	binary.BigEndian.PutUint32(b[44:], uint32(seq))
	return b
}

func TestMultiFlows(t *testing.T) {
	f := flowTable{count: 2}
	a, ok := identifyFlow(testIPv6Flow(28001, 6, 1500, 1))
	require_True(t, ok)
	b, _ := identifyFlow(testIPv6Flow(28002, 6, 60, 1))
	now := time.Now()
	require_Equal(t, f.lane(a, 1500, true, now), 0)
	require_Equal(t, f.lane(b, 60, true, now), 1)
	for i := range 50 {
		p, _ := identifyFlow(testIPv6Flow(28002, 6, 1500, i))
		require_Equal(t, f.lane(p, 1500, true, now), 1)
	}
	udp, ok := identifyFlow(testIPv6Flow(28002, 17, 48, 1))
	require_True(t, ok && udp != b)
	require_Equal(t, f.lane(udp, 48, true, now), 0)
	require_Equal(t, f.assigned, [maxQUICStreams + 2]uint64{2, 1})
	for _, packet := range [][]byte{nil, {}, testIPv6Flow(50, 58, 100, 0), testIPv6Flow(40, 44, 150, 0), testIPv6Flow(20, 6, 48, 0)} {
		_, ok := identifyFlow(packet)
		require_True(t, !ok)
	}
	for i := range maxFlows + 1 {
		k, _ := identifyFlow(testIPv6Flow(uint16(i), 6, 60, 1))
		f.lane(k, 60, true, now)
	}
	require_Equal(t, len(f.entries), maxFlows)
	require_Equal(t, f.lane(b, 60, true, now), 1)
	f.lane(b, 60, true, now.Add(flowTTL))
	require_Equal(t, len(f.entries), 1)

	// A flow that started before the other stream was available stays put.
	cold := flowTable{count: 2}
	require_Equal(t, cold.lane(a, 60, false, now), 0)
	require_Equal(t, cold.lane(b, 60, false, now), 0)
	require_Equal(t, cold.lane(b, 1500, true, now), 0)
	require_Equal(t, cold.lane(udp, 48, true, now), 1)
}

func TestMultiConfigAndClose(t *testing.T) {
	cfg := config.GenerateConfig()
	require_NoError(t, cfg.GenerateSelfSignedCertificate())
	for _, invalid := range []QUICStreams{-1, 0, 3, 5, 6, 7, 9} {
		if c, err := New(cfg.Certificate, nil, invalid); err == nil {
			c.Stop()
			t.Fatalf("accepted %d streams", invalid)
		}
	}
	stock, err := New(cfg.Certificate, nil)
	require_NoError(t, err)
	defer stock.Stop()
	require_True(t, stock.multi == nil)
	multi := newQuicTestNode(t, 8)
	done := make(chan error, 2)
	go func() {
		for range 2 {
			_, _, err := multi.ReadFrom(make([]byte, 1500))
			done <- err
		}
	}()
	require_NoError(t, multi.Close())
	for range 2 {
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("expected read error after close")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("read blocked after close")
		}
	}
}

func newQuicTestNode(t *testing.T, streams int, options ...SetupOption) *Core {
	t.Helper()
	cfg := config.GenerateConfig()
	require_NoError(t, cfg.GenerateSelfSignedCertificate())
	opts := []SetupOption{QUICStreams(streams), GroupPassword("test-quic-pair")}
	c, err := New(cfg.Certificate, nil, append(opts, options...)...)
	require_NoError(t, err)
	t.Cleanup(c.Stop)
	return c
}

func connectQuic(t *testing.T, a, b *Core, key []byte) {
	t.Helper()
	u, err := url.Parse("quic://127.0.0.1:0")
	require_NoError(t, err)
	l, err := a.Listen(u, "")
	require_NoError(t, err)
	remote, err := url.Parse(fmt.Sprintf("quic://%s?key=%x", l.Addr(), key))
	require_NoError(t, err)
	require_NoError(t, b.AddPeer(remote, ""))
}

func waitQuicPair(t *testing.T, a, b *Core, streams int) {
	t.Helper()
	connectQuic(t, a, b, a.PublicKey())
	require_True(t, WaitConnected(a, b))
	limit := time.Now().Add(30 * time.Second)
	for _, node := range []*Core{a, b} {
		for {
			peers := node.GetPeers()
			if len(peers) == 1 && peers[0].Up && (streams == 1 || allReady(peers[0].QUICStreams, streams)) {
				break
			}
			if time.Now().After(limit) {
				t.Fatalf("connection unavailable: %+v", peers)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

// Both peers must read so the primary session can process setup traffic.
func quicTestReader(node *Core) chan []byte {
	ch := make(chan []byte, 128)
	go func() {
		defer close(ch)
		buf := make([]byte, 32769)
		for {
			n, _, err := node.ReadFrom(buf)
			if err != nil {
				return
			}
			select {
			case ch <- bytes.Clone(buf[:n]):
			case <-node.ctx.Done():
				return
			}
		}
	}()
	return ch
}

func TestMultiConnection(t *testing.T) {
	for _, streams := range []int{1, 2, 4, 8} {
		t.Run(fmt.Sprintf("%d", streams), func(t *testing.T) {
			a, b := newQuicTestNode(t, streams), newQuicTestNode(t, streams)
			waitQuicPair(t, a, b, streams)
			toA, toB := quicTestReader(a), quicTestReader(b)
			for _, step := range []struct {
				source, dest *Core
				out          chan []byte
			}{{a, b, toB}, {b, a, toA}} {
				// Establish each flow, then pipeline all flows without requiring
				// any particular interleaving between streams.
				for id := range 8 {
					payload := testIPv6Flow(uint16(2001+id), 6, 100+id*160, 0)
					n, err := step.source.WriteTo(payload, step.dest.LocalAddr())
					require_NoError(t, err)
					require_Equal(t, n, len(payload))
					select {
					case got := <-step.out:
						if !bytes.Equal(got, payload) {
							t.Fatalf("bad first payload on flow %d", id)
						}
					case <-time.After(4 * time.Second):
						t.Fatalf("no first response on flow %d", id)
					}
				}
				for i := 1; i < 16; i++ {
					for id := range 8 {
						payload := testIPv6Flow(uint16(2001+id), 6, 100+id*160, i)
						_, err := step.source.WriteTo(payload, step.dest.LocalAddr())
						require_NoError(t, err)
					}
				}
				next := [8]int{1, 1, 1, 1, 1, 1, 1, 1}
				for range 120 {
					select {
					case got := <-step.out:
						if len(got) < 48 {
							t.Fatal("short packet")
						}
						id := int(binary.BigEndian.Uint16(got[40:])) - 2001
						if id < 0 || id >= 8 || !bytes.Equal(got, testIPv6Flow(uint16(2001+id), 6, 100+id*160, next[id])) {
							t.Fatalf("out of order or corrupted data, expected %v", next)
						}
						next[id]++
					case <-time.After(4 * time.Second):
						t.Fatalf("missing data, expected %v", next)
					}
				}
				require_Equal(t, next, [8]int{16, 16, 16, 16, 16, 16, 16, 16})
			}
			for _, node := range []*Core{a, b} {
				p := node.GetPeers()[0]
				if streams == 1 {
					require_Equal(t, len(p.QUICStreams), 0)
					continue
				}
				require_Equal(t, len(p.QUICStreams), streams)
				for i, st := range p.QUICStreams {
					require_Equal(t, st.ID, i*4)
					require_Equal(t, st.Flows, uint64(8/streams))
					require_Equal(t, st.Packets, uint64(128/streams))
					require_True(t, st.RX > 0 && st.TX > 0)
				}
			}
		})
	}
}

func TestMultiRejectsMismatch(t *testing.T) {
	for _, tc := range []struct {
		name               string
		incoming, outgoing int
		wrongKey           bool
	}{{"stock-dialer", 2, 1, false}, {"stock-listener", 1, 2, false}, {"counts-2-4", 2, 4, false}, {"counts-8-4", 8, 4, false}, {"pin", 8, 8, true}} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := newQuicTestNode(t, tc.incoming), newQuicTestNode(t, tc.outgoing)
			key := a.PublicKey()
			if tc.wrongKey {
				key = b.PublicKey()
			}
			connectQuic(t, a, b, key)
			limit := time.Now().Add(8 * time.Second)
			for time.Now().Before(limit) {
				peers := b.GetPeers()
				if len(peers) == 1 {
					if peers[0].Up {
						t.Fatal("unexpected peering")
					}
					if peers[0].LastError != nil {
						return
					}
				}
				time.Sleep(20 * time.Millisecond)
			}
			t.Fatal("no rejection reported")
		})
	}
}

func allReady(info []QUICStreamInfo, count int) bool {
	if len(info) != count {
		return false
	}
	for i, s := range info {
		if !s.Ready || s.ID != 4*i {
			return false
		}
	}
	return true
}

func TestReservedConnection(t *testing.T) {
	for _, streams := range []int{2, 4, 8} {
		t.Run(fmt.Sprint(streams), func(t *testing.T) {
			opt := QUICReservation{"8443", 16384}
			a, b := newQuicTestNode(t, streams, opt), newQuicTestNode(t, streams, opt)
			waitQuicPair(t, a, b, streams)
			// Single outstanding transfer so intentional overflow cannot
			// obscure the packet and flow accounting in this test.
			toA, toB := quicTestReader(a), quicTestReader(b)
			deliver := func(sender, receiver *Core, got <-chan []byte, p []byte) {
				t.Helper()
				_, err := sender.WriteTo(p, receiver.LocalAddr())
				require_NoError(t, err)
				select {
				case recv := <-got:
					if !bytes.Equal(recv, p) {
						t.Fatal("data mismatch")
					}
				case <-time.After(4 * time.Second):
					t.Fatal("missing packet")
				}
			}
			var want [maxQUICStreams]uint64
			for seq := range 2 {
				for id := range 16 {
					p := testIPv6Flow(uint16(30000+id), 6, 100+id*80, seq)
					if id < 8 {
						binary.BigEndian.PutUint16(p[42:], 8443)
						want[0]++
					} else {
						want[1+(id-8)%(streams-1)]++
					}
					deliver(a, b, toB, p)
					p[23], p[39] = p[39], p[23]
					p[40], p[41], p[42], p[43] = p[42], p[43], p[40], p[41]
					deliver(b, a, toA, p)
				}
			}
			for _, node := range []*Core{a, b} {
				info := node.GetPeers()[0].QUICStreams
				require_True(t, allReady(info, streams))
				for i, s := range info {
					require_Equal(t, s.Packets, want[i])
					require_Equal(t, s.Flows, want[i]/2)
					require_True(t, s.QueuePeak <= s.QueueLimit && s.QueueDrops == 0)
					if i == 0 {
						require_True(t, s.Role == "interactive" && s.QueueLimit == 131070)
					} else {
						require_True(t, s.Role == "bulk" && s.QueueLimit == 16384)
					}
				}
			}
		})
	}
}

func TestReservedPortAssignments(t *testing.T) {
	for _, n := range []int{2, 4, 8} {
		f := flowTable{count: n, ports: map[uint16]bool{8443: true, 22: true}}
		now := time.Now()
		for i := range 16 {
			packet := testIPv6Flow(uint16(30000+i), 6, 100, i)
			binary.BigEndian.PutUint16(packet[42:], 8443)
			k, _ := identifyFlow(packet)
			require_Equal(t, f.lane(k, 100, true, now), 0)
			binary.BigEndian.PutUint16(packet[42:], 39761)
			k, _ = identifyFlow(packet)
			require_Equal(t, f.lane(k, 100, i > 0, now), 1+i%(n-1))
			require_Equal(t, f.lane(k, 100, true, now), 1+i%(n-1))
		}
		reverse, _ := identifyFlow(testIPv6Flow(8443, 6, 60, 0))
		require_Equal(t, f.lane(reverse, 60, true, now), 0)
		udp, _ := identifyFlow(testIPv6Flow(22, 17, 60, 0))
		require_Equal(t, f.lane(udp, 60, true, now), 0)
		for i := range maxFlows {
			k, _ := identifyFlow(testIPv6Flow(uint16(i+10000), 6, 60, 0))
			require_True(t, f.lane(k, 60, true, now) > 0)
		}
		require_Equal(t, len(f.entries), maxFlows)
	}
}

func TestReservedConfig(t *testing.T) {
	cfg := config.GenerateConfig()
	require_NoError(t, cfg.GenerateSelfSignedCertificate())
	for _, tc := range []QUICReservation{{"0", 16384}, {"22,", 16384}, {"70000", 16384}, {"22", 1}, {"22", maxBulkQueue + 1}} {
		c, err := New(cfg.Certificate, nil, QUICStreams(4), tc)
		if err == nil {
			c.Stop()
			t.Fatal("accepted invalid option")
		}
	}
	opt := QUICReservation{"22, 8443", 16384}
	_, err := New(cfg.Certificate, nil, QUICStreams(1), opt)
	require_True(t, err != nil)
	c, err := New(cfg.Certificate, nil, QUICStreams(4), opt)
	require_NoError(t, err)
	defer c.Stop()
	require_True(t, c.config.interactivePorts[22] && c.config.interactivePorts[8443] && c.config.bulkBytes == 16384)
}
