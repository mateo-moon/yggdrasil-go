package core

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	iwt "github.com/Arceliar/ironwood/types"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

// Allow route lookups to complete while the dialer is silent. The listener
// must not send an unsolicited session opener, even when it retries.
func TestMultiListenerDiscovery(t *testing.T) {
	a, b := newQuicTestNode(t, 2), newQuicTestNode(t, 2)
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	go a.HandleConn(b.PublicKey(), left, 0)
	go b.HandleConn(a.PublicKey(), right, 0)
	listener := streamLane{pc: a.PacketConn, key: keyArray(b.PublicKey())}
	dialer := streamLane{pc: b.PacketConn, key: keyArray(a.PublicKey())}

	until := time.Now().Add(8 * time.Second)
	for len(listener.pc.PacketConn.Debug.GetPaths()) == 0 {
		if time.Now().After(until) {
			t.Fatal("listener did not discover return path")
		}
		listener.warm(linkTypeIncoming)
		time.Sleep(50 * time.Millisecond)
	}
	listener.warm(linkTypeIncoming)
	// Only the routing layer is running. It should deliver no session
	// packets to the dialer before the dialer sends its first probe.
	network := dialer.pc.PacketConn
	require_NoError(t, network.SetReadDeadline(time.Now().Add(200*time.Millisecond)))
	if _, _, err := network.ReadFrom(make([]byte, 1)); err != iwt.ErrTimeout {
		t.Fatalf("expected no session traffic at dialer, got %v", err)
	}
	require_NoError(t, network.SetReadDeadline(time.Time{}))
	if listener.ready.Load() || dialer.ready.Load() {
		t.Fatal("route discovery alone marked stream ready")
	}
	listener.conn = &linkConn{Conn: left}
	dialer.conn = &linkConn{Conn: right}
	listener.wake, dialer.wake = make(chan struct{}, 1), make(chan struct{}, 1)
	go listener.serve(a.ctx, linkTypeIncoming)
	go dialer.serve(b.ctx, linkTypeEphemeral)
	go a.multi.pump(a.ctx, listener.pc, &listener)
	go b.multi.pump(b.ctx, dialer.pc, &dialer)
	until = time.Now().Add(8 * time.Second)
	for !dialer.ready.Load() || !listener.ready.Load() {
		if time.Now().After(until) {
			t.Fatal("probe or reply missing")
		}
		dialer.warm(linkTypeEphemeral)
		time.Sleep(100 * time.Millisecond)
	}
}

type priorityTrace struct {
	sync.Mutex
	changes []qlog.StreamPriorityUpdated
}

func (p *priorityTrace) trace(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return p }
func (p *priorityTrace) AddProducer() qlogwriter.Recorder                                { return p }
func (p *priorityTrace) Close() error                                                    { return nil }
func (p *priorityTrace) RecordEvent(e qlogwriter.Event) {
	if update, ok := e.(qlog.StreamPriorityUpdated); ok {
		p.Lock()
		defer p.Unlock()
		p.changes = append(p.changes, update)
	}
}

func TestReservedTransportPriority(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []SetupOption
	}{
		{"round-robin", nil},
		{"reserved", []SetupOption{QUICReservation{"8443", 65536}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := newQuicTestNode(t, 4, tc.opts...), newQuicTestNode(t, 4, tc.opts...)
			var logs [2]priorityTrace
			a.links.quic.quicconfig.Tracer = logs[0].trace
			b.links.quic.quicconfig.Tracer = logs[1].trace
			waitQuicPair(t, a, b, 4)
			for i := range logs {
				p := &logs[i]
				p.Lock()
				got := append([]qlog.StreamPriorityUpdated(nil), p.changes...)
				p.Unlock()
				if len(tc.opts) == 0 {
					if len(got) != 0 {
						t.Errorf("peer %d changed round-robin priorities: %+v", i, got)
					}
					continue
				}
				want := qlog.StreamPriorityUpdated{StreamID: 0, Urgency: 0, Incremental: false}
				if len(got) != 1 || got[0] != want {
					t.Errorf("peer %d priorities: got %+v, want only %+v", i, got, want)
				}
			}
		})
	}
}
