// Optional TLS lanes. Every socket retains TLS and Yggdrasil authentication.
// A random ID groups parallel connections from one authenticated node.
package core

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const laneSetupTimeout = 10 * time.Second

type tlsLaneGroup struct {
	net.Conn
	sockets []net.Conn
	peer    keyArray
	once    sync.Once
}

func (g *tlsLaneGroup) Close() error {
	g.once.Do(func() {
		for _, c := range g.sockets {
			if c != nil {
				_ = c.SetDeadline(time.Now())
				_ = c.Close()
			}
		}
	})
	return nil
}
func tlsLaneProtocol(count int) string { return fmt.Sprintf("ygg-tls-shift-%d-v1", count) }

func laneKey(c *tls.Conn, count int) (keyArray, error) {
	s := c.ConnectionState()
	if s.Version != tls.VersionTLS13 || s.NegotiatedProtocol != tlsLaneProtocol(count) || len(s.PeerCertificates) == 0 {
		return keyArray{}, fmt.Errorf("TLS lane negotiation failed")
	}
	pub, ok := s.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return keyArray{}, fmt.Errorf("TLS lane requires a node certificate")
	}
	return keyArray(pub), nil
}

func dialTLSLanes(parent context.Context, d *tls.Dialer, addr string, count int, pins map[keyArray]struct{}, mobileBulk bool) (net.Conn, error) {
	if len(pins) == 0 {
		return nil, fmt.Errorf("TLS lanes require an explicit peer key")
	}
	ctx, cancel := context.WithTimeout(parent, laneSetupTimeout)
	defer cancel()
	var id [32]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	g := &tlsLaneGroup{sockets: make([]net.Conn, count)}
	keys := make([]keyArray, count)
	errs := make([]error, count)
	var wg sync.WaitGroup
	for i := range count {
		dialer := bulkDialer(d, mobileBulk, i, count)
		wg.Go(func() {
			c, err := dialer.DialContext(ctx, "tcp", addr)
			if err != nil {
				errs[i] = err
				cancel()
				return
			}
			g.sockets[i] = c
			key, err := laneKey(c.(*tls.Conn), count)
			if _, allowed := pins[key]; err != nil || !allowed {
				errs[i] = fmt.Errorf("unexpected TLS lane peer")
				cancel()
				return
			}
			keys[i] = key
			deadline, _ := ctx.Deadline()
			err = c.SetDeadline(deadline)
			if err == nil {
				_, err = c.Write(append(id[:32:32], byte(i)))
			}
			if err == nil {
				err = c.SetDeadline(time.Time{})
			}
			if err != nil {
				errs[i] = err
				cancel()
			}
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err == nil && keys[i] != keys[0] {
			err = fmt.Errorf("different TLS lane keys")
		}
		if err != nil {
			_ = g.Close()
			return nil, err
		}
	}
	g.Conn, g.peer = g.sockets[0], keys[0]
	return g, nil
}

type laneFragment struct {
	id    [32]byte
	peer  keyArray
	index int
	conn  net.Conn
}
type tlsLaneListener struct {
	net.Listener
	ctx    context.Context
	cancel context.CancelFunc
	groups chan *tlsLaneGroup
}

func (l *tlsLaneListener) Close() error { l.cancel(); return l.Listener.Close() }
func (l *tlsLaneListener) Accept() (net.Conn, error) {
	select {
	case <-l.ctx.Done():
		return nil, net.ErrClosed
	case g := <-l.groups:
		return g, nil
	}
}

func listenTLSLanes(parent context.Context, li net.Listener, count int) *tlsLaneListener {
	ctx, cancel := context.WithCancel(parent)
	l := &tlsLaneListener{li, ctx, cancel, make(chan *tlsLaneGroup)}
	parts := make(chan laneFragment)
	slots := make(chan struct{}, 32)
	go func() {
		defer l.Close()
		for {
			c, err := li.Accept()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
			default:
				_ = c.Close()
				continue
			}
			go func() {
				transferred := false
				defer func() {
					if !transferred {
						_ = c.Close()
					}
					<-slots
				}()
				if c.SetDeadline(time.Now().Add(laneSetupTimeout)) != nil {
					return
				}
				tc := c.(*tls.Conn)
				if tc.HandshakeContext(ctx) != nil {
					return
				}
				key, err := laneKey(tc, count)
				if err != nil {
					return
				}
				var wire [33]byte
				if _, err = io.ReadFull(c, wire[:]); err != nil || int(wire[32]) >= count {
					return
				}
				f := laneFragment{[32]byte(wire[:32]), key, int(wire[32]), c}
				select {
				case <-ctx.Done():
				case parts <- f:
					transferred = true
				}
			}()
		}
	}()
	go l.assemble(parts, count)
	return l
}

func (l *tlsLaneListener) assemble(parts <-chan laneFragment, count int) {
	type groupID struct {
		peer keyArray
		id   [32]byte
	}
	type entry struct {
		g         *tlsLaneGroup
		remaining int
		expiry    time.Time
	}
	waiting := map[groupID]*entry{}
	defer func() {
		for _, e := range waiting {
			_ = e.g.Close()
		}
	}()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-l.ctx.Done():
			return
		case t := <-ticker.C:
			for id, e := range waiting {
				if !t.Before(e.expiry) {
					_ = e.g.Close()
					delete(waiting, id)
				}
			}
		case f := <-parts:
			id := groupID{f.peer, f.id}
			e := waiting[id]
			if e == nil {
				if len(waiting) >= 16 {
					_ = f.conn.Close()
					continue
				}
				e = &entry{&tlsLaneGroup{peer: f.peer, sockets: make([]net.Conn, count)}, count, time.Now().Add(laneSetupTimeout)}
				waiting[id] = e
			}
			if e.g.sockets[f.index] != nil {
				_ = f.conn.Close()
				continue
			}
			e.g.sockets[f.index] = f.conn
			e.remaining--
			if e.remaining == 0 {
				e.g.Conn = e.g.sockets[0]
				select {
				case l.groups <- e.g:
					delete(waiting, id)
				case <-l.ctx.Done():
					return
				}
			}
		}
	}
}
