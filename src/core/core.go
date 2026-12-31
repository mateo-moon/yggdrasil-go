package core

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/url"

	iwe "github.com/Arceliar/ironwood/encrypted"
	iwn "github.com/Arceliar/ironwood/network"
	iwt "github.com/Arceliar/ironwood/types"
	"github.com/Arceliar/phony"
	"github.com/gologme/log"

	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	"github.com/yggdrasil-network/yggdrasil-go/src/version"
)

// The Core object represents the Yggdrasil node. You should create a Core
// object for each Yggdrasil node you plan to run.
type Core struct {
	// This is the main data structure that holds everything else for a node
	// We're going to keep our own copy of the provided config - that way we can
	// guarantee that it will be covered by the mutex
	phony.Inbox
	*iwe.PacketConn
	ctx    context.Context
	cancel context.CancelFunc
	secret ed25519.PrivateKey
	public ed25519.PublicKey
	links  links
	multi  *multiQUIC
	proto  protoHandler
	log    Logger
	config struct {
		tls *tls.Config // immutable after startup
		//_peers             map[Peer]*linkInfo         // configurable after startup
		_listeners         map[ListenAddress]struct{} // configurable after startup
		peerFilter         func(ip net.IP) bool       // immutable after startup
		nodeinfo           NodeInfo                   // immutable after startup
		nodeinfoPrivacy    NodeInfoPrivacy            // immutable after startup
		_allowedPublicKeys map[[32]byte]struct{}      // configurable after startup
		tlsBulkLanes       int
		tlsRouteQueue      bool
		tlsAckQueue        bool
		tlsMobileUplink    bool
		tlsHomeLanes       bool
		both2              bool
		tlsUplinkPacing    bool
		quicStreams        int // immutable after startup
		interactivePorts   map[uint16]bool
		bulkBytes          uint64
		bulkScheduling     QUICBulkScheduling
		streamStats        bool
		recheckStartup     bool
		groupPassword      string // immutable after startup
	}
	pathNotify func(ed25519.PublicKey)
}

func New(cert *tls.Certificate, logger Logger, opts ...SetupOption) (*Core, error) {
	c := &Core{
		log: logger,
	}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	if c.log == nil {
		// Avoid racing the logger's lazy initialization on first use.
		discard := log.New(io.Discard, "", 0)
		discard.SetCallDepth(2)
		c.log = discard
	}

	if name := version.BuildName(); name != "unknown" {
		c.log.Infoln("Build name:", name)
	}
	if version := version.BuildVersion(); version != "unknown" {
		c.log.Infoln("Build version:", version)
	}

	var err error
	c.config._listeners = map[ListenAddress]struct{}{}
	c.config._allowedPublicKeys = map[[32]byte]struct{}{}
	for _, opt := range opts {
		switch opt.(type) {
		case Peer, ListenAddress:
			// We can't do peers yet as the links aren't set up.
			continue
		default:
			if err = c._applyOption(opt); err != nil {
				return nil, fmt.Errorf("failed to apply configuration option %T: %w", opt, err)
			}
		}
	}
	if c.config.tlsHomeLanes && (!c.config.both2 || c.config.tlsBulkLanes != 8) {
		return nil, fmt.Errorf("TLS home lanes require the eight-lane Both2 profile")
	}
	if c.config.tlsMobileUplink && (!c.config.both2 || !c.config.tlsRouteQueue || c.config.tlsUplinkPacing || c.config.bulkBytes != 2<<20 || c.config.tlsBulkLanes != 8) {
		return nil, fmt.Errorf("mobile pacing requires the Both2 profile and route queues")
	}
	if c.config.tlsAckQueue && c.config.tlsBulkLanes == 0 {
		return nil, fmt.Errorf("TLS ACK queue requires auxiliary TLS lanes")
	}
	if c.config.tlsRouteQueue && c.config.tlsBulkLanes == 0 {
		return nil, fmt.Errorf("TLS route queues require auxiliary TLS lanes")
	}
	if c.config.tlsUplinkPacing && c.config.tlsBulkLanes == 0 {
		return nil, fmt.Errorf("TLS pacing requires TLS bulk lanes")
	}
	if c.config.tlsBulkLanes > 0 && (c.config.quicStreams > 1 || c.config.bulkScheduling.enabled() || len(c.config.interactivePorts) == 0) {
		return nil, fmt.Errorf("TLS lanes require an interactive port reservation and no QUIC multistream options")
	}
	if len(c.config.interactivePorts) > 0 && c.config.quicStreams < 2 && c.config.tlsBulkLanes == 0 {
		return nil, fmt.Errorf("reserving QUIC traffic requires 2, 4 or 8 streams")
	}
	if c.config.bulkScheduling.enabled() && len(c.config.interactivePorts) == 0 {
		return nil, fmt.Errorf("QUIC bulk queue sizing and pacing require reserved interactive ports")
	}
	if c.config.bulkScheduling.AdaptiveQueue && c.config.bulkBytes > maxBulkQueue/4 {
		return nil, fmt.Errorf("adaptive QUIC bulk queue base must be at most %d bytes", maxBulkQueue/4)
	}
	if policy := c.config.bulkScheduling; policy.PacePercent != 0 && (!policy.Pacing || policy.PacePercent < 70 || policy.PacePercent > 150) {
		return nil, fmt.Errorf("QUIC pacing percentage requires pacing and a value between 70 and 150")
	}
	if c.config.streamStats && c.config.quicStreams < 2 {
		return nil, fmt.Errorf("QUIC stream statistics require multiple streams")
	}
	if cert == nil || cert.PrivateKey == nil {
		return nil, fmt.Errorf("no private key supplied")
	}
	var ok bool
	if c.secret, ok = cert.PrivateKey.(ed25519.PrivateKey); !ok {
		return nil, fmt.Errorf("private key must be ed25519")
	}
	if len(c.secret) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("private key is incorrect length")
	}
	c.public = c.secret.Public().(ed25519.PublicKey)

	if c.config.tls, err = c.generateTLSConfig(cert); err != nil {
		return nil, fmt.Errorf("error generating TLS config: %w", err)
	}
	keyXform := func(key ed25519.PublicKey) ed25519.PublicKey {
		return address.SubnetForKey(key).GetKey()
	}
	if c.PacketConn, err = iwe.NewPacketConnWithPassword(
		c.secret,
		c.config.groupPassword,
		iwn.WithBloomTransform(keyXform),
		iwn.WithPeerMaxMessageSize(65535*2),
		iwn.WithPathNotify(c.doPathNotify),
	); err != nil {
		return nil, fmt.Errorf("error creating encryption: %w", err)
	}
	if c.config.quicStreams > 1 || c.config.tlsBulkLanes > 0 {
		c.multi = &multiQUIC{incoming: make(chan lanePacket)}
	}
	c.proto.init(c)
	if err := c.links.init(c); err != nil {
		return nil, fmt.Errorf("error initialising links: %w", err)
	}
	for _, opt := range opts {
		switch opt.(type) {
		case Peer, ListenAddress:
			// Now do the peers and listeners.
			if err = c._applyOption(opt); err != nil {
				return nil, fmt.Errorf("failed to apply configuration option %T: %w", opt, err)
			}
		default:
			continue
		}
	}
	if err := c.proto.nodeinfo.setNodeInfo(c.config.nodeinfo, bool(c.config.nodeinfoPrivacy)); err != nil {
		return nil, fmt.Errorf("error setting node info: %w", err)
	}
	for listenaddr := range c.config._listeners {
		u, err := url.Parse(string(listenaddr))
		if err != nil {
			c.log.Errorf("Invalid listener URI %q specified, ignoring\n", listenaddr)
			continue
		}
		if _, err = c.links.listen(u, "", false); err != nil {
			c.log.Errorf("Failed to start listener %q: %s\n", listenaddr, err)
		}
	}
	return c, nil
}

func (c *Core) RetryPeersNow() {
	phony.Block(&c.links, func() {
		for _, l := range c.links._links {
			select {
			case l.kick <- struct{}{}:
			default:
			}
		}
	})
}

// Stop shuts down the Yggdrasil node.
func (c *Core) Stop() {
	phony.Block(c, func() {
		c.log.Infoln("Stopping...")
		_ = c._close()
		c.log.Infoln("Stopped")
	})
}

// This function is unsafe and should only be ran by the core actor.
func (c *Core) _close() error {
	c.cancel()
	c.links.shutdown()
	err := c.Close()
	return err
}

// Close also unblocks readers waiting on the merged QUIC receive channel.
func (c *Core) Close() error {
	if c.multi != nil {
		c.cancel()
	}
	return c.PacketConn.Close()
}

func (c *Core) MTU() uint64 {
	const sessionTypeOverhead = 1
	MTU := min(c.PacketConn.MTU()-sessionTypeOverhead, 65535)
	return MTU
}

func (c *Core) ReadFrom(p []byte) (n int, from net.Addr, err error) {
	buf := allocBytes(int(c.PacketConn.MTU()))
	defer freeBytes(buf)
	for {
		bs := buf
		if c.multi != nil {
			n, from, err = c.multi.read(c, bs)
		} else {
			n, from, err = c.PacketConn.ReadFrom(bs)
		}
		if err != nil {
			return 0, from, err
		}
		if n == 0 {
			continue
		}
		switch bs[0] {
		case typeSessionTraffic:
			// This is what we want to handle here
		case typeSessionProto:
			var key keyArray
			copy(key[:], from.(iwt.Addr))
			data := append([]byte(nil), bs[1:n]...)
			c.proto.handleProto(nil, key, data)
			continue
		default:
			continue
		}
		bs = bs[1:n]
		copy(p, bs)
		n = min(len(p), len(bs))
		return
	}
}

func (c *Core) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	buf := allocBytes(0)
	defer func() { freeBytes(buf) }()
	buf = append(buf, typeSessionTraffic)
	buf = append(buf, p...)
	pc := c.PacketConn
	if c.multi != nil {
		if lane := c.multi.choose(addr, p); lane != nil {
			if !lane.ready.Load() && lane.hold(buf) {
				return len(p), nil
			}
			pc = lane.pc
		}
	}
	n, err = pc.WriteTo(buf, addr)
	if n > 0 {
		n -= 1
	}
	return
}

func (c *Core) doPathNotify(key ed25519.PublicKey) {
	c.Act(nil, func() {
		if c.pathNotify != nil {
			c.pathNotify(key)
		}
	})
}

func (c *Core) SetPathNotify(notify func(ed25519.PublicKey)) {
	c.Act(nil, func() {
		c.pathNotify = notify
	})
}

type Logger interface {
	Printf(string, ...any)
	Println(...any)
	Infof(string, ...any)
	Infoln(...any)
	Warnf(string, ...any)
	Warnln(...any)
	Errorf(string, ...any)
	Errorln(...any)
	Debugf(string, ...any)
	Debugln(...any)
	Traceln(...any)
}
