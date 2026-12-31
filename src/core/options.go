package core

import (
	"crypto/ed25519"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

func (c *Core) _applyOption(opt SetupOption) (err error) {
	switch v := opt.(type) {
	case Peer:
		u, err := url.Parse(v.URI)
		if err != nil {
			return fmt.Errorf("unable to parse peering URI: %w", err)
		}
		err = c.links.add(u, v.SourceInterface, linkTypePersistent)
		switch err {
		case ErrLinkAlreadyConfigured:
			// Don't return this error, otherwise we'll panic at startup
			// if there are multiple of the same peer configured
			return nil
		default:
			return err
		}
	case ListenAddress:
		c.config._listeners[v] = struct{}{}
	case PeerFilter:
		c.config.peerFilter = v
	case NodeInfo:
		c.config.nodeinfo = v
	case NodeInfoPrivacy:
		c.config.nodeinfoPrivacy = v
	case AllowedPublicKey:
		pk := [32]byte{}
		copy(pk[:], v)
		c.config._allowedPublicKeys[pk] = struct{}{}
	case Both2:
		c.config.both2 = true
		c.config.tlsBulkLanes = 8
		return c._applyOption(QUICReservation{Ports: string(v), BulkBytes: 2 << 20})
	case TLSMobileUplink:
		c.config.tlsMobileUplink = bool(v)
	case TLSHomeLanes:
		c.config.tlsHomeLanes = bool(v)
	case TLSAckQueue:
		c.config.tlsAckQueue = bool(v)
	case TLSRouteQueue:
		c.config.tlsRouteQueue = bool(v)
	case TLSBulkLanes:
		if v < 0 || v > 8 {
			return fmt.Errorf("invalid number of auxiliary TLS connections: %d", v)
		}
		c.config.tlsBulkLanes = int(v)
	case TLSUplinkPacing:
		c.config.tlsUplinkPacing = bool(v)
	case QUICStreams:
		if v != 1 && v != 2 && v != 4 && v != 8 {
			return fmt.Errorf("invalid QUIC stream count %d (want 1, 2, 4 or 8)", v)
		}
		c.config.quicStreams = int(v)
	case QUICAdaptiveBulk:
		c.config.bulkScheduling = QUICBulkScheduling{AdaptiveQueue: bool(v), Pacing: bool(v)}
	case QUICBulkScheduling:
		c.config.bulkScheduling = v
	case QUICRecheckStartup:
		c.config.recheckStartup = bool(v)
	case QUICStreamStats:
		c.config.streamStats = bool(v)
	case QUICReservation:
		c.config.interactivePorts = nil
		c.config.bulkBytes = 0
		if v.Ports == "" {
			break
		}
		limit := uint64(maxBulkQueue)
		if c.config.tlsBulkLanes > 0 {
			limit = 2 << 20
		}
		if v.BulkBytes < 2048 || v.BulkBytes > limit {
			return fmt.Errorf("bulk queue must be between 2048 and %d bytes", limit)
		}
		ports := make(map[uint16]bool)
		for _, word := range strings.Split(v.Ports, ",") {
			n, err := strconv.ParseUint(strings.TrimSpace(word), 10, 16)
			if err != nil || n == 0 {
				return fmt.Errorf("invalid interactive port %q", word)
			}
			ports[uint16(n)] = true
		}
		c.config.interactivePorts = ports
		c.config.bulkBytes = v.BulkBytes
	case GroupPassword:
		c.config.groupPassword = string(v)
	}
	return
}

// Both2 enables the pinned eight-lane TLS profile on this core only.
// The value lists the inner interactive ports on both peers.
type Both2 string

func (Both2) isSetupOption() {}

type SetupOption interface {
	isSetupOption()
}

type ListenAddress string
type Peer struct {
	URI             string
	SourceInterface string
}
type NodeInfo map[string]any
type NodeInfoPrivacy bool
type AllowedPublicKey ed25519.PublicKey
type PeerFilter func(net.IP) bool
type GroupPassword string

func (a ListenAddress) isSetupOption()    {}
func (a Peer) isSetupOption()             {}
func (a NodeInfo) isSetupOption()         {}
func (a NodeInfoPrivacy) isSetupOption()  {}
func (a AllowedPublicKey) isSetupOption() {}
func (a PeerFilter) isSetupOption()       {}
func (a GroupPassword) isSetupOption()    {}

// TLSMobileUplink controls active path refresh, aggregate upload pacing
// and responsive service on the primary socket of an outbound Both2 peer.
type TLSMobileUplink bool

func (TLSMobileUplink) isSetupOption() {}

// TLSHomeLanes keeps each tracked Both2 bulk flow on its original round-robin
// data lane across idle bursts. Pure ACKs still use the dedicated ACK lane.
type TLSHomeLanes bool

func (TLSHomeLanes) isSetupOption() {}

// TLSAckQueue enlarges only the receive budget of the dedicated ACK lane.
type TLSAckQueue bool

func (TLSAckQueue) isSetupOption() {}

// TLSRouteQueue preserves short bursts during route and session discovery on
// authenticated auxiliary TLS lanes. It does not change the main routed link.
type TLSRouteQueue bool

func (TLSRouteQueue) isSetupOption() {}

// TLSBulkLanes requests a primary, this many data sockets and one ACK socket over TLS.
type TLSBulkLanes int

func (TLSBulkLanes) isSetupOption() {}

// TLSUplinkPacing caps each outbound Linux TLS bulk socket at 10 Mbit/s.
type TLSUplinkPacing bool

func (TLSUplinkPacing) isSetupOption() {}

// QUICStreams selects stock single-stream or experimental multistream QUIC.
type QUICStreams int

func (QUICStreams) isSetupOption() {}

// QUICReservation assigns traffic by inner TCP/UDP service port in either
// direction. An empty Ports string keeps the original round-robin policy.
type QUICReservation struct {
	Ports     string
	BulkBytes uint64
}

func (QUICReservation) isSetupOption() {}

// QUICAdaptiveBulk enables bounded queue growth and connection-wide pacing
// on the reserved policy's bulk streams only.
type QUICAdaptiveBulk bool

func (QUICAdaptiveBulk) isSetupOption() {}

// QUICBulkScheduling replaces the previous bulk policy. Both switches
// are local to the outbound auxiliary streams of reserved links.
type QUICBulkScheduling struct {
	AdaptiveQueue bool `json:"adaptive_queue"`
	Pacing        bool `json:"pacing"`
	PacePercent   uint `json:"pace_percent,omitempty"` // zero selects the original 125%
}

func (QUICBulkScheduling) isSetupOption()  {}
func (s QUICBulkScheduling) enabled() bool { return s.AdaptiveQueue || s.Pacing }

// QUICRecheckStartup enables conservative delayed validation of the first
// underfilled slow-start signal on this peer's outbound data.
type QUICRecheckStartup bool

func (QUICRecheckStartup) isSetupOption() {}

// QUICStreamStats counts repeated STREAM byte offsets on outbound multistream links.
type QUICStreamStats bool

func (QUICStreamStats) isSetupOption() {}
