package mobile

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	"github.com/yggdrasil-network/yggdrasil-go/src/config"
	"net"
	"net/url"
	"strconv"
	"strings"
)

func validateBoth2(c *config.NodeConfig) error {
	if len(c.Peers) != 1 || len(c.AllowedPublicKeys) != 1 || len(c.Listen) != 0 || len(c.InterfacePeers) != 0 || len(c.MulticastInterfaces) != 0 {
		return errors.New("Both2 needs one private TLS peer and discovery disabled")
	}
	u, err := url.Parse(c.Peers[0])
	if err != nil || u.Scheme != "tls" || u.User != nil || u.Hostname() == "" || u.Path != "" || u.Fragment != "" {
		return errors.New("expected a TLS host and port")
	}
	if p, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || p == 0 {
		return errors.New("invalid TLS port")
	}
	key := c.AllowedPublicKeys[0]
	if b, err := hex.DecodeString(key); err != nil || len(b) != ed25519.PublicKeySize || u.RawQuery != "key="+key {
		return errors.New("supply the VPS public key as 64 hex digits")
	}
	if c.GroupPassword == "" || c.IfMTU != 32768 {
		return errors.New("expected a private group password and MTU 32768")
	}
	return nil
}

// StartBoth2 uses the reference settings without changing process environment
// or other instances of the mobile API. Credentials must be inline.
func (m *Yggdrasil) StartBoth2(profile []byte) error {
	var raw map[string]json.RawMessage
	if json.Unmarshal(profile, &raw) != nil {
		return errors.New("invalid profile")
	}
	for k := range raw {
		if strings.EqualFold(k, "PrivateKeyPath") {
			return errors.New("external keys are disabled")
		}
	}
	var key string
	if json.Unmarshal(raw["PrivateKey"], &key) != nil || len(key) != 128 {
		return errors.New("missing node identity")
	}
	return m.start(profile, true)
}

// A public packet bridge for NEPacketTunnelFlow. Neither method requires
// access to NetworkExtension's private file descriptor.
func (m *Yggdrasil) SendIPv6(packet []byte) error {
	if len(packet) < 40 || packet[0]>>4 != 6 || len(packet) > m.GetMTU() {
		return errors.New("invalid IPv6 packet")
	}
	_, err := m.iprwc.Write(packet)
	return err
}
func (m *Yggdrasil) ReceiveIPv6() ([]byte, error) {
	buf := make([]byte, m.GetMTU())
	n, err := m.iprwc.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

type both2Status struct {
	Ready              int    `json:"ready"`
	Address            string `json:"peer,omitempty"`
	MTU                int    `json:"mtu"`
	Selection          bool   `json:"selection"`
	TailProbes         bool   `json:"tailProbes"`
	Receivers          int    `json:"receivers"`
	BulkUsed           int    `json:"bulkUsed"`
	AckPackets         uint64 `json:"ackPackets"`
	InteractivePackets uint64 `json:"interactivePackets"`
	Checks             uint64 `json:"checks"`
	Probes             uint64 `json:"probes"`
	Drops              uint64 `json:"drops"`
}

func (s both2Status) ok() bool {
	return s.Ready == 10 && s.MTU == 32768 && s.Selection && s.TailProbes && s.Receivers == 8 && s.Address != ""
}
func (m *Yggdrasil) status() both2Status {
	s := both2Status{MTU: m.GetMTU()}
	if len(m.config.AllowedPublicKeys) != 1 {
		return s
	}
	for _, p := range m.core.GetPeers() {
		if !p.Up || len(p.TLSLanes) != 10 || hex.EncodeToString(p.Key) != strings.ToLower(m.config.AllowedPublicKeys[0]) {
			continue
		}
		a := address.AddrForKey(p.Key)
		if a == nil {
			continue
		}
		s.Address = net.IP(a[:]).String()
		for i, x := range p.TLSLanes {
			if x.Ready {
				s.Ready++
			}
			s.Drops += x.QueueDrops
			if x.Receive != nil {
				s.Drops += x.Receive.Drops
			}
			switch i {
			case 0:
				if x.Role != "interactive" || x.Recovery == nil {
					continue
				}
				s.Selection = x.Recovery.BulkSelection
				s.TailProbes = x.Recovery.TailProbes
				s.InteractivePackets = x.Packets
				s.Checks = x.Recovery.Checked
				s.Probes = x.Recovery.Probes
			case 9:
				if x.Role != "ack" || x.Receive == nil || x.Receive.Limit != 131070 {
					return both2Status{}
				}
				s.AckPackets = x.Packets
			default:
				if x.Role == "bulk" && x.Receive != nil && x.Receive.Limit == 2<<20 && x.QueueLimit == 2<<20 {
					s.Receivers++
				}
				if x.Packets > 0 {
					s.BulkUsed++
				}
			}
		}
		break
	}
	return s
}
func (m *Yggdrasil) Both2StatusJSON() string { b, _ := json.Marshal(m.status()); return string(b) }
