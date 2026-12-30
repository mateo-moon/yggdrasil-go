package core

import (
	"os"
	"sync/atomic"

	iwn "github.com/Arceliar/ironwood/network"
)

// Each bulk TLS socket has a dedicated local PacketConn. Keep its bounded
// receive backlog independent of the maximum permitted single message.
// Neither the shared primary nor the pure ACK connection needs extra space.
const bulkReceiveBytes = 2 << 20

func (s *streamLane) receiveOptions(opts []iwn.Option, bulk, both2 bool) []iwn.Option {
	if bulk && (both2 || os.Getenv("YGG_BULK_RECEIVE") == "1") {
		opts = append(opts, iwn.WithReceiveQueueBytes(bulkReceiveBytes))
	}
	if both2 || os.Getenv("YGG_LANE_TRACE") == "1" {
		s.received = new(laneDelivery)
		opts = append(opts, iwn.WithReceiveQueueStats())
	}
	return opts
}

type laneDelivery struct{ packets, ip, tcp atomic.Uint64 }

type laneReceived struct {
	Packets  uint64 `json:"packets"`
	IPBytes  uint64 `json:"ip_bytes"`
	TCPBytes uint64 `json:"tcp_bytes"`
}

// Only count authenticated traffic at the far end of this physical lane.
// This does not inspect application contents or retain peer addresses.
func (s *laneDelivery) record(p []byte) {
	s.packets.Add(1)
	s.ip.Add(uint64(len(p)))
	s.tcp.Add(uint64(tcpPayloadSize(p)))
}

func (s *laneDelivery) snapshot() *laneReceived {
	return &laneReceived{Packets: s.packets.Load(), IPBytes: s.ip.Load(), TCPBytes: s.tcp.Load()}
}
