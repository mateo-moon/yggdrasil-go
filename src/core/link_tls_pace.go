package core

// Per-socket counters for the opt-in TLS lanes. Linux TCP_INFO values are
// cumulative, including TLS framing, setup and the Ironwood protocol.
type laneTCPInfo struct {
	MaxRate  uint64 `json:"max_rate"`
	Cwnd     uint32 `json:"cwnd"`
	MSS      uint32 `json:"mss"`
	RTT      uint32 `json:"rtt_us"`
	Segments uint32 `json:"data_segs_out"`
	Retrans  uint32 `json:"total_retrans"`
	Sent     uint64 `json:"bytes_sent"`
	Retx     uint64 `json:"bytes_retrans"`
	CE       uint32 `json:"delivered_ce"`
}

const uplinkCap = 1250000
