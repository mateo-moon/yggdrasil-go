//go:build linux

package core

import (
	"crypto/tls"
	"net"

	"golang.org/x/sys/unix"
)

func traceReader(conn net.Conn) func() (lanePoint, bool) {
	unavailable := func() (lanePoint, bool) { return lanePoint{}, false }
	t, ok := conn.(*tls.Conn)
	if !ok {
		return unavailable
	}
	tcp, ok := t.NetConn().(*net.TCPConn)
	if !ok {
		return unavailable
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return unavailable
	}
	return func() (lanePoint, bool) {
		var v *unix.TCPInfo
		var opErr error
		err := raw.Control(func(fd uintptr) {
			v, opErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		})
		if err != nil || opErr != nil {
			return lanePoint{}, false
		}
		return lanePoint{
			laneCounters: laneCounters{
				DataSegsOut: v.Data_segs_out, TotalRetrans: v.Total_retrans, BytesSent: v.Bytes_sent,
				BytesRetrans: v.Bytes_retrans, BytesAcked: v.Bytes_acked, DeliveredCE: v.Delivered_ce,
				DSACKDups: v.Dsack_dups, TotalRTO: v.Total_rto, TotalRTORecoveries: v.Total_rto_recoveries,
				TotalRTOTimeMS: v.Total_rto_time, RwndLimitedUS: v.Rwnd_limited,
			},
			ca: v.Ca_state, cwnd: v.Snd_cwnd, ssthresh: v.Snd_ssthresh, unacked: v.Unacked, sacked: v.Sacked, lost: v.Lost,
			retrans: v.Retrans, notsent: v.Notsent_bytes, rtoUS: v.Rto, rttUS: v.Rtt,
			backoff: v.Backoff, retransmits: v.Retransmits,
		}, true
	}
}
