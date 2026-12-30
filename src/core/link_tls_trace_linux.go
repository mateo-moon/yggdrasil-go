//go:build linux

package core

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"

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

func startLaneTrace(ctx context.Context, group *tlsLaneGroup, workers *sync.WaitGroup) *laneTrace {
	if group == nil {
		return nil
	}
	t := &laneTrace{lanes: make([]traceLane, len(group.sockets))}
	for i, conn := range group.sockets {
		t.lanes[i].read = traceReader(conn)
	}
	t.sample(time.Now())
	workers.Go(func() {
		ticker := time.NewTicker(tracePeriod)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				t.mu.Lock()
				t.sample(time.Now())
				t.mu.Unlock()
			}
		}
	})
	return t
}
