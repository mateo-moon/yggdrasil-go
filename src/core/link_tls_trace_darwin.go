//go:build darwin

package core

import (
	"crypto/tls"
	"net"

	"golang.org/x/sys/unix"
)

// XNU reports bytes for both sending windows and milliseconds for timers.
// Its send buffer includes unacknowledged AND unsent data. Any occupancy
// prevents a lane change. Limit sparse probes to a single segment's worth
// of outstanding data, outside recovery. We never infer Linux loss states
// or exact wire ACK counters from this metric.
func darwinPoint(v *unix.TCPConnectionInfo) (lanePoint, bool) {
	if v == nil || v.Maxseg == 0 {
		return lanePoint{}, false
	}
	p := lanePoint{
		sendCW: v.Snd_cwnd, sendWindow: v.Snd_wnd, sendBuffer: v.Snd_sbbytes,
		cwnd: v.Snd_cwnd / v.Maxseg, ssthresh: v.Snd_ssthresh / v.Maxseg,
		rtoUS: uint32(min(uint64(v.Rto)*1000, 0xffffffff)), rttUS: uint32(min(uint64(v.Srtt)*1000, 0xffffffff)),
		laneCounters: laneCounters{
			TotalRetrans: uint32(min(v.Txretransmitpackets, 0xffffffff)),
			BytesSent:    v.Txbytes, BytesRetrans: v.Txretransmitbytes,
		},
	}
	// TCPCI_FLAG_LOSSRECOVERY in Apple's netinet/tcp.h.
	if v.Flags&1 != 0 {
		p.ca = 3
	}
	if v.Snd_sbbytes != 0 {
		p.unacked = 1 + (v.Snd_sbbytes-1)/v.Maxseg
		if v.Snd_sbbytes > v.Maxseg || v.Snd_wnd < v.Snd_sbbytes {
			p.notsent = v.Snd_sbbytes
		}
	}
	// The recovery loop compares this value for change only. It stops
	// probing on progress, a new transmission, or a drain.
	outstanding := uint64(v.Snd_sbbytes)
	if v.Txbytes > v.Txretransmitbytes && v.Txbytes-v.Txretransmitbytes > outstanding {
		p.BytesAcked = v.Txbytes - v.Txretransmitbytes - outstanding
	}
	return p, true
}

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
		var v *unix.TCPConnectionInfo
		var readErr error
		err := raw.Control(func(fd uintptr) {
			v, readErr = unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
		})
		if err != nil || readErr != nil {
			return lanePoint{}, false
		}
		return darwinPoint(v)
	}
}
