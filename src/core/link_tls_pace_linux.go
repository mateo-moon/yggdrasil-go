//go:build linux

package core

import (
	"crypto/tls"
	"fmt"
	"golang.org/x/sys/unix"
	"net"
)

func inspectLane(conn net.Conn, pace bool) (*laneTCPInfo, error) {
	t, ok := conn.(*tls.Conn)
	if !ok {
		return nil, fmt.Errorf("expected TLS lane")
	}
	s, ok := t.NetConn().(*net.TCPConn)
	if !ok {
		return nil, fmt.Errorf("expected TCP transport")
	}
	raw, err := s.SyscallConn()
	if err != nil {
		return nil, err
	}
	var info *unix.TCPInfo
	var opErr error
	err = raw.Control(func(fd uintptr) {
		if pace {
			opErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MAX_PACING_RATE, uplinkCap)
			if opErr != nil {
				return
			}
		}
		info, opErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	})
	if err != nil {
		return nil, err
	}
	if opErr != nil {
		return nil, opErr
	}
	if pace && info.Max_pacing_rate != uplinkCap {
		return nil, fmt.Errorf("socket rate cap inactive")
	}
	return &laneTCPInfo{MaxRate: info.Max_pacing_rate, Cwnd: info.Snd_cwnd, MSS: info.Snd_mss, RTT: info.Rtt, Segments: info.Data_segs_out,
		Retrans: info.Total_retrans, Sent: info.Bytes_sent, Retx: info.Bytes_retrans, CE: info.Delivered_ce}, nil
}
