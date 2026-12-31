//go:build darwin

package core

import (
	"crypto/tls"
	"golang.org/x/sys/unix"
	"net"
)

// NET_SERVICE_TYPE_RD (sys/socket.h) is Apple's responsive data service.
// Classification is a hint. Preserve connectivity on unsupported systems.
func responsivePrimary(c net.Conn) bool {
	const responsiveData = 8
	t, ok := c.(*tls.Conn)
	if !ok {
		return false
	}
	tcp, ok := t.NetConn().(*net.TCPConn)
	if !ok {
		return false
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return false
	}
	enabled := false
	err = raw.Control(func(fd uintptr) {
		if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_NET_SERVICE_TYPE, responsiveData) != nil {
			return
		}
		v, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_NET_SERVICE_TYPE)
		enabled = e == nil && v == responsiveData
	})
	return err == nil && enabled
}
