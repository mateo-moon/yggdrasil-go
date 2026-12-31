//go:build darwin

package core

import (
	"context"
	"crypto/tls"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// Request enough receive space for a single busy lane before TCP negotiates
// the window scale. Never reduce a larger system buffer. An unsupported
// request must not prevent connecting to the peer.
func raiseBulkBuffer(read func() (int, error), set func(int) error) {
	current, err := read()
	if err != nil {
		return
	}
	for _, target := range []int{2 << 20, 1 << 20, 512 << 10} {
		if current >= target {
			return
		}
		if set(target) == nil {
			return
		}
	}
}

func bulkDialer(d *tls.Dialer, enabled bool, i, count int) *tls.Dialer {
	if !enabled || i <= 0 || i >= count-1 || d.NetDialer == nil {
		return d
	}
	copyTLS := *d
	tcp := *d.NetDialer
	old, oldContext := tcp.Control, tcp.ControlContext
	tcp.ControlContext = func(ctx context.Context, network, address string, raw syscall.RawConn) error {
		if oldContext != nil {
			if err := oldContext(ctx, network, address, raw); err != nil {
				return err
			}
		} else if old != nil {
			if err := old(network, address, raw); err != nil {
				return err
			}
		}
		_ = raw.Control(func(fd uintptr) {
			raiseBulkBuffer(func() (int, error) { return unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF) },
				func(v int) error { return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, v) })
		})
		return nil
	}
	copyTLS.NetDialer = &tcp
	return &copyTLS
}

// Snapshot the effective socket setting after connect. This is separate
// from the instantaneous receive window and the userspace receive queue.
func bulkReadBuffer(c net.Conn) int {
	t, ok := c.(*tls.Conn)
	if !ok {
		return 0
	}
	sock, ok := t.NetConn().(*net.TCPConn)
	if !ok {
		return 0
	}
	r, err := sock.SyscallConn()
	if err != nil {
		return 0
	}
	v := 0
	_ = r.Control(func(fd uintptr) {
		if n, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF); e == nil {
			v = n
		}
	})
	return v
}
