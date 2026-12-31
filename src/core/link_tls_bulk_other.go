//go:build !darwin

package core

import (
	"crypto/tls"
	"net"
)

func bulkDialer(d *tls.Dialer, _ bool, _, _ int) *tls.Dialer { return d }
func bulkReadBuffer(net.Conn) int                            { return 0 }
