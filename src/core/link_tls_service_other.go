//go:build !darwin

package core

import "net"

func responsivePrimary(net.Conn) bool { return false }
