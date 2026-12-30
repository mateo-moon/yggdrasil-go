//go:build !linux

package core

import "net"

// Keep the earlier unpaced behaviour for non-Linux development targets.
func inspectLane(net.Conn, bool) (*laneTCPInfo, error) { return nil, nil }
