//go:build !linux && !darwin

package core

import (
	"context"
	"net"
	"sync"
)

func startLaneTrace(context.Context, *tlsLaneGroup, *sync.WaitGroup) *laneTrace {
	return nil
}

func traceReader(net.Conn) func() (lanePoint, bool) {
	return func() (lanePoint, bool) { return lanePoint{}, false }
}
