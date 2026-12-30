//go:build linux || darwin

package core

import (
	"context"
	"sync"
	"time"
)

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
