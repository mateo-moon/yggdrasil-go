package core

import (
	"context"
	iwt "github.com/Arceliar/ironwood/types"
	"time"
)

// A bulk lane may carry data in only one direction. ACKs use a different
// lane and cannot refresh its return route. Stagger the existing readiness
// exchange over the auxiliary lanes. Fully idle peers stop sending refreshes.
func (d *streamPeer) refreshActive(ctx context.Context, tick time.Duration) {
	timer := time.NewTicker(tick)
	defer timer.Stop()
	var last uint64
	budget, index := 0, 1
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		d.flows.Lock()
		var count uint64
		for _, n := range d.flows.packets {
			count += n
		}
		d.flows.Unlock()
		if count != last {
			last, budget = count, 3
		}
		s := &d.lanes[index]
		index = index%(len(d.lanes)-1) + 1
		if budget == 0 {
			continue
		}
		budget--
		if !s.ready.Load() || ctx.Err() != nil {
			continue
		}
		if _, err := s.pc.WriteTo([]byte{typeSessionDummy}, iwt.Addr(s.key[:])); err == nil {
			d.refreshes.Add(1)
		}
	}
}
