package core

import (
	"context"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const recoveryIdle = time.Second

type recoveryInfo struct {
	BulkSelection bool                   `json:"bulk_selection"`
	HomeLanes     bool                   `json:"home_lanes"`
	TailProbes    bool                   `json:"tail_probes"`
	Checked       uint64                 `json:"checked"`
	Impaired      uint64                 `json:"impaired"`
	Busy          uint64                 `json:"busy"`
	NoSpare       uint64                 `json:"no_spare"`
	Moved         uint64                 `json:"moved"`
	Probes        uint64                 `json:"probes"`
	Diverted      [maxQUICStreams]uint64 `json:"diverted"`
	Carrier       [maxQUICStreams]int    `json:"carrier"`
}
type laneRecovery struct {
	balanceIdle bool
	read        []func() (lanePoint, bool)
	queued      func(int) bool
	probes      atomic.Uint64
	initialACK  uint64       // accessed only on the primary writer actor
	info        recoveryInfo // guarded by the flow table lock
	lastUse     [maxQUICStreams + 1]time.Time
}

// YGG_RECOVERY=1 preserves the original combined treatment. The test
// harness unsets it before setting either independent switch.
func recoveryOptions() recoveryInfo {
	both := os.Getenv("YGG_RECOVERY") == "1"
	return recoveryInfo{
		BulkSelection: both || os.Getenv("YGG_BULK_SELECTION") == "1",
		TailProbes:    both || os.Getenv("YGG_TAIL_PROBES") == "1",
	}
}

func (c *Core) tlsRecoveryOptions() recoveryInfo {
	if c.config.both2 {
		return recoveryInfo{BulkSelection: true, TailProbes: true, HomeLanes: c.config.tlsHomeLanes}
	}
	return recoveryOptions()
}

func (d *streamPeer) initRecovery(ctx context.Context, group *tlsLaneGroup, workers *sync.WaitGroup, options recoveryInfo) {
	if os.Getenv("YGG_LANE_TRACE") == "1" {
		d.trace = startLaneTrace(ctx, group, workers)
		d.flows.payloads = new(lanePayloads)
	}
	if !options.BulkSelection && !options.TailProbes {
		return
	}
	r := &laneRecovery{balanceIdle: d.uplink != nil && options.HomeLanes, info: options, queued: func(i int) bool { return d.lanes[i].conn.sendQueue.current.Load() != 0 }}
	// Include primary for sparse probes only. Never select the ACK carrier.
	for i := 0; i < d.flows.ack; i++ {
		r.read = append(r.read, traceReader(group.sockets[i]))
		if _, ok := r.read[i](); !ok {
			return
		}
		if i > 0 {
			r.info.Carrier[i-1] = i
		}
	}
	d.flows.recovery = r
}
func impaired(p lanePoint) bool {
	// CUBIC may be back in Open with a small slow-start threshold after a
	// previous loss. Do not blacklist a recovered socket by lifetime loss.
	return p.ca >= 2 || p.lost > 0 || p.backoff > 0 || p.cwnd < 10 ||
		(p.TotalRetrans != 0 && p.ssthresh < 96 && p.cwnd < 64)
}

// Called once per idle TCP burst, before queuing any of its data. Flow
// placement is local to this direction. Keep ordering on a busy old carrier
// and fail closed to the existing placement if TCP_INFO isn't available.
func (r *laneRecovery) choose(home, current int, now time.Time) int {
	r.info.Checked++
	p, ok := r.read[current]()
	if !ok {
		return current
	}
	if p.unacked != 0 || p.notsent != 0 || r.queued(current) {
		r.info.Busy++
		return current
	}
	best := current
	if impaired(p) {
		r.info.Impaired++
		// In home mode keep the health observations, but never borrow
		// another flow's carrier. The policy is fixed before the first SYN.
		if r.info.HomeLanes {
			return home
		}
		// Avoid concentrating multiple diversions on the same good lane.
		// A healthy lane's own flow remains pinned there.
		for i := 1; i < len(r.read); i++ {
			if i == current || r.queued(i) {
				continue
			}
			v, ok := r.read[i]()
			if !ok || impaired(v) || v.notsent != 0 || v.unacked != 0 ||
				(i != home && now.Sub(r.lastUse[i]) < recoveryIdle) {
				continue
			}
			if i == home || best == current || r.lastUse[i].Before(r.lastUse[best]) {
				best = i
			}
			if i == home {
				break
			}
		}
		if best == current {
			r.info.NoSpare++
		}
	} else if home != current {
		if h, ok := r.read[home](); ok && !impaired(h) && !r.queued(home) && h.notsent == 0 && h.unacked == 0 {
			best = home
		}
	}
	if best != current {
		r.info.Moved++
	}
	if best != home {
		r.info.Diverted[home-1]++
		r.lastUse[best] = now
	}
	r.info.Carrier[home-1] = best
	return best
}

// Ironwood only asks the authenticated primary writer. Auxiliary linkConns
// have no aux pointer. TCP remains responsible for all loss recovery.
func (lc *linkConn) RecoveryEnabled() bool {
	d := lc.aux.Load()
	return d != nil && d.flows.recovery != nil && d.flows.recovery.info.TailProbes
}

func (lc *linkConn) RecoveryProbe(first bool) bool {
	d := lc.aux.Load()
	if d == nil || d.flows.recovery == nil || !d.flows.recovery.info.TailProbes {
		return false
	}
	r := d.flows.recovery
	p, ok := r.read[0]()
	if !ok || p.unacked == 0 || p.notsent != 0 || p.backoff != 0 || p.ca >= 3 {
		return false
	}
	// Any forward ACK progress ends this probe train. Otherwise a previous
	// keepalive can itself make a fully delivered burst look outstanding.
	if first {
		r.initialACK = p.BytesAcked
	} else if p.BytesAcked != r.initialACK {
		return false
	}
	r.probes.Add(1)
	return true
}
