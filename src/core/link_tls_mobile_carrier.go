package core

import "time"

// Compare the estimated usable bytes per RTT, not cumulative retransmits.
// Limit the influence of a stale large CWND to the entire mobile pacing budget.
func uploadRate(p lanePoint) uint64 {
	if p.rttUS == 0 || p.ca >= 2 || p.lost != 0 || p.backoff != 0 {
		return 0
	}
	return min(uint64(tlsUplinkBytesPerSecond), uint64(min(p.sendCW, p.sendWindow))*1_000_000/uint64(p.rttUS))
}

// Called under flowTable's lock. Each home slot retains a distinct carrier.
// A swap changes the assignment of TWO idle slots. Active writers cannot be
// displaced. Small packets, ACKs and interactive traffic never trigger swaps.
func (r *laneRecovery) mobileCarrier(home int, now time.Time, start bool) int {
	current := r.info.Carrier[home-1]
	if !start || now.Sub(r.lastUse[current]) < recoveryIdle {
		r.lastUse[current] = now
		return current
	}
	r.info.Checked++
	r.lastUse[current] = now
	p, ok := r.read[current]()
	if !ok || p.rttUS == 0 || p.pending() || r.queued(current) {
		r.info.Busy++
		return current
	}
	base := uploadRate(p)
	if base == tlsUplinkBytesPerSecond {
		return current
	}
	if impaired(p) {
		r.info.Impaired++
	}
	best, bestSlot, rate := current, home, base
	for slot := 1; slot < len(r.read); slot++ {
		i := r.info.Carrier[slot-1]
		if i == current || now.Sub(r.lastUse[i]) < recoveryIdle || r.queued(i) {
			continue
		}
		q, ok := r.read[i]()
		if !ok || q.pending() || q.cwnd < 10 {
			continue
		}
		// Ignore small estimate differences to limit churn on equivalent paths.
		if score := uploadRate(q); score > rate && score > base+base/4 {
			best, bestSlot, rate = i, slot, score
		}
	}
	if best == current {
		r.info.NoSpare++
		return current
	}
	r.info.Carrier[home-1], r.info.Carrier[bestSlot-1] = best, current
	r.info.Moved++
	r.info.Diverted[home-1]++
	r.lastUse[best] = now
	// The displaced slot remains idle. The sender taking it can still
	// choose another idle carrier before making its first write.
	r.lastUse[current] = time.Time{}
	return best
}
