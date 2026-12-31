package mobile

import (
	"encoding/binary"
	"sync"
	"time"
)

// uploadWindow is local to one mobile tunnel. Observe only ordinary IPv6
// TCP connections initiated by the phone. No route, system or peer setting
// is modified here. The peer must have offered a scaled receive window.
const (
	soloLimit     = 384 << 10
	soloBase      = 192 << 10
	spareLimit    = 128 << 10
	samplePeriod  = 120 * time.Millisecond
	creditHorizon = 240 * time.Millisecond
	sharedLimit   = 64 << 10
	groupHold     = 1500 * time.Millisecond
	soloDelay     = 60 * time.Millisecond
	uploadBudget  = 512 << 10 // ~130 ms of the 32 Mbit/s paced uplink
	uploadIdle    = 400 * time.Millisecond
	uploadEntries = 512
)

type uploadTuple struct {
	local, remote [16]byte
	sport, dport  uint16
}
type uploadConn struct {
	started                 time.Time
	syn, ack, edge, highEnd uint32
	sampleAt                time.Time
	sampleACK, allowance    uint32
	scale                   uint8
	ready                   bool
	seen, sent              time.Time
}
type uploadWindow struct {
	bounded    bool
	lastGroup  time.Time
	mu         sync.Mutex
	conns      map[uploadTuple]*uploadConn
	nextExpiry time.Time
	active     int
	stats      uploadStats
}
type uploadStats struct {
	SoloCaps, GroupCaps, Grown, Samples                            uint64
	Negotiated, Limited, ActiveMax, Single, Shared, Deferred, Full uint64
	Largest                                                        uint32
}

func (w *uploadWindow) snapshot() uploadStats {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.stats
}

// Bypass fragments, extension headers and unknown or authenticated TCP
// options. In particular, never modify a TCP-AO or TCP-MD5 segment.
func uploadPacket(b []byte, incoming bool) (key uploadTuple, tcp []byte, scale int, payload int) {
	if len(b) < 60 || b[0]>>4 != 6 || b[6] != 6 || int(binary.BigEndian.Uint16(b[4:])) != len(b)-40 {
		return
	}
	t := b[40:]
	h := int(t[12]>>4) * 4
	if h < 20 || h > len(t) {
		return
	}
	scale = -1
	for i := 20; i < h; {
		kind := t[i]
		if kind == 0 {
			break
		}
		if kind == 1 {
			i++
			continue
		}
		if i+2 > h {
			return
		}
		n := int(t[i+1])
		if n < 2 || i+n > h {
			return
		}
		switch kind {
		case 3:
			if n != 3 || t[13]&2 == 0 || scale >= 0 || t[i+2] > 14 {
				return
			}
			scale = int(t[i+2])
		case 2:
			if n != 4 || t[13]&2 == 0 {
				return
			}
		case 4:
			if n != 2 || t[13]&2 == 0 {
				return
			}
		case 5:
			if n < 10 || (n-2)%8 != 0 {
				return
			}
		case 34: // Fast Open, no data is accepted on the SYN.
			if t[13]&2 == 0 || (n != 2 && (n < 6 || n > 18)) {
				return
			}
		case 8:
			if n != 10 {
				return
			}
		default:
			return
		}
		i += n
	}
	key.local = [16]byte(b[8:24])
	key.remote = [16]byte(b[24:40])
	key.sport = binary.BigEndian.Uint16(t)
	key.dport = binary.BigEndian.Uint16(t[2:])
	if incoming {
		key.local, key.remote = key.remote, key.local
		key.sport, key.dport = key.dport, key.sport
	}
	return key, t, scale, len(t) - h
}

// Expire a busy sender only when the earliest activity lease ends. Idle
// connections and receipt traffic must not take shares of the uplink.
func (w *uploadWindow) expire(now time.Time) {
	if w.active == 0 || now.Before(w.nextExpiry) {
		return
	}
	w.active = 0
	for _, c := range w.conns {
		if c.sent.IsZero() {
			continue
		}
		deadline := c.sent.Add(uploadIdle)
		if !deadline.After(now) {
			c.sent = time.Time{}
			continue
		}
		if w.active == 0 || deadline.Before(w.nextExpiry) {
			w.nextExpiry = deadline
		}
		w.active++
	}
}
func (w *uploadWindow) forget(k uploadTuple) {
	if old := w.conns[k]; old != nil && !old.sent.IsZero() {
		w.active--
	}
	delete(w.conns, k)
}
func (w *uploadWindow) outgoing(b []byte, now time.Time) {
	// Skip small receipts and ACKs on the hot download path.
	if len(b) < 60 || (len(b) < 572 && b[53]&7 == 0) {
		return
	}
	k, t, ws, n := uploadPacket(b, false)
	if t == nil {
		return
	}
	flags := t[13]
	if flags&7 == 0 && n < 512 {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if flags&7 != 0 {
		w.forget(k)
		if flags&0x17 != 2 || ws < 0 || n != 0 {
			return
		}
		if w.conns == nil {
			w.conns = make(map[uploadTuple]*uploadConn)
		}
		if len(w.conns) >= uploadEntries {
			for id, c := range w.conns {
				if now.Sub(c.seen) > 2*time.Minute {
					w.forget(id)
				}
			}
			if len(w.conns) >= uploadEntries {
				w.stats.Full++
				return
			}
		}
		w.conns[k] = &uploadConn{syn: binary.BigEndian.Uint32(t[4:]), seen: now}
		return
	}
	c := w.conns[k]
	if c == nil || !c.ready || flags&16 == 0 {
		return
	}
	w.expire(now)
	if c.sent.IsZero() {
		c.started = now
		c.sampleAt, c.sampleACK, c.allowance = now, c.ack, soloBase
		if w.active == 0 {
			w.nextExpiry = now.Add(uploadIdle)
		}
		w.active++
		w.stats.ActiveMax = max(w.stats.ActiveMax, uint64(w.active))
	}
	end := binary.BigEndian.Uint32(t[4:]) + uint32(n)
	if int32(end-c.highEnd) > 0 {
		c.highEnd = end
	}
	c.seen, c.sent = now, now
	if w.active > 1 {
		w.lastGroup = now
	}
}
func (w *uploadWindow) incoming(b []byte, now time.Time) {
	k, t, ws, n := uploadPacket(b, true)
	if t == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	c := w.conns[k]
	if c == nil {
		return
	}
	flags := t[13]
	if flags&5 != 0 {
		w.forget(k)
		return
	}
	if flags&16 == 0 {
		return
	}
	ack := binary.BigEndian.Uint32(t[8:])
	win := binary.BigEndian.Uint16(t[14:])
	if flags&2 != 0 {
		// The SYN-ACK itself has an unscaled window.
		if !c.ready && ack == c.syn+1 && n == 0 && ws > 0 {
			c.scale, c.ready, c.ack, c.edge = uint8(ws), true, ack, ack+uint32(win)
			c.seen = now
			c.highEnd = ack
			w.stats.Negotiated++
		}
		return
	}
	if !c.ready || int32(ack-c.ack) < 0 {
		return
	}
	w.expire(now)
	c.seen, c.ack = now, ack
	// Include short writes skipped by the outgoing bulk counter.
	if int32(ack-c.highEnd) > 0 {
		c.highEnd = ack
	}
	target := uint32(65536)
	if !c.sent.IsZero() {
		target = uint32(max(16<<10, uploadBudget/w.active))
		// Quiet time cannot revoke a window that was already granted. Avoid
		// handing a large new grant to the first or last socket in a batch.
		// Wait for a genuine solo burst and leave the right-edge check below
		// in charge of all prior grants, wraparound and smaller peer windows.
		if w.bounded {
			if w.active > 1 || now.Sub(c.started) < soloDelay ||
				(!w.lastGroup.IsZero() && now.Sub(w.lastGroup) < groupHold) {
				target = min(target, sharedLimit)
				if w.active > 1 {
					c.sampleAt, c.sampleACK, c.allowance = now, ack, soloBase
				}
				w.stats.GroupCaps++
			} else {
				// Expand only on demonstrated ACK delivery. If a carrier slows,
				// stop expanding and allow the previous right edge to drain.
				if dt := now.Sub(c.sampleAt); dt >= samplePeriod {
					delivered := uint64(ack - c.sampleACK)
					budget := delivered * uint64(creditHorizon) / uint64(dt)
					c.allowance = uint32(max(soloBase, min(budget, soloLimit)))
					c.sampleAt, c.sampleACK = now, ack
					w.stats.Samples++
				}
				// Bound unused credit on sockets reused by parallel transfers.
				// Bytes observed at the tunnel may still be queued locally.
				outstanding := uint32(max(0, int32(c.highEnd-ack)))
				target = min(target, c.allowance, outstanding+spareLimit)
				if target > soloBase {
					w.stats.Grown++
				}
				w.stats.SoloCaps++
			}
		}
		if w.active == 1 {
			w.stats.Single++
		} else {
			w.stats.Shared++
		}
	}
	// Never retract already-granted space just because another upload
	// started. Let cumulative ACKs consume it. A smaller actual peer
	// window (including zero) always takes priority. Use TCP serial math.
	unit := uint32(1) << c.scale
	units := target / unit
	if left := int32(c.edge - ack); left > 0 && uint32(left) > units*unit {
		units = (uint32(left) + unit - 1) / unit
		w.stats.Deferred++
	}
	newWin := uint16(min(uint32(win), units))
	actual := uint32(newWin) * unit
	c.edge = ack + actual
	w.stats.Largest = max(w.stats.Largest, actual)
	if newWin == win {
		return
	}
	// RFC 1624 incremental checksum for exactly one replaced word.
	s := uint32(^binary.BigEndian.Uint16(t[16:])) + uint32(^win) + uint32(newWin)
	s = (s & 0xffff) + (s >> 16)
	s = (s & 0xffff) + (s >> 16)
	binary.BigEndian.PutUint16(t[14:], newWin)
	binary.BigEndian.PutUint16(t[16:], ^uint16(s))
	w.stats.Limited++
}
