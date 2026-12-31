package core

import (
	"encoding/binary"
	"sync"
	"time"
)

// Per authenticated TLS peer, for TCP opened by the phone. Bound new
// download credit before data can accumulate at the 2 MiB writer queues.
// The phone's window scale comes from its SYN, never from the VPS SYN-ACK.
const (
	downloadBudget  = 2 << 20
	downloadSolo    = 1536 << 10
	downloadIdle    = 400 * time.Millisecond
	downloadEntries = 512
)

type downloadTuple struct {
	local, remote [16]byte
	sport, dport  uint16
}
type downloadConn struct {
	syn, ack, edge uint32
	scale          uint8
	ready          bool
	seen, sent     time.Time
}
type downloadWindow struct {
	mu         sync.Mutex
	conns      map[downloadTuple]*downloadConn
	nextExpiry time.Time
	active     int
	stats      downloadStats
	reserved   map[uint16]bool
}
type downloadStats struct {
	Negotiated, Limited, ActiveMax, Single, Shared, Deferred, Full uint64
	Largest                                                        uint32
}

func (w *downloadWindow) snapshot() downloadStats {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.stats
}

// Bypass fragments, extension headers and unknown or authenticated TCP
// options. In particular, never modify a TCP-AO or TCP-MD5 segment.
func downloadPacket(b []byte, incoming bool) (key downloadTuple, tcp []byte, scale int, payload int) {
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
// connections and receipt traffic must not take shares of the download budget.
func (w *downloadWindow) expire(now time.Time) {
	if w.active == 0 || now.Before(w.nextExpiry) {
		return
	}
	w.active = 0
	for _, c := range w.conns {
		if c.sent.IsZero() {
			continue
		}
		deadline := c.sent.Add(downloadIdle)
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
func (w *downloadWindow) forget(k downloadTuple) {
	if old := w.conns[k]; old != nil && !old.sent.IsZero() {
		w.active--
	}
	delete(w.conns, k)
}

// Observe data sent toward the phone. The original packets stay intact.
func (w *downloadWindow) outgoing(b []byte, now time.Time) {
	if len(b) < 60 || (len(b) < 572 && b[53]&7 == 0) {
		return
	}
	k, t, ws, n := downloadPacket(b, true)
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
	if flags&2 != 0 {
		if !c.ready && flags&16 != 0 && ws >= 0 && n == 0 && binary.BigEndian.Uint32(t[8:]) == c.syn+1 {
			c.ready = true
			c.ack = binary.BigEndian.Uint32(t[4:]) + 1
			c.edge += c.ack // SYN window is unscaled.
			w.stats.Negotiated++
		}
		return
	}
	if !c.ready || flags&16 == 0 || n < 512 {
		return
	}
	w.expire(now)
	if c.sent.IsZero() {
		if w.active == 0 {
			w.nextExpiry = now.Add(downloadIdle)
		}
		w.active++
		w.stats.ActiveMax = max(w.stats.ActiveMax, uint64(w.active))
	}
	c.seen, c.sent = now, now
}

// Invoked after peer authentication and decryption and before local delivery.
// Only lower the advertised receive window. Never increase credit beyond
// what the receiver actually offered, even for zero-window updates.
func (w *downloadWindow) incoming(b []byte, now time.Time) {
	k, t, ws, n := downloadPacket(b, false)
	if t == nil || w.reserved[k.sport] || w.reserved[k.dport] {
		return
	}
	flags := t[13]
	w.mu.Lock()
	defer w.mu.Unlock()
	// A phone FIN closes only its write half. Downloads can continue
	// until the local sender closes or either side resets the connection.
	if flags&6 != 0 {
		w.forget(k)
		if flags&0x17 != 2 || ws <= 0 || n != 0 {
			return
		}
		if w.conns == nil {
			w.conns = make(map[downloadTuple]*downloadConn)
		}
		if len(w.conns) >= downloadEntries {
			for id, c := range w.conns {
				if now.Sub(c.seen) > 2*time.Minute {
					w.forget(id)
				}
			}
			if len(w.conns) >= downloadEntries {
				w.stats.Full++
				return
			}
		}
		w.conns[k] = &downloadConn{syn: binary.BigEndian.Uint32(t[4:]), scale: uint8(ws), edge: uint32(binary.BigEndian.Uint16(t[14:])), seen: now}
		return
	}
	c := w.conns[k]
	if c == nil || flags&16 == 0 {
		return
	}
	ack := binary.BigEndian.Uint32(t[8:])
	win := binary.BigEndian.Uint16(t[14:])
	if !c.ready || int32(ack-c.ack) < 0 {
		return
	}
	w.expire(now)
	c.seen, c.ack = now, ack
	target := uint32(256 << 10)
	if !c.sent.IsZero() {
		target = uint32(min(downloadSolo, max(16<<10, downloadBudget/w.active)))
		if w.active == 1 {
			w.stats.Single++
		} else {
			w.stats.Shared++
		}
	}
	// Never retract already-granted space just because another download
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
