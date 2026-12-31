package core

import (
	"encoding/binary"
	"time"
)

// Sparse return data for a sustained upload can be delayed by a recovering
// bulk socket. Only the opt-in TLS peer shares its dedicated ACK lane with
// these small packets. Do not inspect application data or edit inner TCP.
type receiptCredit struct {
	ack      uint32
	credit   uint32
	seen     bool
	lastBulk time.Time
}
type receiptLimiter struct {
	last   time.Time
	credit time.Duration
}

const (
	receiptMax      = 192
	receiptEarn     = 2048
	receiptBurst    = 16 << 10
	receiptByteTime = time.Second / (256 << 10)
)

// Caller holds the flow table mutex. Credits are per flow. A second,
// peer-wide token bucket counts inner IP bytes. Pure ACKs never spend it.
func (l *receiptLimiter) allow(now time.Time, n int) bool {
	if l.last.IsZero() {
		l.credit = receiptBurst * receiptByteTime
	} else if now.After(l.last) {
		l.credit = min(receiptBurst*receiptByteTime, l.credit+now.Sub(l.last))
	}
	if now.After(l.last) {
		l.last = now
	}
	cost := time.Duration(n) * receiptByteTime
	if l.credit < cost {
		return false
	}
	l.credit -= cost
	return true
}
func (c *receiptCredit) use(p []byte, now time.Time, l *receiptLimiter) bool {
	if len(p) < 60 || p[0]>>4 != 6 || p[6] != 6 || int(binary.BigEndian.Uint16(p[4:])) != len(p)-40 {
		return false
	}
	h := int(p[52]>>4) * 4
	n := len(p) - 40 - h
	if h < 20 || n < 0 || p[52]&0x0e != 0 {
		return false
	}
	// Permit ACK, PSH and ECN flags only. Never promote SYN, FIN, RST or URG.
	if p[53]&0x10 == 0 || p[53]&^byte(0xd8) != 0 {
		*c = receiptCredit{}
		return false
	}
	ack := binary.BigEndian.Uint32(p[48:52])
	if !c.seen {
		c.seen = true
		c.ack = ack
	} else if delta := int32(ack - c.ack); delta > 0 {
		c.credit = min(8*receiptEarn, c.credit+uint32(delta))
		c.ack = ack
	}
	if n == 0 {
		return false
	}
	// Do not split off the short tail of a download. Fallback traffic
	// remains on its original bulk path. Never wait for new tokens.
	if n > receiptMax {
		c.lastBulk = now
		c.credit = 0
		return false
	}
	// A train of small replies must not continually extend a hold caused
	// by a previous download or a single missed credit. Let fresh ACKs
	// rebuild credit during the hold. Large packets always restart it.
	if !c.lastBulk.IsZero() && now.Sub(c.lastBulk) < 300*time.Millisecond {
		return false
	}
	if c.credit < receiptEarn || !l.allow(now, len(p)) {
		c.lastBulk = now
		c.credit = 0
		return false
	}
	c.credit -= receiptEarn
	return true
}
