package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	iwe "github.com/Arceliar/ironwood/encrypted"
	iwn "github.com/Arceliar/ironwood/network"
	iwt "github.com/Arceliar/ironwood/types"
	"github.com/quic-go/quic-go"
)

// Each additional client-initiated stream carries its own direct-only
// encrypted session. The primary stream remains the routed link.
const maxQUICStreams = 8

func streamALPN(n int) string {
	if n == 2 {
		return "ygg-dual-quic-v1"
	}
	return fmt.Sprintf("ygg-multi-quic-%d-v1", n)
}

type multiQUIC struct {
	peers    sync.Map // keyArray -> *streamPeer
	once     sync.Once
	incoming chan lanePacket
}

type lanePacket struct {
	data []byte
	from net.Addr
	err  error
}

type streamPeer struct {
	download      *downloadWindow
	downloadPacer *tlsDownloadPacer
	routeQueue    bool
	trace         *laneTrace
	lanes         []streamLane
	flows         flowTable
	stats         bool
	recheck       bool
}

func (d *streamPeer) ready() bool {
	for i := 1; i < len(d.lanes); i++ {
		if !d.lanes[i].ready.Load() {
			return false
		}
	}
	return true
}

type streamLane struct {
	received   *laneDelivery
	conn       *linkConn
	controller *bulkLane
	pc         *iwe.PacketConn
	key        keyArray
	ready      atomic.Bool
	startup    sync.Mutex
	pending    [][]byte
	waiting    uint64
	startPeak  uint64
	wake       chan struct{}
	reply      atomic.Bool
}

// A reconnect can expose a cold lane to traffic from established sockets.
// Only the readiness exchange may initiate the session. Bound this short
// FIFO by the configured per-lane budget and count any overflow as drops.
func (s *streamLane) hold(frame []byte) bool {
	s.startup.Lock()
	defer s.startup.Unlock()
	size := uint64(len(frame))
	if s.ready.Load() || s.pc.IsClosed() || size > s.pc.MTU() {
		return false // let WriteTo return its normal result
	}
	q := &s.conn.sendQueue
	if s.waiting+size > q.limit.Load() {
		q.drops.Add(1)
		return true
	}
	s.pending = append(s.pending, bytes.Clone(frame))
	s.waiting += size
	s.startPeak = max(s.startPeak, s.waiting)
	return true
}

// Only the startup worker drains frames. Keep the sole reader free to
// relieve receive backpressure while a WriteTo is blocked. Publish
// readiness last so subsequent writes cannot overtake the startup FIFO.
func (s *streamLane) activate() {
	s.startup.Lock()
	for len(s.pending) > 0 {
		frame := s.pending[0]
		s.pending[0] = nil
		s.pending = s.pending[1:]
		s.startup.Unlock()
		if _, err := s.pc.WriteTo(frame, iwt.Addr(s.key[:])); err != nil {
			s.conn.sendQueue.drops.Add(1)
		}
		s.startup.Lock()
		s.waiting -= uint64(len(frame))
	}
	s.pending = nil
	s.ready.Store(true)
	s.startup.Unlock()
}

// Probes and replies are idempotent. Coalesce pending notifications and
// keep one worker per lane for retries, replies and the initial flush.
func (s *streamLane) serve(ctx context.Context, kind linkType) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.warm(kind)
		case <-s.wake:
			if s.reply.Swap(false) {
				_, _ = s.pc.WriteTo([]byte{typeSessionDummy, 1}, iwt.Addr(s.key[:]))
			}
			if !s.ready.Load() {
				ticker.Stop()
				s.activate()
			}
		}
	}
}

// Discover the return path without opening a second encrypted session.
// The dialer sends readiness probes and pump answers them at the listener.
// While routing converges, Ironwood only keeps the last packet per missing
// path. An unsolicited probe there can displace an outstanding handshake.
func (s *streamLane) warm(kind linkType) {
	if s.ready.Load() {
		return
	}
	if kind == linkTypeIncoming {
		s.pc.SendLookup(s.key[:])
		return
	}
	_, _ = s.pc.WriteTo([]byte{typeSessionDummy}, iwt.Addr(s.key[:]))
}

type flowKey [37]byte // next header, IPv6 source and destination, both ports
type flowEntry struct {
	receipt  receiptCredit
	last     time.Time
	lane     int
	dataAt   time.Time
	physical int
}

// Inner TCP payload offered per initial assignment and physical carrier.
// FINs with no data must not rewrite our view of the preceding transfer.
type lanePayloads [maxQUICStreams][maxQUICStreams]uint64

type flowTable struct {
	replies *receiptLimiter
	sync.Mutex
	payloads *lanePayloads
	recovery *laneRecovery
	ports    map[uint16]bool
	entries  map[flowKey]flowEntry
	count    int // number of ordinary assignable lanes, including primary
	ack      int // optional last socket, outside the ordinary round robin
	next     int
	sweep    time.Time
	assigned [maxQUICStreams + 2]uint64
	packets  [maxQUICStreams + 2]uint64
	bytes    [maxQUICStreams + 2]uint64
}

const flowTTL = 2 * time.Minute
const maxFlows = 4096

// Only direct, unfragmented IPv6 TCP/UDP with a base IPv6 header is split.
// Preserve the original path for ICMP, extension headers and other protocols.
func identifyFlow(p []byte) (flowKey, bool) {
	var k flowKey
	if len(p) < 48 || p[0]>>4 != 6 || !(p[6] == 17 || p[6] == 6 && len(p) >= 60) {
		return k, false
	}
	k[0] = p[6]
	copy(k[1:], p[8:44])
	return k, true
}

// Identify bare IPv6 TCP with a header-only ACK for the separate TLS
// connection. TCP options (timestamps and SACK) and ECN feedback are OK.
// Leave connection setup, termination, and ambiguous forms in order
// on the data lane. This is classification, not TCP header validation.
func pureTCPAck(p []byte) bool {
	if len(p) < 60 || p[0]>>4 != 6 || p[6] != 6 || int(binary.BigEndian.Uint16(p[4:])) != len(p)-40 {
		return false
	}
	const ack, ecn = 0x10, 0xc0
	return p[53]&^ecn == ack && p[52]&0x0e == 0 && int(p[52]>>4)*4 == len(p)-40
}

func (f *flowTable) lane(k flowKey, size int, ready bool, now time.Time) int {
	return f.carrier(k, size, ready, now, false)
}

// Keep the flow assignment and last-used time on the data lane, including
// for an ACK seen before the first payload. Only the carrier accounts for
// each offered packet and byte. Reserved traffic always stays on lane 0.
func (f *flowTable) carrier(k flowKey, size int, ready bool, now time.Time, ack bool) int {
	return f.route(k, size, ready, now, ack, 0)
}

func (f *flowTable) route(k flowKey, size int, ready bool, now time.Time, ack bool, payload int) int {
	return f.routePacket(k, size, ready, now, ack, payload, nil)
}
func (f *flowTable) routePacket(k flowKey, size int, ready bool, now time.Time, ack bool, payload int, packet []byte) int {
	f.Lock()
	defer f.Unlock()
	if f.entries == nil {
		f.entries = make(map[flowKey]flowEntry)
	}
	if !now.Before(f.sweep) {
		for key, e := range f.entries {
			if now.Sub(e.last) >= flowTTL {
				delete(f.entries, key)
			}
		}
		f.sweep = now.Add(10 * time.Second)
	}
	e, ok := f.entries[k]
	if !ok {
		reserved := len(f.ports) > 0
		priority := reserved && (f.ports[binary.BigEndian.Uint16(k[33:35])] || f.ports[binary.BigEndian.Uint16(k[35:37])])
		// Saturated tables fall back to the original path without evicting
		// live streams. Existing entries keep their ordering.
		if len(f.entries) >= maxFlows {
			fallback := 0
			if reserved && !priority {
				fallback = 1 + int(binary.BigEndian.Uint16(k[33:35]))%(f.count-1)
			}
			if f.ack != 0 {
				return f.offer(fallback, size, ack)
			}
			return fallback
		}
		if reserved {
			// A cold bulk session must never spill into the interactive queue.
			if !priority {
				e.lane = 1 + f.next
				f.next = (f.next + 1) % (f.count - 1)
			}
		} else {
			if ready {
				e.lane = f.next
			}
			f.next = (e.lane + 1) % f.count
		}
		f.assigned[e.lane]++
	}
	if f.replies != nil && ready && f.ack != 0 && e.lane != 0 && k[0] == 6 && f.recovery != nil {
		if e.receipt.use(packet, now, f.replies) {
			ack = true
			f.recovery.info.Receipts++
			f.recovery.info.ReceiptBytes += uint64(size)
		}
	}
	index := e.lane
	if f.recovery != nil && f.recovery.info.BulkSelection && e.lane != 0 && k[0] == 6 && !ack {
		if e.physical == 0 {
			e.physical = e.lane
		} else if ready && now.Sub(e.dataAt) >= recoveryIdle {
			e.physical = f.recovery.choose(e.lane, e.physical, now)
		}
		index, e.dataAt = e.physical, now
	}
	if f.payloads != nil && e.lane > 0 && payload > 0 && !ack {
		f.payloads[e.lane-1][index-1] += uint64(payload)
	}
	e.last = now
	f.entries[k] = e
	return f.offer(index, size, ack)
}

// The caller holds the flow table lock.
func (f *flowTable) offer(index, size int, ack bool) int {
	if ack && f.ack != 0 && index != 0 {
		index = f.ack
	}
	f.packets[index]++
	f.bytes[index] += uint64(size)
	return index
}

func tcpPayloadSize(data []byte) int {
	if len(data) < 60 || data[0]>>4 != 6 || data[6] != 6 || int(binary.BigEndian.Uint16(data[4:])) != len(data)-40 {
		return 0
	}
	h := int(data[52]>>4) * 4
	if h < 20 || h > len(data)-40 {
		return 0
	}
	return len(data) - 40 - h
}

func (m *multiQUIC) choose(dest net.Addr, data []byte) *streamLane {
	addr, ok := dest.(iwt.Addr)
	if !ok || len(addr) != len(keyArray{}) {
		return nil
	}
	p, ok := m.peers.Load(keyArray(addr))
	if !ok {
		return nil
	}
	key, ok := identifyFlow(data)
	if !ok {
		return nil
	}
	peer := p.(*streamPeer)
	ack := peer.flows.ack != 0 && pureTCPAck(data)
	payload := 0
	if peer.flows.payloads != nil {
		payload = tcpPayloadSize(data)
	}
	now := time.Now()
	if peer.download != nil {
		peer.download.outgoing(data, now)
	}
	lane := peer.flows.routePacket(key, len(data), peer.ready(), now, ack, payload, data)
	return &peer.lanes[lane]
}

// Each stream has a dedicated blocking reader. Delivery only merges complete
// authenticated messages, without imposing a common order on independent flows.
func (m *multiQUIC) read(c *Core, dst []byte) (int, net.Addr, error) {
	m.once.Do(func() { go m.pump(c.ctx, c.PacketConn, nil) })
	select {
	case packet := <-m.incoming:
		n := copy(dst, packet.data)
		if n > 1 && dst[0] == typeSessionTraffic && n == len(packet.data) {
			if addr, ok := packet.from.(iwt.Addr); ok && len(addr) == len(keyArray{}) {
				if p, ok := m.peers.Load(keyArray(addr)); ok {
					if w := p.(*streamPeer).download; w != nil {
						w.incoming(dst[1:n], time.Now())
					}
				}
			}
		}
		freeBytes(packet.data)
		return n, packet.from, packet.err
	case <-c.ctx.Done():
		return 0, nil, net.ErrClosed
	}
}

func (m *multiQUIC) pump(ctx context.Context, pc *iwe.PacketConn, peer *streamLane) {
	buf := make([]byte, pc.MTU())
	for {
		n, from, err := pc.ReadFrom(buf)
		if ctx.Err() != nil {
			return
		}
		if peer != nil {
			if err != nil {
				_ = peer.conn.Close()
				return
			}
			src, ok := from.(iwt.Addr)
			if !ok || !bytes.Equal(src, peer.key[:]) || n == 0 {
				continue
			}
			// Never write on this reader or echo a reply.
			request := n == 1 && buf[0] == typeSessionDummy
			if request {
				peer.reply.Store(true)
			}
			if request || !peer.ready.Load() {
				select {
				case peer.wake <- struct{}{}:
				default:
				}
			}
			if buf[0] != typeSessionTraffic {
				continue
			}
			if peer.received != nil {
				peer.received.record(buf[1:n])
			}
		}
		payload := append(allocBytes(0), buf[:n]...)
		select {
		case m.incoming <- lanePacket{payload, from, err}:
		case <-ctx.Done():
			freeBytes(payload)
			return
		}
		if err != nil && pc.IsClosed() {
			return
		}
	}
}

// Authenticate all streams before making the peer available. A failure
// closes the shared connection and every auxiliary packet connection.
func (l *links) startMulti(main *linkConn, q *linkQUICStream, remote version_metadata, kind linkType, opts linkOptions, local bool) (func(), error) {
	c := l.core
	count := c.config.quicStreams
	group, tlsOK := main.Conn.(*tlsLaneGroup)
	if tlsOK {
		count = len(group.sockets)
		if count != c.config.tlsBulkLanes+2 || count < 3 || count > maxQUICStreams+2 {
			return nil, fmt.Errorf("invalid TLS shift group size %d", count)
		}
	}
	d := &streamPeer{lanes: make([]streamLane, count), flows: flowTable{count: count, ports: c.config.interactivePorts}}
	if tlsOK {
		d.flows.count--
		d.flows.ack = count - 1
	}
	d.routeQueue = tlsOK && c.config.tlsRouteQueue
	d.stats = c.config.streamStats
	d.recheck = c.config.recheckStartup
	main.sendQueue.limit.Store(65535 * 2)
	key := keyArray(remote.publicKey)
	d.lanes[0].conn = main
	d.lanes[0].pc = c.PacketConn
	d.lanes[0].ready.Store(true)
	ctx, cancel := context.WithCancel(c.ctx)
	var workers sync.WaitGroup
	stop := func() {
		c.multi.peers.CompareAndDelete(key, d)
		cancel()
		_ = main.Close()
		for i := 1; i < count; i++ {
			if pc := d.lanes[i].pc; pc != nil {
				_ = pc.Close()
			}
		}
		workers.Wait()
	}
	started := false
	defer func() {
		if !started {
			stop()
		}
	}()
	if !tlsOK && q.StreamID() != 0 {
		return nil, fmt.Errorf("unexpected primary QUIC stream ID")
	}
	// A reserved primary must also win the transport scheduler. Otherwise
	// quic-go round-robins it with all backlogged bulk streams. Set the
	// local send priority on both the dialer and the listener.
	if !tlsOK && len(d.flows.ports) != 0 {
		q.Stream.SetPriority(0, false)
	}
	timeout, end := context.WithTimeout(ctx, 10*time.Second)
	defer end()
	if tlsOK && kind == linkTypeIncoming && c.config.bulkBytes == 2<<20 && os.Getenv("YGG_TLS_DOWNLOAD") == "1" {
		d.download = &downloadWindow{reserved: d.flows.ports}
		d.downloadPacer = newTLSDownloadPacer(ctx.Done())
	}
	var pacer *bulkPacer
	if !tlsOK && c.config.bulkScheduling.enabled() {
		pacer = &bulkPacer{stats: q.Conn.ConnectionStats, stop: ctx.Done()}
	}
	for i := 1; i < count; i++ {
		lane := &d.lanes[i]
		if tlsOK {
			lane.conn = &linkConn{Conn: group.sockets[i], up: time.Now()}
			if _, err := inspectLane(group.sockets[i], c.config.tlsUplinkPacing && kind != linkTypeIncoming); err != nil {
				return nil, fmt.Errorf("prepare TLS bulk socket %d: %w", i, err)
			}
		} else {
			var s *quic.Stream
			var err error
			if kind == linkTypeIncoming {
				s, err = q.AcceptStream(timeout)
			} else {
				s, err = q.OpenStreamSync(timeout)
			}
			if err != nil {
				return nil, fmt.Errorf("open QUIC stream %d: %w", i, err)
			}
			if int(s.StreamID()) != 4*i {
				return nil, fmt.Errorf("unexpected QUIC stream ID %d", s.StreamID())
			}

			lane.conn = &linkConn{Conn: &linkQUICStream{Conn: q.Conn, Stream: s}, up: time.Now()}
		}
		meta, err := l.authenticate(kind, opts, lane.conn, local)
		if err != nil {
			return nil, fmt.Errorf("authenticate lane %d: %w", i*4, err)
		}
		if !remote.publicKey.Equal(meta.publicKey) || remote.priority != meta.priority {
			return nil, fmt.Errorf("stream %d does not match primary peer", i*4)
		}
		lane.key = key
		lane.wake = make(chan struct{}, 1)
		limit := uint64(65535 * 2)
		if c.config.bulkBytes != 0 {
			limit = c.config.bulkBytes
		}
		lane.conn.sendQueue.limit.Store(limit)
		options := []iwn.Option{iwn.WithPeerMaxMessageSize(65535 * 2), iwn.WithPeerSendQueueBytes(c.config.bulkBytes)}
		if tlsOK {
			options = lane.receiveOptions(options, i < d.flows.ack)
		}
		// A returning download can converge from all bulk lanes into one
		// small ACK queue even though every bulk receive queue is idle.
		if tlsOK && i == d.flows.ack && c.config.tlsAckQueue {
			options = append(options, iwn.WithReceiveQueueBytes(512<<10))
		}
		// These packet connections carry exactly one authenticated peer. Each
		// pending queue is separate from the steady-state send/receive queues.
		pendingLimit := min(limit, uint64(768<<10))
		if d.routeQueue {
			options = append(options, iwn.WithPendingPathQueue(remote.publicKey, pendingLimit))
		}
		if d.downloadPacer != nil && i < d.flows.ack {
			options = append(options, iwn.WithBulkController(d.downloadPacer))
		}
		if pacer != nil {
			lane.controller = newBulkLane(pacer, limit, c.config.bulkScheduling)
			options = append(options, iwn.WithBulkController(lane.controller))
		}
		lane.pc, err = iwe.NewPacketConnWithPassword(c.secret, c.config.groupPassword, options...)
		if err != nil {
			return nil, err
		}
		if d.routeQueue {
			lane.pc.EnablePendingQueue(remote.publicKey, pendingLimit)
		}
	}
	if tlsOK {
		d.initRecovery(ctx, group, &workers)
	}
	if _, loaded := c.multi.peers.LoadOrStore(key, d); loaded {
		return nil, fmt.Errorf("duplicate multistream QUIC peer")
	}
	main.aux.Store(d)
	for i := 1; i < count; i++ {
		lane := &d.lanes[i]
		workers.Go(func() { c.multi.pump(ctx, lane.pc, lane) })
		workers.Go(func() {
			defer lane.conn.Close()
			if tlsOK {
				defer group.Close()
			}
			_ = lane.pc.HandleConn(remote.publicKey, lane.conn, max(remote.priority, opts.priority))
		})
		workers.Go(func() { lane.serve(ctx, kind) })
	}
	started = true
	return stop, nil
}

type queueObservation struct {
	limit, current, peak, drops atomic.Uint64
}

// ReportPeerQueue runs on the Ironwood peer's actor after trimming or popping.
func (lc *linkConn) ReportPeerQueue(limit, queued, dropped uint64) {
	q := &lc.sendQueue
	q.limit.Store(limit)
	q.current.Store(queued)
	if queued > q.peak.Load() {
		q.peak.Store(queued)
	}
	if dropped > 0 {
		q.drops.Add(dropped)
	}
}

// PendingInfo uses separate counters because a session payload may also
// cross the path queue. Flushed counts handoffs, not peer acknowledgments.
type PendingInfo struct {
	PathQueued     uint64 `json:"path_queued"`
	PathFlushed    uint64 `json:"path_flushed"`
	PathDropped    uint64 `json:"path_dropped"`
	SessionQueued  uint64 `json:"session_queued"`
	SessionFlushed uint64 `json:"session_flushed"`
	SessionDropped uint64 `json:"session_dropped"`
}

// QUICStreamInfo counts stream bytes separately from IP bytes offered by the
// local flow scheduler. No addresses, ports or payloads are exported.
type QUICStreamInfo struct {
	DownloadPacer  *TLSDownloadInfo       `json:"download_pacer,omitempty"`
	DownloadWindow *downloadStats         `json:"download_window,omitempty"`
	Pending        *PendingInfo           `json:"pending,omitempty"`
	Receive        *iwn.ReceiveQueueStats `json:"receive,omitempty"`
	Delivery       *laneReceived          `json:"delivery,omitempty"`
	Payloads       *lanePayloads          `json:"tcp_payloads,omitempty"`
	Trace          *laneHistory           `json:"trace,omitempty"`
	Recovery       *recoveryInfo          `json:"recovery,omitempty"`
	TCP            *laneTCPInfo           `json:"tcp,omitempty"`
	ID             int                    `json:"id"`
	Ready          bool                   `json:"ready"`
	TX             uint64                 `json:"tx"`
	RX             uint64                 `json:"rx"`
	Flows          uint64                 `json:"flows"`
	Packets        uint64                 `json:"packets"`
	IPBytes        uint64                 `json:"ip_bytes"`
	Role           string                 `json:"role"`
	QueueLimit     uint64                 `json:"queue_limit"`
	Queued         uint64                 `json:"queued"`
	QueuePeak      uint64                 `json:"queue_peak"`
	QueueDrops     uint64                 `json:"queue_drops"`
	Adaptive       *BulkInfo              `json:"adaptive,omitempty"`
	Sends          *StreamSendInfo        `json:"sends,omitempty"`
	Connection     *QUICConnectionInfo    `json:"connection,omitempty"`
}

// QUICConnectionInfo is shared by all streams. Report it once, on stream
// zero. PacketsDeclaredLost is cumulative. Lost is net of spurious-loss undo.
type QUICConnectionInfo struct {
	Recheck             bool   `json:"recheck_startup"`
	PacketsDeclaredLost uint64 `json:"declared_lost"`
	ECNEvents           uint64 `json:"ecn_events"`
	DelayExits          uint64 `json:"delay_exits"`
	StartupDeferrals    uint64 `json:"startup_deferred"`
	StartupProbes       uint64 `json:"startup_probes"`
	StartupLimits       uint64 `json:"startup_limits"`
	DelaySignalWindow   uint64 `json:"delay_window"`
	DelaySignalFlight   uint64 `json:"delay_flight"`

	SmoothedRTTUS int64  `json:"srtt_us"`
	MinRTTUS      int64  `json:"min_rtt_us"`
	Window        uint64 `json:"cwnd"`
	Sent          uint64 `json:"packets_sent"`
	Lost          uint64 `json:"packets_lost"`
	BytesSent     uint64 `json:"bytes_sent"`
	BytesLost     uint64 `json:"bytes_lost"`
}

func (lc *linkConn) totals() (rx, tx uint64) {
	rx, tx = atomic.LoadUint64(&lc.rx), atomic.LoadUint64(&lc.tx)
	if d := lc.aux.Load(); d != nil {
		for i := 1; i < len(d.lanes); i++ {
			rx += atomic.LoadUint64(&d.lanes[i].conn.rx)
			tx += atomic.LoadUint64(&d.lanes[i].conn.tx)
		}
	}
	return
}

func (lc *linkConn) streamInfo() []QUICStreamInfo {
	d := lc.aux.Load()
	if d == nil {
		return nil
	}
	var connection *QUICConnectionInfo
	qconn, isQUIC := lc.Conn.(*linkQUICStream)
	if d.stats && isQUIC {
		s := lc.Conn.(*linkQUICStream).ConnectionStats()
		connection = &QUICConnectionInfo{
			Recheck:             d.recheck,
			PacketsDeclaredLost: s.PacketsDeclaredLost,
			ECNEvents:           s.ECNEvents,
			DelayExits:          s.DelayExits,
			StartupDeferrals:    s.StartupDeferrals,
			StartupProbes:       s.StartupProbes,
			StartupLimits:       s.StartupLimits,
			DelaySignalWindow:   s.DelaySignalWindow,
			DelaySignalFlight:   s.DelaySignalFlight,

			SmoothedRTTUS: s.SmoothedRTT.Microseconds(), MinRTTUS: s.MinRTT.Microseconds(),
			Window: s.CongestionWindow, Sent: s.PacketsSent, Lost: s.PacketsLost,
			BytesSent: s.BytesSent, BytesLost: s.BytesLost,
		}
	}
	f := &d.flows
	f.Lock()
	defer f.Unlock()
	out := make([]QUICStreamInfo, len(d.lanes))
	for i := range d.lanes {
		stream := d.lanes[i].conn
		role := "rr"
		if len(f.ports) > 0 {
			role = "bulk"
			if i == 0 {
				role = "interactive"
			} else if i == f.ack {
				role = "ack"
			}
		}
		q := &stream.sendQueue
		out[i] = QUICStreamInfo{
			Role: role, QueueLimit: q.limit.Load(), Queued: q.current.Load(), QueuePeak: q.peak.Load(), QueueDrops: q.drops.Load(),
			ID: 4 * i, Ready: d.lanes[i].ready.Load(),
			RX: atomic.LoadUint64(&stream.rx), TX: atomic.LoadUint64(&stream.tx),
			Flows: f.assigned[i], Packets: f.packets[i], IPBytes: f.bytes[i],
		}
		if i == 0 && d.download != nil {
			info := d.download.snapshot()
			out[i].DownloadWindow = &info
			out[i].DownloadPacer = d.downloadPacer.snapshot()
		}
		// During discovery the startup FIFO holds offered packets. Once
		// ready, the actor's queue takes over. Keep the higher peak.
		lane := &d.lanes[i]
		lane.startup.Lock()
		out[i].QueuePeak = max(out[i].QueuePeak, lane.startPeak)
		if !lane.ready.Load() {
			out[i].Queued = max(out[i].Queued, lane.waiting)
		}
		lane.startup.Unlock()
		if !isQUIC && i > 0 {
			if d.routeQueue {
				info := new(PendingInfo)
				info.PathQueued, info.PathFlushed, info.PathDropped = lane.pc.PacketConn.PendingPathStats()
				info.SessionQueued, info.SessionFlushed, info.SessionDropped = lane.pc.PendingSessionStats()
				out[i].Pending = info
			}
			if lane.received != nil {
				out[i].Receive = lane.pc.ReceiveQueue()
				out[i].Delivery = lane.received.snapshot()
			}
			out[i].TCP, _ = inspectLane(stream.Conn, false)
		}
		if ctrl := d.lanes[i].controller; ctrl != nil {
			out[i].Adaptive = ctrl.snapshot()
		}
		if isQUIC && qconn.sends != nil {
			out[i].Sends = qconn.sends.snapshot(i)
		}
	}
	out[0].Connection = connection
	out[0].Trace = d.trace.Snapshot()
	if f.payloads != nil {
		snapshot := *f.payloads
		out[0].Payloads = &snapshot
	}
	if r := f.recovery; r != nil {
		info := r.info
		info.Probes = r.probes.Load()
		out[0].Recovery = &info
	}
	return out
}
