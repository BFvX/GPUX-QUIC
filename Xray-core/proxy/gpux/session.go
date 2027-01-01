package gpux

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

type settings struct {
	Version  int    `json:"version"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Token    string `json:"token"`
	MTU      int    `json:"mtu_payload"`
	Deadline int    `json:"deadline_ms"`
	Uplink   int    `json:"fec_uplink"`
	GroupUS  int    `json:"fec_group_max_us"`
	Protect  string `json:"protect"`
}

func (c *settings) validate() error {
	if c.MTU == 0 {
		c.MTU = 1400
	}
	if c.Deadline == 0 {
		c.Deadline = 150
	}
	if c.GroupUS == 0 {
		c.GroupUS = 2000
	}
	ip, err := netip.ParseAddr(c.Host)
	if err != nil || ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" || c.Port < 1 || c.Port > 65535 {
		return errors.New("address")
	}
	c.Host = ip.Unmap().String()
	token, e := hex.DecodeString(c.Token)
	defer clear(token)
	if c.Version != 2 || e != nil || len(token) != 32 {
		return errors.New("credentials")
	}
	if c.Deadline < 1 || c.Deadline > 1000 || c.MTU < 1000 || c.MTU > 1450 || c.Uplink < 0 || c.Uplink > 1 || c.GroupUS < 1 || c.GroupUS > 1000000 {
		return errors.New("limits")
	}
	return nil
}
func (c settings) address() netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr(c.Host), uint16(c.Port))
}
func (c settings) maxPayload() int {
	n := c.MTU - overhead - 13
	if c.Uplink != 0 {
		n -= 4 + 9*4
	}
	return n
}

type counters struct{ up, down, recovered, localDrops, late, wireUp, wireDown, tcp, directUDP, oversized, txExpired, authFailed, rttUS atomic.Uint64 }
type report struct{ Up, Down, Recovered, LocalDrops, Late, WireUp, WireDown, TCP, DirectUDP, Oversized, Expired, AuthFailed, RTTUS uint64 }

func (c *counters) report() report {
	return report{
		c.up.Load(), c.down.Load(), c.recovered.Load(), c.localDrops.Load(), c.late.Load(), c.wireUp.Load(), c.wireDown.Load(), c.tcp.Load(), c.directUDP.Load(), c.oversized.Load(), c.txExpired.Load(), c.authFailed.Load(), c.rttUS.Load(),
	}
}

type request struct {
	client  *udpPipe
	data    []byte
	at      time.Time
	closing bool
}
type udpPipe struct {
	target  netip.AddrPort
	deliver func([]byte) bool
}
type flow struct {
	id          uint32
	pipe        *udpPipe
	opened      time.Time
	last        time.Time
	established bool
	due         time.Time
	attempts    []uint64
	queue       []request
}
type rxItem struct {
	packet frame
	when   time.Time
	err    error
}
type sendTime struct {
	seq   uint64
	stamp time.Time
}
type session struct {
	cfg         settings
	conn        net.Conn
	codec       *codec
	seq         uint64
	up          chan request
	flows       map[*udpPipe]*flow
	byID        map[uint32]*flow
	nextID      uint32
	rx          fecDecoder
	stats       *counters
	queueLen    int
	pendingAcks int
	ackDue      time.Time
	lastTx      time.Time
	lastRx      time.Time
	path        udpProgress
	sent        [64]sendTime
	nextGroup   uint32
	sources     []fecSource
	parityDue   time.Time
}

func connect(ctx context.Context, cfg settings, dial dialer, stats *counters) (*session, error) {
	c, e := dial(ctx, "udp", cfg.address())
	if e != nil {
		return nil, errors.New("dial")
	}
	key, ack, e := handshake(ctx, c, cfg.Token)
	if e != nil {
		c.Close()
		return nil, errors.New("handshake")
	}
	cfg.Token = ""
	s := &session{cfg: cfg, conn: c, codec: key, seq: 1, up: make(chan request, 512), flows: make(map[*udpPipe]*flow), byID: make(map[uint32]*flow), lastTx: time.Now(), stats: stats, nextGroup: 1}
	s.lastRx = s.lastTx
	s.rx.send = s.dispatch
	s.rx.received.accept(ack.seq)
	return s, nil
}
func (s *session) transmit(p frame) (uint64, error) {
	if s.seq > maxSeq {
		return 0, errors.New("sequence limit")
	}
	p.seq = s.seq
	s.seq++
	p.base, p.bitmap = s.rx.received.ack()
	wire, e := s.codec.encode(p, 0)
	if e != nil {
		return 0, e
	}
	if len(wire) > s.cfg.MTU {
		return 0, errors.New("payload size")
	}
	s.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	n, e := s.conn.Write(wire)
	if e != nil {
		return 0, e
	}
	if n != len(wire) {
		return 0, io.ErrShortWrite
	}
	s.lastTx = time.Now()
	s.stats.wireUp.Add(uint64(len(wire)))
	s.pendingAcks = 0
	if p.kind == dataPacket || p.kind == flowOpen {
		s.path.sent(s.lastTx)
		s.sent[p.seq%64] = sendTime{p.seq, s.lastTx}
	}
	return p.seq, nil
}
func (s *session) flushParity() error {
	if len(s.sources) == 0 {
		return nil
	}
	count := byte(len(s.sources))
	_, e := s.transmit(frame{kind: parityPacket, group: s.nextGroup, k: count, idx: count, body: encodeParity(s.sources)})
	s.sources = nil
	s.nextGroup++
	if s.nextGroup == 0 {
		s.nextGroup = 1
	}
	return e
}
func (s *session) sendData(f *flow, r request) error {
	ttl := time.Duration(s.cfg.Deadline)*time.Millisecond - time.Since(r.at)
	if ttl <= time.Microsecond {
		s.stats.txExpired.Add(1)
		return nil
	}
	msg := encodeData(f.id, r.data, ttl, s.cfg.Deadline)
	p := frame{kind: dataPacket, body: msg}
	if s.cfg.Uplink == 1 {
		p.group = s.nextGroup
		p.k = 4
		p.idx = byte(len(s.sources))
		if len(s.sources) == 0 {
			s.parityDue = time.Now().Add(time.Duration(s.cfg.GroupUS) * time.Microsecond)
		}
	}
	seq, e := s.transmit(p)
	if e != nil {
		return e
	}
	s.stats.up.Add(1)
	if s.cfg.Uplink == 1 {
		s.sources = append(s.sources, fecSource{seq, msg})
		if len(s.sources) == 4 {
			return s.flushParity()
		}
	}
	return nil
}
func (s *session) forget(f *flow) {
	s.queueLen -= len(f.queue)
	s.stats.localDrops.Add(uint64(len(f.queue)))
	delete(s.flows, f.pipe)
	delete(s.byID, f.id)
}
func (s *session) retire(f *flow) error {
	s.forget(f)
	_, err := s.transmit(frame{kind: flowClose, body: closePayload(f.id)})
	return err
}
func (s *session) tryOpen(f *flow) error {
	if len(f.attempts) >= 5 {
		// A healthy session may reject a single target. Re-key only when
		// no authenticated response has arrived on ANY flow since opening.
		if !s.lastRx.After(f.opened) {
			return errUDPPathLost
		}
		return s.retire(f)
	}
	seq, e := s.transmit(frame{kind: flowOpen, body: openPayload(f.id, f.pipe.target)})
	if e != nil {
		return e
	}
	f.attempts = append(f.attempts, seq)
	f.due = time.Now().Add(250 * time.Millisecond)
	return nil
}
func (s *session) handleRequest(r request) error {
	f := s.flows[r.client]
	if r.closing {
		if f != nil {
			return s.retire(f)
		}
		return nil
	}
	if len(r.data) > s.cfg.maxPayload() {
		s.stats.oversized.Add(1)
		return nil
	}
	if f != nil && time.Since(f.last) > 30*time.Second {
		if err := s.retire(f); err != nil {
			return err
		}
		f = nil
	}
	if f == nil {
		if len(s.flows) >= 256 {
			s.stats.localDrops.Add(1)
			return nil
		}
		s.nextID++
		if s.nextID == 0 {
			return errors.New("flow limit")
		}
		f = &flow{id: s.nextID, pipe: r.client, opened: time.Now()}
		s.flows[r.client] = f
		s.byID[f.id] = f
		if err := s.tryOpen(f); err != nil {
			return err
		}
	}
	f.last = time.Now()
	if !f.established {
		if s.queueLen < 512 && len(f.queue) < 48 {
			f.queue = append(f.queue, r)
			s.queueLen++
		} else {
			s.stats.localDrops.Add(1)
		}
		return nil
	}
	return s.sendData(f, r)
}
func (s *session) dispatch(src fecSource, wait time.Duration) {
	list, ok := decodeData(src.payload)
	if !ok {
		return
	}
	for _, d := range list {
		f := s.byID[d.flow]
		if f == nil {
			continue
		}
		// UDP does not require ordering. A repaired packet may follow an
		// unrelated newer reply on the same association. The decoder already
		// rejects duplicates, so only expire packets past their repair budget.
		if d.ttl != 0 && d.ttl <= wait {
			s.stats.late.Add(1)
			continue
		}
		f.last = time.Now()
		if f.pipe.deliver(bytes.Clone(d.data)) {
			s.stats.down.Add(1)
		} else {
			s.stats.localDrops.Add(1)
		}
	}
}
func (s *session) onMessage(item rxItem) error {
	if item.err != nil {
		return item.err
	}
	f := item.packet
	if !s.rx.ingest(f, item.when) {
		return nil
	}
	s.lastRx = item.when
	s.path = udpProgress{}
	s.stats.recovered.Store(s.rx.recovered)
	if f.kind == disconnect {
		return errors.New("peer closed")
	}
	if f.kind == flowClose && len(f.body) == 5 {
		if fl := s.byID[be.Uint32(f.body)]; fl != nil {
			s.forget(fl)
		}
	}
	if f.kind != ackPacket {
		if s.pendingAcks == 0 {
			s.ackDue = time.Now().Add(5 * time.Millisecond)
		}
		s.pendingAcks++
	}
	if f.bitmap != 0 {
		for i := uint64(0); i < 64 && i <= f.base; i++ {
			seq := f.base - i
			slot := &s.sent[seq%64]
			if slot.seq != seq || slot.stamp.IsZero() || !acknowledged(f, seq) {
				continue
			}
			if i == 0 && item.when.After(slot.stamp) {
				s.stats.rttUS.Store(uint64(item.when.Sub(slot.stamp).Microseconds()))
			}
			*slot = sendTime{}
		}
		for _, fl := range s.flows {
			if fl.established {
				continue
			}
			for _, v := range fl.attempts {
				if !acknowledged(f, v) {
					continue
				}
				fl.established = true
				s.queueLen -= len(fl.queue)
				for _, r := range fl.queue {
					if err := s.sendData(fl, r); err != nil {
						return err
					}
				}
				fl.queue = nil
				fl.attempts = nil
				break
			}
		}
	}
	return nil
}
func (s *session) readLoop(ctx context.Context, in chan<- rxItem) {
	b := make([]byte, 65536)
	for {
		n, e := s.conn.Read(b)
		now := time.Now()
		if e != nil {
			select {
			case in <- rxItem{err: e}:
			case <-ctx.Done():
			}
			return
		}
		s.stats.wireDown.Add(uint64(n))
		if n > 4096 {
			s.stats.oversized.Add(1)
			continue
		}
		f, ok := s.codec.decode(b[:n], 1)
		if !ok {
			s.stats.authFailed.Add(1)
			continue
		}
		select {
		case in <- rxItem{packet: f, when: now}:
		case <-ctx.Done():
			return
		}
	}
}
func (s *session) timer(now time.Time) (time.Duration, error) {
	if s.path.lost(now) {
		return 0, errUDPPathLost
	}
	next := now.Add(15 * time.Second)
	plan := func(t time.Time) {
		if !t.IsZero() && t.Before(next) {
			next = t
		}
	}
	for _, f := range s.flows {
		if !f.established {
			if !now.Before(f.due) {
				if e := s.tryOpen(f); e != nil {
					return 0, e
				}
			}
			if s.byID[f.id] != nil {
				plan(f.due)
			} else {
				continue
			}
		}
		if now.Sub(f.last) >= 30*time.Second {
			if e := s.retire(f); e != nil {
				return 0, e
			}
		} else {
			plan(f.last.Add(30 * time.Second))
		}
	}
	if s.path.count >= 4 {
		plan(s.path.first.Add(udpSilence))
	}
	plan(s.rx.tick(now))
	if len(s.sources) > 0 {
		if !now.Before(s.parityDue) {
			if e := s.flushParity(); e != nil {
				return 0, e
			}
		} else {
			plan(s.parityDue)
		}
	}
	if s.pendingAcks >= 8 || (s.pendingAcks > 0 && !now.Before(s.ackDue)) || now.Sub(s.lastTx) >= 15*time.Second {
		if _, e := s.transmit(frame{kind: ackPacket}); e != nil {
			return 0, e
		}
	}
	if s.pendingAcks != 0 {
		plan(s.ackDue)
	}
	plan(s.lastTx.Add(15 * time.Second))
	return max(time.Until(next), 0), nil
}
func (s *session) run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer s.conn.Close()
	in := make(chan rxItem, 128)
	go s.readLoop(ctx, in)
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	for {
		wait, e := s.timer(time.Now())
		if e != nil {
			return e
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
			_ = s.flushParity()
			_, _ = s.transmit(frame{kind: disconnect})
			return nil
		case r := <-s.up:
			if e = s.handleRequest(r); e != nil {
				return e
			}
		case r := <-in:
			if e = s.onMessage(r); e != nil {
				return e
			}
		case <-timer.C:
		}
	}
}

type dialer func(context.Context, string, netip.AddrPort) (net.Conn, error)
