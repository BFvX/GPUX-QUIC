package gpux

import (
	"slices"
	"time"
)

type fecSource struct {
	seq     uint64
	payload []byte
}
type fecMeta struct {
	seq  uint64
	size int
}
type fecParity struct {
	links []fecMeta
	body  []byte
}

func encodeParity(src []fecSource) []byte {
	b := []byte{1, byte(len(src))}
	n := 0
	for idx, item := range src {
		offset := len(b)
		b = append(b, byte(idx), 0, 0, 0, 0, 0, 0)
		write48(b[offset+1:], item.seq)
		b = be.AppendUint16(b, uint16(len(item.payload)))
		n = max(n, len(item.payload))
	}
	b = be.AppendUint16(b, uint16(n))
	pos := len(b)
	b = append(b, make([]byte, n)...)
	for _, item := range src {
		for j, v := range item.payload {
			b[pos+j] ^= v
		}
	}
	return b
}
func parseParity(f frame) *fecParity {
	b := f.body
	n := int(f.k)
	if len(b) < 4+9*n || n < 1 || n > 32 || b[0] != 1 || int(b[1]) != n {
		return nil
	}
	b = b[2:]
	p := &fecParity{links: make([]fecMeta, n)}
	maxSize := 0
	for i := 0; i < n; i++ {
		idx := int(b[0])
		seq := read48(b[1:])
		size := int(be.Uint16(b[7:]))
		if idx >= n || seq >= f.seq || p.links[idx].size != 0 || size < 8 {
			return nil
		}
		p.links[idx] = fecMeta{seq, size}
		maxSize = max(maxSize, size)
		b = b[9:]
	}
	for i := 1; i < n; i++ {
		if p.links[i].seq <= p.links[i-1].seq {
			return nil
		}
	}
	if int(be.Uint16(b)) != maxSize || len(b) != 2+maxSize {
		return nil
	}
	p.body = b[2:]
	return p
}

type fecGroup struct {
	first    time.Time
	members  map[byte]fecSource
	parity   *fecParity
	next     byte
	expected byte
}

func (g *fecGroup) repair() (byte, fecSource, bool) {
	if g.parity == nil || len(g.members)+1 != len(g.parity.links) {
		return 0, fecSource{}, false
	}
	absent := -1
	for i, meta := range g.parity.links {
		have, ok := g.members[byte(i)]
		if !ok {
			if absent >= 0 {
				return 0, fecSource{}, false
			}
			absent = i
			continue
		}
		if have.seq != meta.seq || len(have.payload) != meta.size {
			return 0, fecSource{}, false
		}
	}
	if absent < 0 {
		return 0, fecSource{}, false
	}
	p := slices.Clone(g.parity.body)
	for _, src := range g.members {
		for i, x := range src.payload {
			p[i] ^= x
		}
	}
	meta := g.parity.links[absent]
	return byte(absent), fecSource{meta.seq, p[:meta.size]}, true
}

const (
	maxFECGroups = 64
	fecWait      = 2 * time.Millisecond
	fecLifetime  = 100 * time.Millisecond
)

type fecDecoder struct {
	groups    map[uint32]*fecGroup
	recent    [4096]uint32
	received  window
	send      func(fecSource, time.Duration)
	recovered uint64
}

// Recovered and original source numbers share a replay window. Data at the
// leading edge of a group need not wait for its parity or for unrelated flows.
func (d *fecDecoder) ingest(f frame, now time.Time) bool {
	if !d.received.accept(f.seq) {
		return false
	}
	if f.kind != dataPacket && f.kind != parityPacket {
		return true
	}
	if f.group == 0 {
		if f.kind == dataPacket {
			d.send(fecSource{f.seq, f.body}, 0)
		}
		return true
	}
	if d.recent[f.group%4096] == f.group {
		return true
	}
	if d.groups == nil {
		d.groups = make(map[uint32]*fecGroup)
	}
	var parity *fecParity
	if f.kind == parityPacket {
		parity = parseParity(f)
		if parity == nil {
			return true
		}
	}
	g := d.groups[f.group]
	if g == nil {
		if len(d.groups) >= maxFECGroups {
			var oldest uint32
			for id, item := range d.groups {
				if oldest == 0 || item.first.Before(d.groups[oldest].first) {
					oldest = id
				}
			}
			d.flush(oldest, d.groups[oldest], now, true)
		}
		g = &fecGroup{first: now, members: make(map[byte]fecSource), expected: f.k}
		d.groups[f.group] = g
	}
	if f.kind == parityPacket {
		// Partial groups can advertise a smaller K in PARITY than in DATA.
		if g.parity != nil || f.k > g.expected {
			return true
		}
		for i := range g.members {
			if i >= f.k {
				return true
			}
		}
		g.expected = f.k
		g.parity = parity
	} else {
		if _, ok := g.members[f.idx]; ok || f.idx >= g.expected {
			return true
		}
		g.members[f.idx] = fecSource{f.seq, f.body}
	}
	if idx, s, ok := g.repair(); ok && d.received.accept(s.seq) {
		g.members[idx] = s
		d.recovered++
	}
	d.flush(f.group, g, now, false)
	return true
}
func (d *fecDecoder) flush(id uint32, g *fecGroup, now time.Time, expire bool) {
	age := now.Sub(g.first)
	for g.next < g.expected {
		s, ok := g.members[g.next]
		if ok {
			d.send(s, age)
		} else {
			// Do not skip a missing tail of a still-open partial group.
			if !expire && (age < fecWait || !g.later()) {
				break
			}
		}
		g.next++
	}
	if expire || g.next >= g.expected {
		d.recent[id%4096] = id
		delete(d.groups, id)
	}
}
func (g *fecGroup) later() bool {
	for i := range g.members {
		if i > g.next {
			return true
		}
	}
	return false
}
func (d *fecDecoder) tick(now time.Time) time.Time {
	var next time.Time
	for id, g := range d.groups {
		d.flush(id, g, now, now.Sub(g.first) >= fecLifetime)
		if _, ok := d.groups[id]; !ok {
			continue
		}
		wait := fecLifetime
		if g.later() {
			wait = fecWait
		}
		target := g.first.Add(wait)
		if next.IsZero() || target.Before(next) {
			next = target
		}
	}
	return next
}
