package gpux

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestUDPRecoveryNeedsSustainedSilence(t *testing.T) {
	now := time.Now()
	var p udpProgress
	p.sent(now)
	if p.lost(now.Add(time.Minute)) {
		t.Fatal("one lost datagram must not rotate the session")
	}
	for i := range 4 {
		p.sent(now.Add(time.Minute + time.Duration(i)*time.Millisecond))
	}
	if p.lost(now.Add(time.Minute + time.Second)) {
		t.Fatal("idle time counted as active loss")
	}
	if !p.lost(now.Add(time.Minute + udpSilence)) {
		t.Fatal("black hole not detected")
	}
	s := &session{path: p, stats: new(counters)}
	if _, e := s.timer(now.Add(time.Minute + udpSilence)); !errors.Is(e, errUDPPathLost) {
		t.Fatal(e)
	}
	ack := rxItem{when: now.Add(time.Minute + udpSilence), packet: frame{seq: 32, kind: ackPacket}}
	if err := s.onMessage(ack); err != nil || s.path.count != 0 {
		t.Fatal("fresh ACK ignored", err)
	}
	s.path.sent(ack.when)
	if err := s.onMessage(ack); err != nil || s.path.count != 1 {
		t.Fatal("replayed ACK kept stale socket alive")
	}
	if err := s.tryOpen(&flow{attempts: make([]uint64, 5), opened: ack.when}); !errors.Is(err, errUDPPathLost) {
		t.Fatal(err)
	}
}

func TestReorderedUDPArrivesOnceWithoutWaiting(t *testing.T) {
	stats := new(counters)
	var got []byte
	p := &udpPipe{deliver: func(data []byte) bool { got = append(got, data...); return true }}
	s := &session{byID: map[uint32]*flow{1: {pipe: p}}, stats: stats}
	s.rx.send = s.dispatch
	at := time.Now()
	source := func(seq uint64) fecSource {
		body := encodeData(1, []byte{byte(seq)}, 40*time.Millisecond, 40)
		body[4] = 1 // downlink
		return fecSource{seq, body}
	}
	next := source(12)
	prev := source(10)
	s.rx.ingest(frame{kind: dataPacket, seq: 12, body: next.payload}, at)
	s.rx.ingest(frame{kind: parityPacket, group: 51, seq: 11, k: 1, idx: 1, body: encodeParity([]fecSource{prev})}, at.Add(time.Millisecond))
	s.rx.ingest(frame{kind: dataPacket, seq: 10, body: prev.payload}, at.Add(2*time.Millisecond))
	s.dispatch(source(14), 41*time.Millisecond)
	if !bytes.Equal(got, []byte{12, 10}) || stats.late.Load() != 1 || s.rx.recovered != 1 {
		t.Fatalf("delivery=%v late=%d recovered=%d", got, stats.late.Load(), s.rx.recovered)
	}
}
