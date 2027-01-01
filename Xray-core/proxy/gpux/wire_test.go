package gpux

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"
)

func randomToken() string { var b [32]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }
func TestAuthentication(t *testing.T) {
	token := randomToken()
	h, e := greeting(token)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(h.hello[:6], []byte("GPUH\x02\x01")) {
		t.Fatal("hello format")
	}
	peer, _ := ecdh.P256().GenerateKey(rand.Reader)
	reply := make([]byte, 143)
	copy(reply, h.hello[:14])
	reply[5] = 2
	rand.Read(reply[14:46])
	copy(reply[46:], peer.PublicKey().Bytes())
	copy(reply[111:], authenticate(h.psk, "GPUX/2 server hello", h.hello[:], reply[:111]))
	reply[15] ^= 1
	if c, _ := h.finish(reply); c != nil {
		t.Fatal("accepted corrupt hello")
	}
	reply[15] ^= 1
	c, d := h.finish(reply)
	if c == nil || len(d) != 32 {
		t.Fatal("valid hello failed")
	}
	if c, _ := h.finish(reply); c != nil {
		t.Fatal("accepted duplicate hello")
	}
	f := frame{kind: dataPacket, seq: 13, body: []byte("ok")}
	wire, e := c.encode(f, 1)
	if e != nil {
		t.Fatal(e)
	}
	if got, ok := c.decode(wire, 1); !ok || !bytes.Equal(got.body, f.body) {
		t.Fatal("bad packet")
	}
	if _, ok := c.decode(wire, 0); ok {
		t.Fatal("accepted wrong direction")
	}
	for _, idx := range []int{4, 6, 7, 11, 16, 31, 40, 48, len(wire) - 1} {
		wire[idx] ^= 1
		if _, ok := c.decode(wire, 1); ok {
			t.Fatal(idx)
		}
		wire[idx] ^= 1
	}
}
func TestWindow(t *testing.T) {
	var w window
	for _, seq := range []uint64{0, 2, 1, 4, 64, 6} {
		if !w.accept(seq) || w.accept(seq) {
			t.Fatal(seq)
		}
	}
	base, bm := w.ack()
	if base != 64 || !acknowledged(frame{base: base, bitmap: bm}, 1) || acknowledged(frame{base: base, bitmap: bm}, 0) {
		t.Fatal(base, bm)
	}
	if !w.accept(8193) || w.accept(4097) || w.accept(1) {
		t.Fatal("replay accepted")
	}
}
func TestSinglePacketFEC(t *testing.T) {
	for _, scenario := range []string{"original", "parity", "late-original", "late-parity"} {
		t.Run(scenario, func(t *testing.T) {
			when := time.Now()
			src := fecSource{11, encodeData(1, []byte("echo"), 40*time.Millisecond, 40)}
			a := frame{seq: 11, kind: dataPacket, group: 5, k: 1, idx: 0, body: src.payload}
			b := frame{seq: 12, kind: parityPacket, group: 5, k: 1, idx: 1, body: encodeParity([]fecSource{src})}
			n := 0
			d := fecDecoder{send: func(s fecSource, delay time.Duration) {
				n++
				if delay != 0 || s.seq != 11 || !bytes.Equal(s.payload, src.payload) {
					t.Fatal("not immediate or not identical")
				}
			}}
			if scenario == "original" || scenario == "late-parity" {
				d.ingest(a, when)
			} else {
				d.ingest(b, when)
			}
			if n != 1 {
				t.Fatal("blocked")
			}
			if scenario == "late-original" || scenario == "late-parity" {
				d.ingest(b, when.Add(3*time.Millisecond))
				d.ingest(a, when.Add(8*time.Millisecond))
			}
			d.tick(when.Add(time.Second))
			if n != 1 || len(d.groups) != 0 {
				t.Fatal("duplicate")
			}
		})
	}
}
func TestPrefixPartialAndLate(t *testing.T) {
	src := make([]fecSource, 3)
	for i := range src {
		src[i] = fecSource{uint64(i + 1), encodeData(1, bytes.Repeat([]byte{byte(i + 1)}, i+1), 40*time.Millisecond, 40)}
	}
	when := time.Now()
	var got []byte
	d := fecDecoder{send: func(s fecSource, dt time.Duration) { got = append(got, byte(s.seq)) }}
	data := func(i int) frame {
		return frame{seq: src[i].seq, kind: dataPacket, group: 1, k: 6, idx: byte(i), body: src[i].payload}
	}
	d.ingest(data(0), when)
	d.ingest(data(2), when.Add(time.Microsecond))
	if !bytes.Equal(got, []byte{1}) {
		t.Fatal("prefix stalled or gap ignored", got)
	}
	d.ingest(frame{seq: 4, kind: parityPacket, group: 1, k: 3, idx: 3, body: encodeParity(src)}, when.Add(time.Millisecond))
	d.ingest(data(1), when.Add(2*time.Millisecond))
	if !bytes.Equal(got, []byte{1, 2, 3}) || d.recovered != 1 {
		t.Fatal("partial group", got)
	}
	d.ingest(frame{seq: 8, kind: dataPacket, group: 2, k: 6, idx: 2, body: src[0].payload}, when.Add(3*time.Millisecond))
	d.ingest(frame{seq: 10, kind: dataPacket, group: 3, k: 6, idx: 0, body: src[0].payload}, when.Add(3*time.Millisecond))
	if got[len(got)-1] != 10 {
		t.Fatal("unrelated group stalled")
	}
	d.tick(when.Add(time.Millisecond * 6))
	if got[len(got)-1] != 8 {
		t.Fatal("repair window unbounded")
	}
}
func TestPacketBudget(t *testing.T) {
	cfg := settings{Version: 2, Host: "127.0.0.1", Port: 40000, Token: randomToken()}
	if cfg.validate() != nil || cfg.maxPayload() != 1324 {
		t.Fatal("mtu")
	}
	cfg.Uplink = 1
	if cfg.maxPayload() != 1284 {
		t.Fatal("uplink FEC reserve")
	}
	cfg.Version = 1
	if cfg.validate() == nil {
		t.Fatal("downgrade")
	}
}
func FuzzInnerDecoder(f *testing.F) {
	f.Add(encodeData(3, []byte("hello"), time.Millisecond, 8))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 4096 {
			return
		}
		_, _ = decodeData(b)
		for k := 1; k < 5; k++ {
			_ = parseParity(frame{seq: 10, k: byte(k), body: b})
		}
	})
}
