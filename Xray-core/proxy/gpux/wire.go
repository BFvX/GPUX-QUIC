// GPUX/2 datagrams, shared with the GPUX Android 1.0.1 implementation.
// This implementation does not support unencrypted GPUX/1.
package gpux

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

var be = binary.BigEndian
var epoch = time.Now()

const (
	headerLen    = 47
	overhead     = headerLen + chacha20poly1305.Overhead
	maxSeq       = 1<<48 - 1
	finished     = 1
	dataPacket   = 3
	ackPacket    = 4
	parityPacket = 5
	flowOpen     = 10
	flowClose    = 11
	disconnect   = 13
)

func micros() uint64 { return uint64(time.Since(epoch).Microseconds()) }
func write48(dst []byte, seq uint64) {
	be.PutUint16(dst, uint16(seq>>32))
	be.PutUint32(dst[2:], uint32(seq))
}
func read48(src []byte) uint64 { return uint64(be.Uint16(src))<<32 | uint64(be.Uint32(src[2:])) }

type frame struct {
	kind              byte
	seq, base, bitmap uint64
	group             uint32
	k, idx            byte
	body              []byte
}
type codec struct {
	id   uint64
	key  cipher.AEAD
	salt [4]byte
}

func (c *codec) nonce(direction byte, seq uint64) [12]byte {
	var n [12]byte
	copy(n[:], c.salt[:])
	n[4] = direction
	write48(n[6:], seq)
	return n
}
func (c *codec) encode(f frame, direction byte) ([]byte, error) {
	if f.seq > maxSeq || f.base > maxSeq || len(f.body) > 65507-overhead {
		return nil, errors.New("GPUX sequence or size limit")
	}
	b := make([]byte, headerLen, overhead+len(f.body))
	copy(b, "GPUX")
	b[4] = 2
	b[5] = f.kind
	b[6] = 2
	be.PutUint64(b[8:], c.id)
	write48(b[16:], f.seq)
	be.PutUint32(b[22:], uint32(micros()))
	write48(b[26:], f.base)
	be.PutUint64(b[32:], f.bitmap)
	if f.group != 0 {
		be.PutUint32(b[40:], f.group)
		b[44] = f.k
		b[45] = f.k + 1
		b[46] = f.idx
	}
	n := c.nonce(direction, f.seq)
	return c.key.Seal(b, n[:], f.body, b[:headerLen]), nil
}
func (c *codec) decode(b []byte, direction byte) (f frame, ok bool) {
	if len(b) < overhead || len(b) > 65507 || string(b[:4]) != "GPUX" || b[4] != 2 || b[6] != 2 || b[7] != 0 || be.Uint64(b[8:]) != c.id {
		return
	}
	f.kind = b[5]
	f.seq = read48(b[16:])
	f.base = read48(b[26:])
	f.bitmap = be.Uint64(b[32:])
	f.group = be.Uint32(b[40:])
	f.k = b[44]
	f.idx = b[46]
	switch f.kind {
	case finished, dataPacket, ackPacket, parityPacket, flowOpen, flowClose, disconnect:
	default:
		return
	}
	if f.group == 0 {
		if f.k|b[45]|f.idx != 0 || f.kind == parityPacket {
			return
		}
	} else if f.k == 0 || f.k > 32 || b[45] != f.k+1 || !(f.kind == dataPacket && f.idx < f.k || f.kind == parityPacket && f.idx == f.k) {
		return
	}
	n := c.nonce(direction, f.seq)
	var err error
	f.body, err = c.key.Open(nil, n[:], b[headerLen:], b[:headerLen])
	return f, err == nil
}
func authenticate(secret []byte, label string, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte(label))
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

type clientHandshake struct {
	ephemeral *ecdh.PrivateKey
	hello     [143]byte
	psk       []byte
}

func greeting(token string) (*clientHandshake, error) {
	key, err := hex.DecodeString(token)
	if err != nil || len(key) != 32 {
		return nil, errors.New("invalid token length")
	}
	private, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	h := &clientHandshake{psk: key, ephemeral: private}
	copy(h.hello[:], "GPUH\x02\x01")
	if _, err = rand.Read(h.hello[6:46]); err != nil {
		return nil, err
	}
	copy(h.hello[46:111], private.PublicKey().Bytes())
	copy(h.hello[111:], authenticate(key, "GPUX/2 client hello", h.hello[:111]))
	return h, nil
}
func (h *clientHandshake) finish(server []byte) (*codec, []byte) {
	if len(server) != 143 || string(server[:6]) != "GPUH\x02\x02" || !bytes.Equal(server[6:14], h.hello[6:14]) || h.ephemeral == nil {
		return nil, nil
	}
	if !hmac.Equal(authenticate(h.psk, "GPUX/2 server hello", h.hello[:], server[:111]), server[111:]) {
		return nil, nil
	}
	peer, err := ecdh.P256().NewPublicKey(server[46:111])
	if err != nil {
		return nil, nil
	}
	secret, err := h.ephemeral.ECDH(peer)
	if err != nil {
		return nil, nil
	}
	h.ephemeral = nil
	defer clear(secret)
	t := sha256.New()
	t.Write(h.hello[:])
	t.Write(server)
	digest := t.Sum(nil)
	var ikm [64]byte
	copy(ikm[:], secret)
	copy(ikm[32:], h.psk)
	defer clear(ikm[:])
	material, err := hkdf.Key(sha256.New, ikm[:], digest, "GPUX/2 session", 36)
	if err != nil {
		return nil, nil
	}
	defer clear(material)
	aead, err := chacha20poly1305.New(material[:32])
	if err != nil {
		return nil, nil
	}
	state := &codec{key: aead, id: be.Uint64(h.hello[6:])}
	copy(state.salt[:], material[32:])
	return state, digest
}
func handshake(ctx context.Context, s net.Conn, token string) (*codec, frame, error) {
	h, e := greeting(token)
	if e != nil {
		return nil, frame{}, e
	}
	defer clear(h.psk)
	var state *codec
	retry := h.hello[:]
	var next time.Time
	var b [2048]byte
	deadline := time.Now().Add(5 * time.Second)
	defer s.SetDeadline(time.Time{})
	for ctx.Err() == nil && time.Now().Before(deadline) {
		if !time.Now().Before(next) {
			s.SetWriteDeadline(deadline)
			n, err := s.Write(retry)
			if err != nil {
				return nil, frame{}, err
			}
			if n != len(retry) {
				return nil, frame{}, io.ErrShortWrite
			}
			next = time.Now().Add(250 * time.Millisecond)
		}
		s.SetReadDeadline(next)
		n, err := s.Read(b[:])
		if err != nil {
			if x, ok := err.(net.Error); ok && x.Timeout() {
				continue
			}
			return nil, frame{}, err
		}
		if state == nil {
			candidate, digest := h.finish(b[:n])
			if candidate == nil {
				continue
			}
			state = candidate
			// Keep exactly the same wire image for retries of sequence 0.
			retry, err = state.encode(frame{kind: finished, body: digest}, 0)
			if err != nil {
				return nil, frame{}, err
			}
			next = time.Time{}
			continue
		}
		if ack, ok := state.decode(b[:n], 1); ok && ack.kind == ackPacket && acknowledged(ack, 0) {
			return state, ack, nil
		}
	}
	return nil, frame{}, errors.New("GPUX/2 handshake timeout")
}
func acknowledged(f frame, seq uint64) bool {
	return seq <= f.base && f.base-seq < 64 && (f.bitmap&(uint64(1)<<(f.base-seq))) != 0
}

// Fixed 4096-entry authenticated sequence window. Entries store seq+1
// so that sequence zero is a valid first packet.
type window struct {
	largest uint64
	slots   [4096]uint64
}

func (w *window) accept(seq uint64) bool {
	if seq > maxSeq || seq+4096 <= w.largest || w.slots[seq%4096] == seq+1 {
		return false
	}
	if seq > w.largest {
		w.largest = seq
	}
	w.slots[seq%4096] = seq + 1
	return true
}
func (w *window) ack() (uint64, uint64) {
	var mask uint64
	for i := uint64(0); i < 64 && i <= w.largest; i++ {
		n := w.largest - i
		if w.slots[n%4096] == n+1 {
			mask |= uint64(1) << i
		}
	}
	return w.largest, mask
}
func openPayload(id uint32, target netip.AddrPort) []byte {
	b := make([]byte, 8, 43)
	be.PutUint32(b, id)
	b[4] = 17
	b[5] = 1
	addr := target.Addr().Unmap()
	if addr.Is6() {
		b[5] = 4
	}
	be.PutUint16(b[6:], target.Port())
	b = append(b, addr.AsSlice()...)
	b = be.AppendUint64(b, micros())
	const profile = "opaque_fps"
	return append(append(b, byte(len(profile))), profile...)
}
func closePayload(id uint32) []byte { return append(be.AppendUint32(nil, id), 0) }
func encodeData(id uint32, payload []byte, ttl time.Duration, limitMs int) []byte {
	b := make([]byte, 13, 13+len(payload))
	be.PutUint32(b, id)
	be.PutUint16(b[5:], uint16(len(payload)))
	b[8] = byte(min(limitMs, 255))
	be.PutUint32(b[9:], uint32(ttl.Microseconds()))
	return append(b, payload...)
}

type datagram struct {
	flow uint32
	data []byte
	ttl  time.Duration
}

func decodeData(payload []byte) ([]datagram, bool) {
	var packets []datagram
	for len(payload) > 0 {
		if len(payload) < 8 || payload[4] != 1 || len(packets) >= 128 {
			return nil, false
		}
		n := int(be.Uint16(payload[5:]))
		id := be.Uint32(payload)
		var ttl time.Duration
		if payload[7] == 0 {
			if len(payload) < 13 {
				return nil, false
			}
			ttl = time.Duration(be.Uint32(payload[9:])) * time.Microsecond
			if ttl <= 0 {
				return nil, false
			}
			payload = payload[13:]
		} else {
			payload = payload[8:]
		}
		if n > len(payload) {
			return nil, false
		}
		packets = append(packets, datagram{flow: id, data: payload[:n], ttl: ttl})
		payload = payload[n:]
	}
	return packets, len(packets) > 0
}
