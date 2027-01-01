// Package stream maps each application TCP socket to one authenticated,
// bidirectional QUIC stream. GPUX/2 datagrams use their original transport.
package stream

import (
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"strings"
)

const ALPN = "gpux-stream/1"
const (
	opConnect    byte = 1
	opResolve    byte = 2
	statusOK     byte = 0
	statusReject byte = 1
	statusDial   byte = 2
	headerSize        = 36
)

type Key [32]byte

func ParseKey(s string) (Key, error) {
	var k Key
	if len(s) != 64 {
		return k, errors.New("invalid GPUX stream credential length")
	}
	n, err := hex.Decode(k[:], []byte(s))
	if err != nil || len(s) != 64 || n != len(k) || k == (Key{}) {
		return Key{}, errors.New("invalid GPUX stream credential")
	}
	return k, nil
}

func ValidHost(host string) bool {
	if len(host) == 0 || len(host) > 253 || strings.ContainsAny(host, "%\x00") {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == ""
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '-') {
				return false
			}
		}
	}
	return true
}

type request struct {
	op   byte
	host string
	port uint16
}

func (r request) valid() bool {
	return ValidHost(r.host) && ((r.op == opConnect && r.port != 0) || (r.op == opResolve && r.port == 0))
}

var errAuth = errors.New("GPUX stream authentication failed")
var errFrame = errors.New("invalid GPUX stream request")

func writeRequest(w io.Writer, k Key, r request) error {
	if !r.valid() {
		return errFrame
	}
	b := make([]byte, headerSize+len(r.host))
	defer clear(b)
	copy(b, k[:])
	b[32] = r.op
	b[33] = byte(len(r.host))
	binary.BigEndian.PutUint16(b[34:36], r.port)
	copy(b[headerSize:], r.host)
	n, err := w.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}
func readRequest(rd io.Reader, k Key) (request, error) {
	var header [headerSize]byte
	defer clear(header[:])
	if _, err := io.ReadFull(rd, header[:]); err != nil {
		return request{}, err
	}
	if subtle.ConstantTimeCompare(header[:32], k[:]) != 1 {
		return request{}, errAuth
	}
	host := make([]byte, header[33])
	if _, err := io.ReadFull(rd, host); err != nil {
		return request{}, err
	}
	r := request{header[32], string(host), binary.BigEndian.Uint16(header[34:36])}
	if !r.valid() {
		return request{}, errFrame
	}
	return r, nil
}
func ReadStatus(rd io.Reader) error {
	var b [1]byte
	if _, err := io.ReadFull(rd, b[:]); err != nil {
		return err
	}
	switch b[0] {
	case statusOK:
		return nil
	case statusReject:
		return errors.New("GPUX relay rejected destination")
	case statusDial:
		return errors.New("GPUX relay could not reach destination")
	default:
		return errors.New("unknown GPUX stream status")
	}
}
