package gpux

import (
	"github.com/xtls/xray-core/app/stats"
	"io"
)

// Count only the bytes belonging to this TCP link. A shared QUIC connection
// isn't a single stream, so wrapping its socket would double-count traffic.
type countedStream struct {
	io.ReadWriter
	down, up stats.Counter
}

func (s *countedStream) Read(p []byte) (int, error) {
	n, e := s.ReadWriter.Read(p)
	if s.down != nil {
		s.down.Add(int64(n))
	}
	return n, e
}
func (s *countedStream) Write(p []byte) (int, error) {
	n, e := s.ReadWriter.Write(p)
	if s.up != nil {
		s.up.Add(int64(n))
	}
	return n, e
}
