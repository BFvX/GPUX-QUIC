package stream

import (
	"sync"
	"time"

	quic "github.com/apernet/quic-go"
)

// A path may be retired for new requests while established streams drain.
// Client.mu protects refs and the current path.
type path struct {
	conn *quic.Conn
	refs int
}

// Stream wraps one duplex connection. Close only sends FIN. Release must be
// called after both directions have finished, including failure paths.
type Stream struct {
	*quic.Stream
	owner     *Client
	path      *path
	initialRX uint64
	once      sync.Once
}

func (c *Client) release(q *path) {
	c.mu.Lock()
	q.refs--
	drained := q.refs == 0 && c.q != q
	c.mu.Unlock()
	if drained {
		_ = q.conn.CloseWithError(0, "retired")
	}
}

func (s *Stream) Release() { s.once.Do(func() { s.owner.release(s.path) }) }

// Only judge the outer transport while a request is waiting for the relay.
// QUIC ACKs count as progress even if the destination's TCP dial is slow.
// Never transparently retry a stream that may already contain user data.
func (s *Stream) AwaitStatus() error {
	finished := make(chan struct{})
	timeout := time.AfterFunc(3*time.Second, func() {
		defer close(finished)
		c, q := s.owner, s.path
		c.mu.Lock()
		silent := q.conn.ConnectionStats().PacketsReceived == s.initialRX
		if silent && c.q == q {
			c.q = nil
		}
		c.mu.Unlock()
		if silent {
			s.CancelRead(1)
		}
	})
	err := ReadStatus(s.Stream)
	if !timeout.Stop() {
		<-finished
	}
	return err
}
