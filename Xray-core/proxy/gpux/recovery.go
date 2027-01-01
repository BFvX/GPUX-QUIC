package gpux

import (
	"context"
	"errors"
	"time"
)

// Recovery is request-driven. Keepalives and idle sockets do not count as
// failed application traffic, and one missing response is not an outage.
const udpSilence = 2500 * time.Millisecond

var errUDPPathLost = errors.New("GPUX datagram path stopped acknowledging traffic")

type udpProgress struct {
	first, last time.Time
	count       int
}

func (p *udpProgress) sent(now time.Time) {
	if p.count == 0 || now.Sub(p.last) >= udpSilence {
		p.first = now
		p.count = 0
	}
	p.count++
	p.last = now
}

func (p udpProgress) lost(now time.Time) bool {
	return p.count >= 4 && now.Sub(p.first) >= udpSilence
}

// Keep the application's links and queue stable across socket changes. Each
// fresh session performs a new authenticated handshake, uses new flow IDs and
// owns an independent replay window. Never resend data from an old session.
func (u *udpRun) supervise(ctx context.Context, cfg settings, dial dialer, s *session) {
	defer close(u.done)
	for {
		if err := s.run(ctx); err == nil || ctx.Err() != nil {
			return
		}
		// Wait for fresh data. Neither a failed connection nor a dormant
		// outbound should cause background dial loops or unlimited buffering.
		backoff := 250 * time.Millisecond
		for {
			var req request
			select {
			case <-ctx.Done():
				return
			case req = <-u.up:
			}
			if req.closing {
				continue
			}
			if time.Since(req.at) >= time.Duration(cfg.Deadline)*time.Millisecond {
				u.stats.txExpired.Add(1)
				continue
			}
			next, err := connect(ctx, cfg, dial, u.stats)
			if err == nil {
				next.up = u.up
				// Opening the flow primes the next packet even when the
				// handshake consumed the first packet's send deadline.
				if err = next.handleRequest(req); err == nil {
					s = next
					break
				}
				next.conn.Close()
			}
			u.stats.localDrops.Add(1)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				backoff = min(backoff*2, 2*time.Second)
			}
		}
	}
}
