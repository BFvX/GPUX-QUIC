package gpux

import (
	"context"
	"errors"
	"os"
	"time"
)

// A start-only race. Never send application data on a losing socket.
// Reconnection in recovery.go deliberately retains its existing backoff and one dial.
func connectAtStartup(ctx context.Context, cfg settings, dial dialer, stats *counters) (*session, error) {
	if os.Getenv("GPUX_UDP_CANDIDATES") == "1" {
		return connect(ctx, cfg, dial, stats)
	}
	return firstAuthenticated(ctx, func(i int) (*session, error) {
		attempt := ctx
		if i > 0 {
			// A single-session service can opt out with GPUX_UDP_CANDIDATES=1.
			// Bound extra attempts independently, retaining the main timeout.
			var cancel context.CancelFunc
			attempt, cancel = context.WithTimeout(ctx, time.Second)
			defer cancel()
		}
		return connect(attempt, cfg, dial, stats)
	}, func(unused *session) {
		_, _ = unused.transmit(frame{kind: disconnect})
		unused.conn.Close()
	})
}

type attemptResult struct {
	s   *session
	err error
}

// An unbuffered handoff avoids orphaning a successful dial on cancellation.
// Each dial keeps the standard GPUX/2 handshake, independent socket and keys.
func firstAuthenticated(ctx context.Context, open func(int) (*session, error), discard func(*session)) (*session, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	results := make(chan attemptResult)
	done := make(chan struct{})
	defer close(done)
	for i := range 3 {
		go func() {
			s, e := open(i)
			select {
			case results <- attemptResult{s, e}:
			case <-done:
				if s != nil {
					discard(s)
				}
			}
		}()
	}
	var last error
	for range 3 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case r := <-results:
			if ctx.Err() != nil {
				if r.s != nil {
					discard(r.s)
				}
				return nil, ctx.Err()
			}
			if r.err == nil && r.s != nil {
				return r.s, nil
			}
			if r.s != nil {
				discard(r.s)
			}
			if r.err != nil {
				last = r.err
			}
		}
	}
	if last == nil {
		last = errors.New("no authenticated GPUX datagram connection")
	}
	return nil, last
}
