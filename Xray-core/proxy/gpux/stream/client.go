package stream

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	quic "github.com/apernet/quic-go"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
)

// PacketDial is provided by Xray, so interface selection and platform
// socket controllers are applied to the outer UDP socket.
type PacketDial func(context.Context) (net.PacketConn, net.Addr, error)

type Client struct {
	mu      sync.Mutex
	dial    PacketDial
	tls     *tls.Config
	key     Key
	q       *path
	dialing chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
}

func NewClient(parent context.Context, name string, key Key, dial PacketDial) (*Client, error) {
	if !ValidHost(name) || key == (Key{}) || dial == nil {
		return nil, errors.New("invalid GPUX stream settings")
	}
	ctx, cancel := context.WithCancel(parent)
	c := &Client{ctx: ctx, cancel: cancel, key: key, dial: dial, tls: &tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: name, NextProtos: []string{ALPN},
	}}
	context.AfterFunc(ctx, func() { _ = c.Close() })
	return c, nil
}

func (c *Client) Close() error {
	c.cancel()
	c.mu.Lock()
	q := c.q
	c.q = nil
	c.mu.Unlock()
	if q != nil {
		return q.conn.CloseWithError(0, "closed")
	}
	return nil
}

func (c *Client) connect(ctx context.Context) (*quic.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	pc, remote, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	q, err := quic.Dial(ctx, pc, remote, c.tls, &quic.Config{
		HandshakeIdleTimeout: 6 * time.Second, MaxIdleTimeout: 60 * time.Second,
		KeepAlivePeriod: 20 * time.Second, MaxIncomingStreams: -1, MaxIncomingUniStreams: -1,
	})
	if err != nil {
		pc.Close()
		return nil, err
	}
	congestion.UseBBR(q, bbr.ProfileStandard)
	stopClose := context.AfterFunc(c.ctx, func() { _ = q.CloseWithError(0, "closed") })
	context.AfterFunc(q.Context(), func() { stopClose(); pc.Close() })
	return q, nil
}

func (c *Client) connection(ctx context.Context) (*path, error) {
	for {
		c.mu.Lock()
		if c.ctx.Err() != nil {
			c.mu.Unlock()
			return nil, net.ErrClosed
		}
		if c.q != nil && c.q.conn.Context().Err() == nil {
			q := c.q
			q.refs++
			c.mu.Unlock()
			return q, nil
		}
		if ready := c.dialing; ready != nil {
			c.mu.Unlock()
			select {
			case <-ready:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-c.ctx.Done():
				return nil, net.ErrClosed
			}
		}
		ready := make(chan struct{})
		c.dialing = ready
		c.mu.Unlock()
		conn, err := c.connect(ctx)
		var q *path
		c.mu.Lock()
		if err == nil {
			if c.ctx.Err() != nil {
				_ = conn.CloseWithError(0, "closed")
				err = net.ErrClosed
			} else {
				q = &path{conn: conn, refs: 1}
				c.q = q
			}
		}
		c.dialing = nil
		close(ready)
		c.mu.Unlock()
		return q, err
	}
}

func abort(s *quic.Stream) { s.CancelRead(1); s.CancelWrite(1) }

func (c *Client) open(ctx context.Context, r request) (*Stream, error) {
	if !r.valid() {
		return nil, errFrame
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	for attempt := 0; attempt < 2; attempt++ {
		q, err := c.connection(ctx)
		if err != nil {
			return nil, err
		}
		s, err := q.conn.OpenStreamSync(ctx)
		if err != nil {
			c.release(q)
			if q.conn.Context().Err() != nil && ctx.Err() == nil {
				continue
			}
			return nil, err
		}
		rx := q.conn.ConnectionStats().PacketsReceived
		_ = s.SetWriteDeadline(time.Now().Add(6 * time.Second))
		if err = writeRequest(s, c.key, r); err != nil {
			abort(s)
			c.release(q)
			return nil, err
		}
		_ = s.SetWriteDeadline(time.Time{})
		_ = s.SetReadDeadline(time.Now().Add(13 * time.Second))
		return &Stream{Stream: s, owner: c, path: q, initialRX: rx}, nil
	}
	return nil, net.ErrClosed
}

// Open sends the target immediately. Upload can start before ReadStatus,
// avoiding another round trip for the first TLS ClientHello or HTTP request.
func (c *Client) Open(ctx context.Context, host string, port uint16) (*Stream, error) {
	return c.open(ctx, request{opConnect, host, port})
}

// Resolve returns a public IP selected at the relay, used only where GPUX/2
// needs an IP destination but Xray provided a domain.
func (c *Client) Resolve(ctx context.Context, host string) (netip.Addr, error) {
	s, err := c.open(ctx, request{opResolve, host, 0})
	if err != nil {
		return netip.Addr{}, err
	}
	defer s.Release()
	stop := context.AfterFunc(ctx, func() { abort(s.Stream) })
	defer stop()
	_ = s.Close()
	defer s.CancelRead(0)
	if err = s.AwaitStatus(); err != nil {
		return netip.Addr{}, err
	}
	var raw [16]byte
	if _, err = io.ReadFull(s, raw[:]); err != nil {
		return netip.Addr{}, err
	}
	ip := netip.AddrFrom16(raw).Unmap()
	if !Public(ip) {
		return netip.Addr{}, errors.New("invalid GPUX DNS answer")
	}
	return ip, nil
}
