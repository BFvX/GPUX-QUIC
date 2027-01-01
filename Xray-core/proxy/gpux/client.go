// Package gpux combines GPUX/2 UDP, including adaptive parity, with TLS-verified
// QUIC streams for TCP. The two sockets and credentials are independent.
package gpux

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	xsession "github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy/gpux/stream"
	"github.com/xtls/xray-core/transport/internet"
)

type udpRun struct {
	up    chan request
	stats *counters
	done  chan struct{}
}
type Client struct {
	ctx      context.Context
	cancel   context.CancelFunc
	parent   *proxyman.Handler
	policy   *policy.Instance
	cfg      settings
	tcp      *stream.Client
	mu       sync.Mutex
	active   *udpRun
	creating chan struct{}
}

func Validate(c *ClientConfig) error {
	if c == nil || c.Port == 0 || c.Port > 65535 || c.UdpPort == 0 || c.UdpPort > 65535 || c.UdpPort == c.Port {
		return errors.New("GPUX requires distinct QUIC and UDP ports")
	}
	ip, e := netip.ParseAddr(c.Address)
	if e != nil || ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" {
		return errors.New("GPUX endpoint must be an IPv4 or IPv6 literal")
	}
	if !stream.ValidHost(c.ServerName) {
		return errors.New("GPUX requires a valid certificate name")
	}
	if c.Mtu != 0 && (c.Mtu < 1000 || c.Mtu > 1450) {
		return errors.New("GPUX MTU out of range")
	}
	a, e := stream.ParseKey(c.Password)
	if e != nil {
		return e
	}
	b, e := stream.ParseKey(c.UdpKey)
	if e != nil || a == b {
		return errors.New("GPUX requires a separate 32-byte UDP key")
	}
	return nil
}

func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	if err := Validate(config); err != nil {
		return nil, err
	}
	parent := proxyman.FromContext(ctx)
	if parent == nil {
		return nil, errors.New("GPUX needs an outbound handler")
	}
	cfg := settings{Version: 2, Host: config.Address, Port: int(config.UdpPort), Token: config.UdpKey, MTU: int(config.Mtu)}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	c := &Client{ctx: ctx, cancel: cancel, parent: parent, policy: runtime.MustFromContext(ctx).Policy, cfg: cfg}
	key, _ := stream.ParseKey(config.Password)
	ap := netip.AddrPortFrom(netip.MustParseAddr(cfg.Host), uint16(config.Port))
	pool, err := stream.NewClient(ctx, config.ServerName, key, func(t context.Context) (net.PacketConn, net.Addr, error) {
		d, e := c.dial(t, "udp", ap)
		if e != nil {
			return nil, nil, e
		}
		if pkt, ok := d.(*xnet.PacketConnWrapper); ok {
			return pkt.PacketConn, pkt.Dest, nil
		}
		if pc, ok := d.(net.PacketConn); ok {
			return pc, d.RemoteAddr(), nil
		}
		d.Close()
		return nil, nil, errors.New("GPUX requires native UDP packet sockets")
	})
	if err != nil {
		cancel()
		return nil, err
	}
	c.tcp = pool
	return c, nil
}
func (c *Client) Name() string { return "gpux" }

// Only called when this outbound becomes the default at core startup.
// The first real UDP flow can share the in-flight authenticated handshake.
func (c *Client) WarmupDefault() {
	go func() { _, _ = c.getUDP(c.ctx) }()
}

func (c *Client) Close() error {
	c.cancel()
	c.mu.Lock()
	u := c.active
	c.mu.Unlock()
	if u != nil {
		select {
		case <-u.done:
		case <-time.After(2 * time.Second):
			// Both the receive loop and any pending handshake are bound
			// to c.ctx. Socket operations also carry a bounded deadline.
		}
	}
	return c.tcp.Close()
}
func (c *Client) dial(ctx context.Context, _ string, ap netip.AddrPort) (net.Conn, error) {
	dst := xnet.UDPDestination(xnet.IPAddress(ap.Addr().AsSlice()), xnet.Port(ap.Port()))
	conn, err := internet.DialSystem(c.parent.NewDialContext(ctx, c, dst), dst, c.parent.StreamSettings.SocketSettings)
	if err == nil && int(ap.Port()) == c.cfg.Port {
		return c.parent.WrapStatConn(conn), nil
	}
	return conn, err
}
func (c *Client) Process(ctx context.Context, link *buf.Link) error {
	ob := xsession.OutboundFromContext(ctx)
	if ob == nil || !ob.Target.IsValid() {
		return errors.New("missing GPUX destination")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	switch ob.Target.Network {
	case xnet.Network_TCP:
		return c.processTCP(ctx, link, ob.Target)
	case xnet.Network_UDP:
		return c.processUDP(ctx, link, ob.Target)
	default:
		return errors.New("unsupported GPUX network")
	}
}
func (c *Client) processTCP(ctx context.Context, link *buf.Link, target xnet.Destination) error {
	host := target.Address.String()
	if target.Address.Family().IsIP() {
		host = target.Address.IP().String()
	}
	q, err := c.tcp.Open(ctx, host, uint16(target.Port))
	if err != nil {
		return err
	}
	defer q.Release()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	p := c.policy.ForLevel(0).Timeouts
	body := &countedStream{ReadWriter: q, down: c.parent.DownlinkCounter, up: c.parent.UplinkCounter}
	timer := signal.CancelAfterInactivity(ctx, cancel, p.ConnectionIdle)
	defer q.CancelRead(0)
	write := func() error {
		defer timer.SetTimeout(p.DownlinkOnly)
		if err := buf.Copy(link.Reader, buf.NewWriter(body), buf.UpdateActivity(timer)); err != nil {
			return err
		}
		return q.Close()
	}
	read := func() error {
		defer timer.SetTimeout(p.UplinkOnly)
		if err := q.AwaitStatus(); err != nil {
			return err
		}
		_ = q.SetReadDeadline(time.Time{})
		return buf.Copy(buf.NewReader(body), link.Writer, buf.UpdateActivity(timer))
	}
	err = task.Run(ctx, write, task.OnSuccess(read, task.Close(link.Writer)))
	if err != nil {
		q.CancelWrite(1)
	}
	return err
}

// One UDP worker per outbound; per-target pipes retain each packet's reply
// address. A single expired flow does not take down unrelated game flows.
func (c *Client) getUDP(ctx context.Context) (*udpRun, error) {
	for {
		c.mu.Lock()
		if c.ctx.Err() != nil {
			c.mu.Unlock()
			return nil, net.ErrClosed
		}
		if u := c.active; u != nil {
			select {
			case <-u.done:
				c.active = nil
			default:
				c.mu.Unlock()
				return u, nil
			}
		}
		if ch := c.creating; ch != nil {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-ch:
				continue
			}
		}
		ready := make(chan struct{})
		c.creating = ready
		c.mu.Unlock()
		s, err := connectAtStartup(ctx, c.cfg, c.dial, new(counters))
		c.mu.Lock()
		var u *udpRun
		if err == nil {
			if c.ctx.Err() != nil {
				s.conn.Close()
				err = net.ErrClosed
			} else {
				u = &udpRun{up: s.up, stats: s.stats, done: make(chan struct{})}
				c.active = u
				go u.supervise(c.ctx, c.cfg, c.dial, s)
			}
		}
		close(ready)
		c.creating = nil
		c.mu.Unlock()
		return u, err
	}
}

type reply struct {
	target xnet.Destination
	data   []byte
}

func (c *Client) processUDP(ctx context.Context, link *buf.Link, target xnet.Destination) error {
	u, err := c.getUDP(ctx)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := signal.CancelAfterInactivity(ctx, cancel, 90*time.Second)
	down := make(chan reply, 128)
	upload := func() error {
		pipes := make(map[xnet.Destination]*udpPipe)
		defer func() {
			for _, p := range pipes {
				select {
				case u.up <- request{client: p, closing: true}:
				default:
				}
			}
		}()
		send := func(b *buf.Buffer) error {
			defer b.Release()
			// One oversize datagram must not destroy the application's
			// entire SOCKS UDP association or cancel other active flows.
			if b.Len() > int32(c.cfg.maxPayload()) {
				u.stats.oversized.Add(1)
				return nil
			}
			dest := target
			if b.UDP != nil {
				dest = *b.UDP
			}
			if !dest.IsValid() || dest.Port == 0 {
				return errors.New("missing GPUX UDP target")
			}
			p := pipes[dest]
			if p == nil {
				if len(pipes) >= 64 {
					return errors.New("too many GPUX targets on one link")
				}
				var ip netip.Addr
				if dest.Address.Family().IsDomain() {
					var e error
					ip, e = c.tcp.Resolve(ctx, dest.Address.Domain())
					if e != nil {
						return e
					}
				} else {
					var ok bool
					ip, ok = netip.AddrFromSlice(dest.Address.IP())
					if !ok {
						return errors.New("invalid UDP address")
					}
				}
				addr := netip.AddrPortFrom(ip.Unmap(), uint16(dest.Port))
				p = &udpPipe{target: addr, deliver: func(data []byte) bool {
					select {
					case down <- reply{dest, data}:
						return true
					default:
						return false
					}
				}}
				pipes[dest] = p
			}
			msg := request{client: p, data: bytes.Clone(b.Bytes()), at: time.Now()}
			select {
			case u.up <- msg:
				timer.Update()
				return nil
			case <-ctx.Done():
				return ctx.Err()
			case <-u.done:
				return io.ErrClosedPipe
			}
		}
		for {
			mb, err := link.Reader.ReadMultiBuffer()
			for len(mb) > 0 {
				rest, b := buf.SplitFirst(mb)
				mb = rest
				if e := send(b); e != nil {
					buf.ReleaseMulti(mb)
					return e
				}
			}
			if err != nil {
				return err
			}
		}
	}
	download := func() error {
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-u.done:
				return io.ErrClosedPipe
			case r := <-down:
				b := buf.New()
				b.UDP = &r.target
				if _, e := b.Write(r.data); e != nil {
					b.Release()
					return e
				}
				timer.Update()
				if e := link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); e != nil {
					return e
				}
			}
		}
	}
	return task.Run(ctx, upload, download)
}
