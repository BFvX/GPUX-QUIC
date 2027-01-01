package stream

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/apernet/quic-go"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
)

var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2001::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2001:2::/48"), netip.MustParsePrefix("3fff::/20"),
}

func Public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.Zone() != "" {
		return false
	}
	if a.Is6() && a.As16()[0]>>5 != 1 {
		return false
	}
	for _, p := range reserved {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

type Counters struct {
	Connections, Opened, Lookup, Rejected, Failed, Up, Down, InUse atomic.Uint64
}
type Server struct {
	key                  Key
	own                  map[netip.Addr]struct{}
	connections, streams chan struct{}
	Stats                Counters
	// Overridden only by in-package tests to exercise the relay on loopback.
	connectTCP func(context.Context, netip.AddrPort) (net.Conn, error)
}

func NewServer(key Key) (*Server, error) {
	if key == (Key{}) {
		return nil, errors.New("missing credential")
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	s := &Server{key: key, own: make(map[netip.Addr]struct{}), connections: make(chan struct{}, 96), streams: make(chan struct{}, 384)}
	for _, a := range addrs {
		if p, e := netip.ParsePrefix(a.String()); e == nil {
			s.own[p.Addr().Unmap()] = struct{}{}
		}
	}
	s.connectTCP = func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
		d := net.Dialer{Timeout: 6 * time.Second, KeepAlive: 45 * time.Second}
		return d.DialContext(ctx, "tcp", ap.String())
	}
	return s, nil
}
func (s *Server) targets(ctx context.Context, host string) ([]netip.Addr, error) {
	var ips []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{a}
	} else {
		var e error
		ips, e = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if e != nil {
			return nil, e
		}
	}
	var v4, v6 []netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		if _, own := s.own[ip]; own || !Public(ip) {
			continue
		}
		if ip.Is4() {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	return append(v4, v6...), nil
}
func (s *Server) Serve(ctx context.Context, listener *quic.Listener) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := listener.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case s.connections <- struct{}{}:
		default:
			_ = c.CloseWithError(2, "busy")
			continue
		}
		s.Stats.Connections.Add(1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-s.connections }()
			s.handleConnection(ctx, c)
		}()
	}
}
func Listen(addr string, cert tls.Certificate) (*quic.Listener, error) {
	return quic.ListenAddr(addr, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{ALPN}},
		&quic.Config{HandshakeIdleTimeout: 5 * time.Second, MaxIdleTimeout: 65 * time.Second,
			MaxIncomingStreams: 128, MaxIncomingUniStreams: -1, Allow0RTT: false,
			InitialStreamReceiveWindow: 256 << 10, MaxStreamReceiveWindow: 4 << 20, MaxConnectionReceiveWindow: 12 << 20})
}
func (s *Server) handleConnection(ctx context.Context, c *quic.Conn) {
	congestion.UseBBR(c, bbr.ProfileStandard)
	stop := context.AfterFunc(ctx, func() { _ = c.CloseWithError(0, "stopping") })
	defer stop()
	defer c.CloseWithError(0, "closed")
	timer := time.AfterFunc(10*time.Second, func() { _ = c.CloseWithError(3, "timeout") })
	defer timer.Stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		st, err := c.AcceptStream(ctx)
		if err != nil {
			return
		}
		select {
		case s.streams <- struct{}{}:
		default:
			abort(st)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-s.streams }()
			_ = st.SetReadDeadline(time.Now().Add(6 * time.Second))
			req, err := readRequest(st, s.key)
			if err != nil {
				s.Stats.Rejected.Add(1)
				if errors.Is(err, errAuth) {
					_ = c.CloseWithError(4, "unauthorized")
				} else {
					abort(st)
				}
				return
			}
			timer.Stop()
			_ = st.SetReadDeadline(time.Time{})
			_ = st.SetWriteDeadline(time.Now().Add(12 * time.Second))
			s.handle(c.Context(), st, req)
		}()
	}
}
func respond(st *quic.Stream, code byte) {
	_, _ = st.Write([]byte{code})
	_ = st.Close()
	st.CancelRead(0)
}
func (s *Server) handle(ctx context.Context, st *quic.Stream, r request) {
	tc, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	targets, err := s.targets(tc, r.host)
	if err != nil {
		s.Stats.Failed.Add(1)
		respond(st, statusDial)
		return
	}
	if len(targets) == 0 {
		s.Stats.Rejected.Add(1)
		respond(st, statusReject)
		return
	}
	if r.op == opResolve {
		s.Stats.Lookup.Add(1)
		b := targets[0].As16()
		_, _ = st.Write(append([]byte{statusOK}, b[:]...))
		_ = st.Close()
		st.CancelRead(0)
		return
	}
	var conn net.Conn
	for i, ip := range targets {
		if i >= 4 || tc.Err() != nil {
			break
		}
		conn, err = s.connectTCP(tc, netip.AddrPortFrom(ip, r.port))
		if err == nil {
			break
		}
	}
	cancel()
	if conn == nil || err != nil {
		s.Stats.Failed.Add(1)
		respond(st, statusDial)
		return
	}
	defer conn.Close()
	s.Stats.Opened.Add(1)
	s.Stats.InUse.Add(1)
	defer s.Stats.InUse.Add(^uint64(0))
	if _, err = st.Write([]byte{statusOK}); err != nil {
		abort(st)
		return
	}
	_ = st.SetDeadline(time.Time{})
	transfer(ctx, st, conn, &s.Stats)
}

type activityWriter struct {
	dst   io.Writer
	count *atomic.Uint64
	idle  *time.Timer
}

func (a activityWriter) Write(p []byte) (int, error) {
	n, e := a.dst.Write(p)
	a.count.Add(uint64(n))
	a.idle.Reset(5 * time.Minute)
	return n, e
}
func transfer(ctx context.Context, st *quic.Stream, tcp net.Conn, stats *Counters) {
	var once sync.Once
	interrupt := func() { once.Do(func() { _ = tcp.Close(); abort(st) }) }
	stop := context.AfterFunc(ctx, interrupt)
	defer stop()
	idle := time.AfterFunc(5*time.Minute, interrupt)
	defer idle.Stop()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		_, e := io.Copy(activityWriter{tcp, &stats.Up, idle}, st)
		if e != nil {
			interrupt()
			return
		}
		if w, ok := tcp.(interface{ CloseWrite() error }); ok {
			_ = w.CloseWrite()
		}
	}()
	_, err := io.Copy(activityWriter{st, &stats.Down, idle}, tcp)
	if err != nil {
		interrupt()
	} else {
		_ = st.Close()
		_ = st.SetReadDeadline(time.Now().Add(60 * time.Second))
	}
	<-finished
}
