package stream

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFrameAndKeys(t *testing.T) {
	for _, s := range []string{"", strings.Repeat("a", 65), strings.Repeat("0", 64), strings.Repeat("!", 64), strings.Repeat("0", 10000)} {
		if _, err := ParseKey(s); err == nil {
			t.Fatal("accepted invalid key")
		}
	}
	for _, s := range []string{"host:23", "", "a\nb", "127.0.0.1%a", "☃", strings.Repeat("a", 64) + ".com", "x..io"} {
		if ValidHost(s) {
			t.Errorf("invalid host accepted: %q", s)
		}
	}
	key, _ := ParseKey(strings.Repeat("ab", 32))
	var b bytes.Buffer
	r := request{opConnect, "example.com", 443}
	if err := writeRequest(&b, key, r); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < b.Len(); i++ {
		if _, err := readRequest(bytes.NewReader(b.Bytes()[:i]), key); err == nil {
			t.Errorf("partial request accepted: %d", i)
		}
	}
	got, err := readRequest(&b, key)
	if err != nil || got != r {
		t.Fatalf("invalid frame conversion: %v", err)
	}
}
func TestPublicDestination(t *testing.T) {
	for _, h := range []string{"127.0.0.1", "0.0.0.0", "100.64.0.1", "198.18.5.4", "169.254.169.254", "10.0.0.1", "192.168.1.2", "::", "::1", "::ffff:127.0.0.1", "fe80::1", "fc00::1", "64:ff9b::7f00:1", "2001:db8::1", "192.0.2.1"} {
		if Public(netip.MustParseAddr(h)) {
			t.Errorf("special address accepted: %s", h)
		}
	}
}
func testCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "gpux.test"}, DNSNames: []string{"gpux.test"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, x, x, &pk.PublicKey, pk)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: pk, Leaf: cert}, pool
}

func TestMultiplexAndHalfClose(t *testing.T) {
	cert, ca := testCertificate(t)
	key, _ := ParseKey(strings.Repeat("7a", 32))
	l, e := Listen("127.0.0.1:0", cert)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	server, e := NewServer(key)
	if e != nil {
		t.Fatal(e)
	}
	// The loopback target is only reachable through this test dialer.
	echo, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer echo.Close()
	go func() {
		for {
			c, e := echo.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); data, _ := io.ReadAll(c); _, _ = c.Write(data) }()
		}
	}()
	server.connectTCP = func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
		if ap.String() != "1.1.1.1:443" {
			t.Errorf("unexpected destination")
			return nil, net.ErrClosed
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp4", echo.Addr().String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- server.Serve(ctx, l) }()
	client := func(key Key, host string) *Client {
		c, e := NewClient(ctx, host, key, func(ctx context.Context) (net.PacketConn, net.Addr, error) {
			c, e := net.ListenPacket("udp4", "127.0.0.1:0")
			return c, l.Addr(), e
		})
		if e != nil {
			t.Fatal(e)
		}
		c.tls.RootCAs = ca
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	c := client(key, "gpux.test")
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, e := c.Open(ctx, "1.1.1.1", 443)
			if e != nil {
				t.Error(e)
				return
			}
			defer s.Release()
			b := bytes.Repeat([]byte{byte(i), 0xfe}, 32768+i)
			if _, e = s.Write(b); e != nil {
				t.Error(e)
				return
			}
			if e = s.Close(); e != nil {
				t.Error(e)
				return
			}
			if e = s.AwaitStatus(); e != nil {
				t.Error(e)
				return
			}
			ret, e := io.ReadAll(s)
			if e != nil || !bytes.Equal(ret, b) {
				t.Errorf("echo %d failed: %v bytes=%d", i, e, len(ret))
			}
		}()
	}
	wg.Wait()
	if server.Stats.Connections.Load() != 1 || server.Stats.Opened.Load() != 32 {
		t.Fatal("expected one connection, 32 streams")
	}
	if a, e := c.Resolve(ctx, "1.1.1.1"); e != nil || a.String() != "1.1.1.1" {
		t.Fatal("resolve failed", e)
	}
	if _, e := c.Resolve(ctx, "127.0.0.1"); e == nil {
		t.Fatal("allowed private resolution")
	}
	s, e := c.Open(ctx, "192.168.1.1", 80)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Release()
	if e = s.AwaitStatus(); e == nil {
		t.Fatal("allowed private target")
	}
	_ = s.Close()
	bad := key
	bad[1] ^= 1
	if _, e := client(bad, "gpux.test").Resolve(ctx, "1.1.1.1"); e == nil {
		t.Fatal("accepted wrong credentials")
	}
	if _, e := client(key, "invalid.test").Resolve(ctx, "1.1.1.1"); e == nil {
		t.Fatal("accepted wrong certificate name")
	}
	if e := c.Close(); e != nil {
		t.Fatal(e)
	}
	cancel()
	select {
	case e := <-result:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server teardown hung")
	}
}
