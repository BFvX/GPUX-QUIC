// Command gpux-server is the TCP/QUIC companion to the original GPUX/2 UDP daemon.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"github.com/xtls/xray-core/proxy/gpux/stream"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func run() error {
	listen := flag.String("listen", "127.0.0.1:24807", "QUIC UDP endpoint")
	certPath := flag.String("cert", "", "PEM certificate chain")
	keyPath := flag.String("key", "", "PEM private key")
	file := flag.String("credential", "", "file containing one 64-hex QUIC credential")
	name := flag.String("name", "", "expected DNS name")
	flag.Parse()
	if *file == "" || *name == "" {
		return errors.New("credential file and TLS name are required")
	}
	b, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	key, err := stream.ParseKey(strings.TrimSpace(string(b)))
	clear(b)
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(*certPath, *keyPath)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return err
	}
	if err = leaf.VerifyHostname(*name); err != nil {
		return err
	}
	if time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return errors.New("certificate outside validity window")
	}
	service, err := stream.NewServer(key)
	if err != nil {
		return err
	}
	l, err := stream.Listen(*listen, cert)
	if err != nil {
		return err
	}
	defer l.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	log.Printf("GPUX stream/1 listening on %s, TLS 1.3, BBR standard, certificate expires %s", l.Addr(), leaf.NotAfter.UTC().Format(time.RFC3339))
	report := func() {
		st := &service.Stats
		log.Printf("METRICS quic=%d tcp=%d dns=%d active=%d rejected=%d failures=%d up=%d down=%d", st.Connections.Load(), st.Opened.Load(), st.Lookup.Load(), st.InUse.Load(), st.Rejected.Load(), st.Failed.Load(), st.Up.Load(), st.Down.Load())
	}
	defer report()
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				report()
			}
		}
	}()
	return service.Serve(ctx, l)
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
