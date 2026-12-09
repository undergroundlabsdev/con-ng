// SPDX-License-Identifier: GPL-2.0-only

package tlsprofile

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"
)

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// handshake runs a TLS 1.3 handshake over net.Pipe and returns the suites the
// client offered (as the server saw them) and the suite agreed.
func handshake(t *testing.T, suites []uint16) (offered []uint16, agreed uint16) {
	offered, agreed, err := handshakeSep(t, suites, suites)
	if err != nil {
		t.Fatal(err)
	}
	return offered, agreed
}

// handshakeSep is handshake with separate CipherSuites for client and server;
// it returns the handshake error instead of failing.
func handshakeSep(t *testing.T, client, server []uint16) (offered []uint16, agreed uint16, err error) {
	t.Helper()
	cert := testCert(t)
	cc, sc := net.Pipe()
	defer cc.Close()
	defer sc.Close()
	srvCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		CipherSuites: server,
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			offered = slices.Clone(h.CipherSuites)
			return nil, nil
		},
	}
	cliCfg := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "test",
		MinVersion:         tls.VersionTLS13,
		CipherSuites:       client,
	}
	srv := tls.Server(sc, srvCfg)
	cli := tls.Client(cc, cliCfg)
	errc := make(chan error, 1)
	go func() { errc <- srv.Handshake() }()
	cerr := cli.Handshake()
	if cerr != nil {
		cc.Close() // let the server side finish
	}
	serr := <-errc
	if cerr != nil || serr != nil {
		return offered, 0, errors.Join(cerr, serr)
	}
	return offered, cli.ConnectionState().CipherSuite, nil
}

func TestPatchOffersAndAcceptsOnlyListed(t *testing.T) {
	offered, agreed := handshake(t, []uint16{tls.TLS_AES_256_GCM_SHA384})
	if want := []uint16{tls.TLS_AES_256_GCM_SHA384}; !slices.Equal(offered, want) {
		t.Fatalf("client offered %x, want %x (is Go the patched one? make go-patched)", offered, want)
	}
	if agreed != tls.TLS_AES_256_GCM_SHA384 {
		t.Fatalf("agreed suite %x, want TLS_AES_256_GCM_SHA384", agreed)
	}
}

func TestPatchLeavesDefaults(t *testing.T) {
	offered, _ := handshake(t, nil)
	if !slices.Contains(offered, tls.TLS_AES_128_GCM_SHA256) {
		t.Fatalf("default offer %x lacks TLS_AES_128_GCM_SHA256", offered)
	}
}

// The server's own list decides, whatever the client offers.
func TestPatchServerAcceptsOnlyListed(t *testing.T) {
	offered, agreed, err := handshakeSep(t, nil, []uint16{tls.TLS_AES_256_GCM_SHA384})
	if err != nil {
		t.Fatal(err)
	}
	if len(offered) < 2 {
		t.Fatalf("client offered only %x; the test needs a client offering several", offered)
	}
	if agreed != tls.TLS_AES_256_GCM_SHA384 {
		t.Fatalf("agreed suite %x, want TLS_AES_256_GCM_SHA384 (is Go the patched one? make go-patched)", agreed)
	}
}

func TestPatchServerRefusesUnlistedOffer(t *testing.T) {
	_, _, err := handshakeSep(t, []uint16{tls.TLS_AES_128_GCM_SHA256}, []uint16{tls.TLS_AES_256_GCM_SHA384})
	if err == nil {
		t.Fatal("handshake succeeded with no suite in common")
	}
}
