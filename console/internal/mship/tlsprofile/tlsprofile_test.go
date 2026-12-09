// SPDX-License-Identifier: GPL-2.0-only

package tlsprofile

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

type pki struct {
	pool   *x509.CertPool
	server tls.Certificate
	client tls.Certificate
}

func mldsaCert(t *testing.T, tmpl, parent *x509.Certificate, parentKey *mldsa.PrivateKey) (*x509.Certificate, *mldsa.PrivateKey, []byte) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.PublicKey(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, key, der
}

func newPKI(t *testing.T) pki {
	t.Helper()
	now := time.Now()
	ca, caKey, _ := mldsaCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}, nil, nil)
	leaf := func(serial int64, name string, eku x509.ExtKeyUsage) tls.Certificate {
		_, k, der := mldsaCert(t, &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{eku},
			DNSNames: []string{name},
		}, ca, caKey)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return pki{pool, leaf(2, "mship", x509.ExtKeyUsageServerAuth), leaf(3, "unit", x509.ExtKeyUsageClientAuth)}
}

func pair(t *testing.T, srv, cli *tls.Config) (*tls.Conn, *tls.Conn, error) {
	t.Helper()
	cc, sc := net.Pipe()
	t.Cleanup(func() { cc.Close(); sc.Close() })
	s, c := tls.Server(sc, srv), tls.Client(cc, cli)
	errc := make(chan error, 1)
	go func() { errc <- s.Handshake() }()
	cerr := c.Handshake()
	if cerr != nil {
		cc.Close()
	}
	serr := <-errc
	if cerr != nil {
		return s, c, cerr
	}
	return s, c, serr
}

func TestProfileHandshake(t *testing.T) {
	p := newPKI(t)
	s, c, err := pair(t, Server(p.server, p.pool), Client(&p.client, p.pool, "mship"))
	if err != nil {
		t.Fatal(err)
	}
	for name, cs := range map[string]tls.ConnectionState{"server": s.ConnectionState(), "client": c.ConnectionState()} {
		if err := Check(cs); err != nil {
			t.Errorf("%s: Check: %v", name, err)
		}
		if cs.CurveID != tls.SecP384r1MLKEM1024 {
			t.Errorf("%s: CurveID %v, want SecP384r1MLKEM1024", name, cs.CurveID)
		}
		if cs.CipherSuite != Suite || cs.Version != tls.VersionTLS13 {
			t.Errorf("%s: suite %x version %x", name, cs.CipherSuite, cs.Version)
		}
	}
	if len(s.ConnectionState().PeerCertificates) != 1 {
		t.Error("server saw no client certificate")
	}
}

// The server issues no session tickets: a unit never resumes, every link is a full
// handshake with its certificate.
func TestServerNoSessionTickets(t *testing.T) {
	p := newPKI(t)
	if !Server(p.server, p.pool).SessionTicketsDisabled {
		t.Fatal("the link server's configuration issues session tickets")
	}
}

// Enrolment: no client certificate; the server still accepts the handshake.
func TestProfileHandshakeNoClientCert(t *testing.T) {
	p := newPKI(t)
	s, c, err := pair(t, Server(p.server, p.pool), Client(nil, p.pool, "mship"))
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(s.ConnectionState()); err != nil {
		t.Error(err)
	}
	if err := Check(c.ConnectionState()); err != nil {
		t.Error(err)
	}
}

func TestCheckRefuses(t *testing.T) {
	p := newPKI(t)
	s, _, err := pair(t, Server(p.server, p.pool), Client(&p.client, p.pool, "mship"))
	if err != nil {
		t.Fatal(err)
	}
	good := s.ConnectionState()
	ec := testCert(t)
	ecLeaf, err := x509.ParseCertificate(ec.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		mod  func(*tls.ConnectionState)
		want string
	}{
		{"tls12", func(cs *tls.ConnectionState) { cs.Version = tls.VersionTLS12 }, "TLS 1.3"},
		{"aes128", func(cs *tls.ConnectionState) { cs.CipherSuite = tls.TLS_AES_128_GCM_SHA256 }, "suite"},
		{"group", func(cs *tls.ConnectionState) { cs.CurveID = tls.X25519MLKEM768 }, "group"},
		{"ecdsa peer", func(cs *tls.ConnectionState) { cs.PeerCertificates = []*x509.Certificate{ecLeaf} }, "ML-DSA-87"},
	}
	for _, tc := range cases {
		cs := good
		tc.mod(&cs)
		err := Check(cs)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %v, want one naming %q", tc.name, err, tc.want)
		}
	}
}

func TestClientRefusesOtherGroups(t *testing.T) {
	p := newPKI(t)
	srv := Server(p.server, p.pool)
	srv.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	if _, _, err := pair(t, srv, Client(&p.client, p.pool, "mship")); err == nil {
		t.Fatal("handshake succeeded though the server offers none of the link's groups")
	}
}

func TestGroupsHybridOnly(t *testing.T) {
	if len(Groups) != 1 || Groups[0] != tls.SecP384r1MLKEM1024 {
		t.Fatalf("Groups = %v, want only SecP384r1MLKEM1024", Groups)
	}
}

// A client offering only the pure ML-KEM-1024 group is refused: the link is at
// the hybrid group only.
func TestServerRefusesMLKEM1024Only(t *testing.T) {
	p := newPKI(t)
	cli := Client(&p.client, p.pool, "mship")
	cli.CurvePreferences = []tls.CurveID{tls.MLKEM1024}
	if _, _, err := pair(t, Server(p.server, p.pool), cli); err == nil {
		t.Fatal("handshake succeeded with a client offering only MLKEM1024")
	}
}

func TestCheckRefusesMLKEM1024(t *testing.T) {
	p := newPKI(t)
	s, _, err := pair(t, Server(p.server, p.pool), Client(&p.client, p.pool, "mship"))
	if err != nil {
		t.Fatal(err)
	}
	cs := s.ConnectionState()
	cs.CurveID = tls.MLKEM1024
	if err := Check(cs); err == nil {
		t.Fatal("Check accepted a connection with group MLKEM1024")
	}
}
