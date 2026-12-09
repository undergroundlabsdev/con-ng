// SPDX-License-Identifier: GPL-2.0-only

package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"con-ng/console/internal/mship/tlsprofile"
)

var t0 = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func newCA(t *testing.T) *CA {
	t.Helper()
	c, err := Create(t.TempDir(), t0)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func unitCSR(t *testing.T, name string) []byte {
	t.Helper()
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := NewCSR(k, name)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

func TestCreateOpen(t *testing.T) {
	dir := t.TempDir()
	c, err := Create(dir, t0)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, "ca-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("ca-key.pem mode %v", fi.Mode().Perm())
	}
	if !c.Cert().IsCA || !c.Cert().NotBefore.Equal(t0.Add(-5*time.Minute)) || !c.Cert().NotAfter.Equal(t0.AddDate(20, 0, 0)) {
		t.Fatalf("bad CA cert: %v %v %v", c.Cert().IsCA, c.Cert().NotBefore, c.Cert().NotAfter)
	}
	if _, err := Create(dir, t0); err == nil {
		t.Fatal("Create over an existing CA succeeded")
	}
	o, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint(o.Cert()) != Fingerprint(c.Cert()) {
		t.Fatal("reopened CA differs")
	}
	sig, err := o.Sign("", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(c.Cert(), "", []byte("x"), sig); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.TempDir()); err == nil {
		t.Fatal("Open of an empty directory succeeded")
	}
}

func TestOpenRefusesMismatchedKey(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	if _, err := Create(a, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(b, t0); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(b, "ca-key.pem"))
	if err := os.WriteFile(filepath.Join(a, "ca-key.pem"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(a); err == nil {
		t.Fatal("Open accepted a key that is not the certificate's")
	}
}

func TestKeyPEM(t *testing.T) {
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	p, err := KeyPEM(k)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ParseKeyPEM(p)
	if err != nil {
		t.Fatal(err)
	}
	if !k.Equal(k2) {
		t.Fatal("key changed in the round trip")
	}
	if _, err := ParseKeyPEM([]byte("junk")); err == nil {
		t.Fatal("junk parsed")
	}
}

func TestSignUnit(t *testing.T) {
	c := newCA(t)
	now := t0.Add(time.Hour)
	der, err := c.SignUnit(unitCSR(t, "ignored"), "u-123", "unit one", now)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if !cert.NotBefore.Equal(now.Add(-5*time.Minute)) || !cert.NotAfter.Equal(now.Add(90*24*time.Hour)) {
		t.Fatalf("validity %v .. %v", cert.NotBefore, cert.NotAfter)
	}
	if cert.Subject.CommonName != "unit one" {
		t.Fatalf("CN %q", cert.Subject.CommonName)
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != "con-ng:unit:u-123" {
		t.Fatalf("URIs %v", cert.URIs)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || cert.IsCA {
		t.Fatalf("usage %v CA %v", cert.ExtKeyUsage, cert.IsCA)
	}
	if cert.SerialNumber.BitLen() < 100 {
		t.Fatalf("serial too small: %v", cert.SerialNumber)
	}
	_, err = cert.Verify(x509.VerifyOptions{
		Roots: c.Pool(), CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		t.Fatal(err)
	}
	other, _ := c.SignUnit(unitCSR(t, "x"), "u-123", "unit one", now)
	oc, _ := x509.ParseCertificate(other)
	if oc.SerialNumber.Cmp(cert.SerialNumber) == 0 {
		t.Fatal("serial repeated")
	}
}

func TestSignUnitRefusesBadCSR(t *testing.T) {
	c := newCA(t)
	csr := unitCSR(t, "u")
	bad := append([]byte(nil), csr...)
	bad[len(bad)-10] ^= 0xff
	if _, err := c.SignUnit(bad, "u-1", "u", t0); err == nil {
		t.Fatal("CSR with a bad signature accepted")
	}
	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ecsr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, ek)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignUnit(ecsr, "u-1", "u", t0); err == nil {
		t.Fatal("ECDSA CSR accepted")
	}
	if _, err := c.SignUnit([]byte("junk"), "u-1", "u", t0); err == nil {
		t.Fatal("junk accepted")
	}
	if _, err := c.SignUnit(csr, "", "u", t0); err == nil {
		t.Fatal("empty unit id accepted")
	}
}

func TestServerCert(t *testing.T) {
	c := newCA(t)
	now := time.Now()
	tc, err := c.ServerCert("ms-id-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(tc.Certificate) != 2 {
		t.Fatalf("chain of %d", len(tc.Certificate))
	}
	leaf, _ := x509.ParseCertificate(tc.Certificate[0])
	if !leaf.NotBefore.Equal(now.Add(-5*time.Minute).Truncate(time.Second)) && leaf.NotBefore.Sub(now.Add(-5*time.Minute)).Abs() > time.Second {
		t.Fatalf("NotBefore %v", leaf.NotBefore)
	}
	if leaf.NotAfter.Sub(now) < 364*24*time.Hour || leaf.NotAfter.Sub(now) > 366*24*time.Hour {
		t.Fatalf("NotAfter %v", leaf.NotAfter)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: c.Pool(), CurrentTime: now}); err != nil {
		t.Fatal(err)
	}
}

// The link certificate is issued to the ID alone: no address or name in it.
func TestServerCertIsIssuedToTheIDAlone(t *testing.T) {
	c := newCA(t)
	tc, err := c.ServerCert("ms-abc", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(tc.Certificate[0])
	if leaf.Subject.CommonName != "ms-abc" {
		t.Fatalf("CN %q", leaf.Subject.CommonName)
	}
	if id, ok := MothershipID(leaf); !ok || id != "ms-abc" {
		t.Fatalf("ID %q %v", id, ok)
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != "con-ng:mothership:ms-abc" {
		t.Fatalf("URIs %v", leaf.URIs)
	}
	if len(leaf.IPAddresses) != 0 || len(leaf.DNSNames) != 0 || len(leaf.EmailAddresses) != 0 {
		t.Fatalf("SANs: %v %v %v", leaf.DNSNames, leaf.IPAddresses, leaf.EmailAddresses)
	}
	if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("usages %v", leaf.ExtKeyUsage)
	}
}

// A server certificate and a unit certificate from the CA complete a mutual
// handshake under the link's TLS profile.
func TestHandshake(t *testing.T) {
	c := newCA(t)
	now := time.Now()
	srv, err := c.ServerCert("ms-id-1", now)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := NewKey()
	csr, _ := NewCSR(k, "u")
	der, err := c.SignUnit(csr, "u-1", "unit", now)
	if err != nil {
		t.Fatal(err)
	}
	cli := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	cc, sc := net.Pipe()
	defer cc.Close()
	defer sc.Close()
	s := tls.Server(sc, tlsprofile.Server(srv, c.Pool()))
	// The certificate names no host: the chain is checked against the CA alone, as
	// units do.
	ccfg := tlsprofile.Client(&cli, c.Pool(), "")
	ccfg.InsecureSkipVerify = true
	ccfg.VerifyConnection = func(cs tls.ConnectionState) error {
		_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: c.Pool(), CurrentTime: now})
		return err
	}
	cl := tls.Client(cc, ccfg)
	errc := make(chan error, 1)
	go func() { errc <- s.Handshake() }()
	if err := cl.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if err := tlsprofile.Check(cl.ConnectionState()); err != nil {
		t.Fatal(err)
	}
}

func TestFingerprintFormat(t *testing.T) {
	f := Fingerprint(newCA(t).Cert())
	if !regexp.MustCompile(`^([0-9a-f]{4}:){15}[0-9a-f]{4}$`).MatchString(f) {
		t.Fatalf("fingerprint %q", f)
	}
}

func TestSignVerify(t *testing.T) {
	c, d := newCA(t), newCA(t)
	msg := []byte("the unit's database")
	sig, err := c.Sign("", msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(c.Cert(), "", msg, sig); err != nil {
		t.Fatal(err)
	}
	m2 := append([]byte(nil), msg...)
	m2[3] ^= 1
	if Verify(c.Cert(), "", m2, sig) == nil {
		t.Fatal("changed message verified")
	}
	if Verify(d.Cert(), "", msg, sig) == nil {
		t.Fatal("another CA verified")
	}
	// a signature under one context verifies only under that context
	sig, err = c.Sign("purpose a", msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(c.Cert(), "purpose a", msg, sig); err != nil {
		t.Fatal(err)
	}
	for _, other := range []string{"", "purpose b"} {
		if Verify(c.Cert(), other, msg, sig) == nil {
			t.Fatalf("a signature under %q verified under %q", "purpose a", other)
		}
	}
}

// A certificate is renewed from half its life on: due once now >= NotBefore +
// (NotAfter - NotBefore)/2.
func TestRenewDue(t *testing.T) {
	day := 24 * time.Hour
	unit := &x509.Certificate{NotBefore: t0, NotAfter: t0.Add(90 * day)}
	for _, c := range []struct {
		at  time.Duration
		due bool
	}{
		{44*day + 23*time.Hour, false},
		{45 * day, true},
		{100 * day, true},
	} {
		if got := RenewDue(unit, t0.Add(c.at)); got != c.due {
			t.Errorf("90-day certificate at %v: due %v, want %v", c.at, got, c.due)
		}
	}
	server := &x509.Certificate{NotBefore: t0, NotAfter: t0.Add(365 * day)}
	if RenewDue(server, t0.Add(182*day)) {
		t.Error("365-day certificate due at 182 days")
	}
	if !RenewDue(server, t0.Add(182*day+12*time.Hour)) {
		t.Error("365-day certificate not due at 182.5 days")
	}
}

func TestServerCertRefusesEmptyID(t *testing.T) {
	if _, err := newCA(t).ServerCert("", time.Now()); err == nil {
		t.Fatal("empty ID accepted")
	}
}

func TestMothershipIDReads(t *testing.T) {
	uri := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	cases := []struct {
		name string
		uris []*url.URL
		id   string
		ok   bool
	}{
		{"found", []*url.URL{uri("con-ng:mothership:m1")}, "m1", true},
		{"absent", nil, "", false},
		{"unit", []*url.URL{uri("con-ng:unit:u1")}, "", false},
		{"found beside a unit one", []*url.URL{uri("con-ng:unit:u1"), uri("con-ng:mothership:m1")}, "m1", true},
		{"two", []*url.URL{uri("con-ng:mothership:m1"), uri("con-ng:mothership:m2")}, "", false},
	}
	for _, k := range cases {
		id, ok := MothershipID(&x509.Certificate{URIs: k.uris})
		if id != k.id || ok != k.ok {
			t.Errorf("%s: %q %v, want %q %v", k.name, id, ok, k.id, k.ok)
		}
	}
}
