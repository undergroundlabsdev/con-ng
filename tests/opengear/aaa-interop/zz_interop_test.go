// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// issued is a certificate (PEM) and its key (PEM) from a template, signed by parent (nil:
// itself).
func issued(t *testing.T, tpl, parent *x509.Certificate, key, parentKey crypto.Signer) (certPEM, keyPEM []byte, cert *x509.Certificate) {
	t.Helper()
	if parent == nil {
		parent, parentKey = tpl, key
	}
	if tpl.SerialNumber == nil {
		tpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	}
	if tpl.NotAfter.IsZero() {
		tpl.NotBefore, tpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	cert, _ = x509.ParseCertificate(der)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), cert
}

func p384(t *testing.T) crypto.Signer {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// A server that is silent, closes, or drips costs no more than its time, and is no answer.
func TestServersThatDoNotAnswer(t *testing.T) {
	udp, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer udp.Close()
	serve := func(f func(net.Conn)) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() { defer c.Close(); f(c) }()
			}
		}()
		return l.Addr().String()
	}
	silent := serve(func(c net.Conn) { io.Copy(io.Discard, c) })
	closes := serve(func(c net.Conn) {})
	drips := serve(func(c net.Conn) {
		for i := 0; i < 200; i++ {
			if _, err := c.Write([]byte{0xc1}); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	garbage := serve(func(c net.Conn) {
		b := make([]byte, 1<<20)
		rand.Read(b)
		c.Write(b)
	})
	dir := t.TempDir()
	writeTLSFiles(t, dir, newPKI(t))
	for _, x := range []struct {
		name string
		c    Config
	}{
		{"radius silent", Config{Mode: "radius", Servers: []string{udp.LocalAddr().String()}}},
		{"radius refused", Config{Mode: "radius", Servers: []string{"127.0.0.1:9"}}},
		{"tacacs silent", Config{Mode: "tacacs", Servers: []string{silent}}},
		{"tacacs closes", Config{Mode: "tacacs", Servers: []string{closes}}},
		{"tacacs drips", Config{Mode: "tacacs", Servers: []string{drips}}},
		{"tacacs garbage", Config{Mode: "tacacs", Servers: []string{garbage}}},
		{"tls silent", Config{Mode: "tacacs", Transport: "tls", Servers: []string{silent}}},
		{"tls closes", Config{Mode: "radius", Transport: "tls", Servers: []string{closes}}},
		{"tls drips", Config{Mode: "radius", Transport: "tls", Servers: []string{drips}}},
		{"tls garbage", Config{Mode: "tacacs", Transport: "tls", Servers: []string{garbage}}},
		{"no such name", Config{Mode: "tacacs", Servers: []string{"nothing.invalid:49"}}},
		{"no such port", Config{Mode: "tacacs", Servers: []string{"127.0.0.1:nope"}}},
	} {
		x.c.TimeoutS, x.c.Secret = 1, "k"
		if x.c.Transport == "tls" {
			x.c, _ = WithTLS(x.c, dir)
		}
		start := time.Now()
		r := Check(context.Background(), x.c, "alice", "right", "")
		t.Logf("%s: %v %q", x.name, time.Since(start).Round(time.Millisecond), r.Message)
		if r.OK || r.Reached || r.Message == "" {
			t.Errorf("%s: %+v", x.name, r)
		}
		if d := time.Since(start); d > 6*time.Second {
			t.Errorf("%s: took %v", x.name, d)
		}
	}
	// three of them, and all of a login's time given: no more than that
	start := time.Now()
	r := checkFor(1500, Config{Mode: "tacacs", Servers: []string{silent, silent, silent}, Secret: "k", TimeoutS: 1}, "a", "b", "")
	if d := time.Since(start); r.Reached || d > 5*time.Second {
		t.Errorf("three: %+v after %v", r, d)
	}
}

// Which servers' TLS is believed. Each server would say yes.
func TestServerCertificates(t *testing.T) {
	p := newPKI(t)
	dir := t.TempDir()
	writeTLSFiles(t, dir, p)
	server := func(name string, change func(*x509.Certificate), key crypto.Signer, cfg func(*tls.Config)) string {
		tpl := &x509.Certificate{Subject: pkix.Name{CommonName: "127.0.0.1"}, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
		if change != nil {
			change(tpl)
		}
		if key == nil {
			key = p384(t)
		}
		c, k, _ := issued(t, tpl, p.caCert, key, p.caKey)
		pair, err := tls.X509KeyPair(c, k)
		if err != nil {
			t.Fatal(name, err)
		}
		sc := &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: p.pool, ClientAuth: tls.RequireAndVerifyClientCert}
		if cfg != nil {
			cfg(sc)
		}
		l, err := tls.Listen("tcp", "127.0.0.1:0", sc)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					hdr := make([]byte, 12)
					if _, err := io.ReadFull(c, hdr); err != nil {
						return
					}
					io.CopyN(io.Discard, c, int64(hdr[11]))
					c.Write([]byte{hdr[0], 1, 2, 1, hdr[4], hdr[5], hdr[6], hdr[7], 0, 0, 0, 6, 1, 0, 0, 0, 0, 0})
				}()
			}
		}()
		return l.Addr().String()
	}
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsa3072, _ := rsa.GenerateKey(rand.Reader, 3072)
	for _, x := range []struct {
		name       string
		serverName string
		want       bool
		addr       string
	}{
		{"by address", "", true, server("a", nil, nil, nil)},
		{"RSA", "", true, server("rsa", nil, rsa3072, nil)},
		{"P-384 alone", "", true, server("g", nil, nil, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP384} })},
		{"ML-KEM-1024", "", true, server("g", nil, nil, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024} })},
		{"only the CN", "", false, server("cn", func(c *x509.Certificate) { c.IPAddresses = nil }, nil, nil)},
		{"the CN, by name", "aaa.test", false, server("cn2", func(c *x509.Certificate) { c.Subject.CommonName = "aaa.test" }, nil, nil)},
		{"a wildcard", "a.example.test", true, server("w", func(c *x509.Certificate) { c.DNSNames = []string{"*.example.test"} }, nil, nil)},
		{"a wildcard two deep", "a.b.example.test", false, server("w2", func(c *x509.Certificate) { c.DNSNames = []string{"*.example.test"} }, nil, nil)},
		{"a name from a dot on", ".example.test", false, server("dot", func(c *x509.Certificate) { c.DNSNames = []string{"evil.example.test"} }, nil, nil)},
		{"an address as a DNS name", "", false, server("d", func(c *x509.Certificate) { c.IPAddresses, c.DNSNames = nil, []string{"127.0.0.1"} }, nil, nil)},
		{"ended", "", false, server("e", func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
		}, nil, nil)},
		{"not yet", "", false, server("n", func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)
		}, nil, nil)},
		{"for clients", "", false, server("c", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }, nil, nil)},
		{"P-256 (this side is stricter than Go)", "", false, server("p", nil, p256, nil)},
		{"TLS 1.2 for TACACS+", "", false, server("t", nil, nil, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 })},
		{"no group in common", "", false, server("x", nil, nil, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} })},
	} {
		c, err := WithTLS(Config{Mode: "tacacs", Transport: "tls", Servers: []string{x.addr}, ServerName: x.serverName, TimeoutS: 3}, dir)
		if err != nil {
			t.Fatal(err)
		}
		r := Check(context.Background(), c, "alice", "right", "")
		t.Logf("%s: %+v", x.name, r)
		if r.OK != x.want || r.Reached != x.want {
			t.Errorf("%s: %+v", x.name, r)
		}
	}
}

// RadSec over TLS 1.2: AES-256 only.
func TestRadSecTLS12(t *testing.T) {
	p := newPKI(t)
	dir := t.TempDir()
	writeTLSFiles(t, dir, p)
	pair, _ := tls.X509KeyPair(p.serverCert, p.serverKey)
	for _, x := range []struct {
		suite uint16
		want  bool
	}{{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, true}, {tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, false}} {
		l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: p.pool,
			ClientAuth: tls.RequireAndVerifyClientCert, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{x.suite}})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				b := make([]byte, 4096)
				if n, _ := io.ReadAtLeast(c, b, 20); n >= 20 {
					resp := append([]byte{2, b[1], 0, 20}, b[4:20]...)
					copy(resp[4:], md5sum(append(append([]byte(nil), resp...), "radsec"...)))
					c.Write(resp)
				}
				c.Close()
			}
		}()
		c, _ := WithTLS(Config{Mode: "radius", Transport: "tls", Servers: []string{l.Addr().String()}, TimeoutS: 3}, dir)
		if r := Check(context.Background(), c, "alice", "right", ""); r.OK != x.want {
			t.Errorf("%x: %+v", x.suite, r)
		}
	}
}

// A server's certificate from an intermediate it sends, and one it does not send but the CA
// file holds (Go's pool: any certificate in it is an anchor).
func TestIntermediates(t *testing.T) {
	p := newPKI(t)
	ik := p384(t)
	iPEM, _, inter := issued(t, &x509.Certificate{Subject: pkix.Name{CommonName: "inter"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}, p.caCert, ik, p.caKey)
	c, k, _ := issued(t, &x509.Certificate{Subject: pkix.Name{CommonName: "s"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, inter, p384(t), ik)
	whole, leaf := p, p
	whole.serverCert, whole.serverKey = append(append([]byte(nil), c...), iPEM...), k
	leaf.serverCert, leaf.serverKey = c, k
	for _, x := range []struct {
		name string
		p    pki
		ca   []byte
		want bool
	}{{"sent", whole, p.caPEM, true}, {"not sent", leaf, p.caPEM, false}, {"an anchor", leaf, iPEM, true}} {
		dir := t.TempDir()
		writeTLSFiles(t, dir, p)
		if err := SetCA(dir, x.ca); err != nil {
			t.Fatal(err)
		}
		cfg, _ := WithTLS(Config{Mode: "radius", Transport: "tls", Servers: []string{fakeRadSec(t, x.p)}, TimeoutS: 3}, dir)
		if r := Check(context.Background(), cfg, "alice", "right", ""); r.OK != x.want {
			t.Errorf("%s: %+v", x.name, r)
		}
	}
}

// The panel's description is Go's, whatever the names are; so are the refusals and warnings.
func TestInfoAndSetCertAsGo(t *testing.T) {
	oid := func(n ...int) asn1.ObjectIdentifier { return n }
	names := []pkix.Name{
		{},
		{CommonName: "plain"},
		{CommonName: `a,b+c"d\e<f>g;h`, Organization: []string{" lead", "trail ", "#hash", "x#y"}, OrganizationalUnit: []string{"u1", "u2"}},
		{CommonName: "é漢", Country: []string{"XX"}, Province: []string{"P"}, Locality: []string{"L1", "L2"}, StreetAddress: []string{"S 1"},
			PostalCode: []string{"12345"}, SerialNumber: "77"},
		{CommonName: "e", ExtraNames: []pkix.AttributeTypeAndValue{{Type: oid(1, 2, 840, 113549, 1, 9, 1), Value: "a@example.test"},
			{Type: oid(0, 9, 2342, 19200300, 100, 1, 25), Value: "example"}, {Type: oid(2, 5, 4, 3), Value: "e"}}},
	}
	for i, n := range names {
		dir := t.TempDir()
		k := p384(t)
		c, kp, _ := issued(t, &x509.Certificate{Subject: n, DNSNames: []string{"b.test", "a.test"},
			IPAddresses: []net.IP{net.ParseIP("2001:db8::1"), net.ParseIP("192.0.2.7")}, EmailAddresses: []string{"x@y.test"}}, nil, k, nil)
		if err := SetCA(dir, append(append([]byte("text\n"), c...), c...)); err != nil {
			t.Fatal(err)
		}
		w, err := SetCert(dir, append([]byte("\n \t\n"), append(c, " \n\n"...)...), kp)
		if err != nil {
			t.Fatal(i, err)
		}
		got, _ := os.ReadFile(filepath.Join(dir, ClientFile))
		if fi, _ := os.Stat(filepath.Join(dir, ClientFile)); fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", fi.Mode())
		}
		gow, goerr := goSetCert(dir, append([]byte("\n \t\n"), append(c, " \n\n"...)...), kp)
		want, _ := os.ReadFile(filepath.Join(dir, ClientFile))
		if goerr != nil || len(w) != len(gow) || !bytes.Equal(got, want) {
			t.Errorf("%d: %v %v %v\n%s\n%s", i, goerr, w, gow, got, want)
		}
		if a, b := Info(dir), goInfo(dir); !reflect.DeepEqual(a, b) {
			t.Errorf("%d:\n%+v\n%+v", i, a, b)
		}
	}
	p := newPKI(t)
	ck, ok := p384(t), p384(t)
	mk := func(change func(*x509.Certificate)) []byte {
		tpl := &x509.Certificate{Subject: pkix.Name{CommonName: "u"}}
		change(tpl)
		c, _, _ := issued(t, tpl, p.caCert, ck, p.caKey)
		return c
	}
	keyPEM := func(k crypto.Signer) []byte {
		d, _ := x509.MarshalPKCS8PrivateKey(k)
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: d})
	}
	good := mk(func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} })
	for name, x := range map[string][2][]byte{
		"good, no chain": {good, keyPEM(ck)},
		"with its chain": {append(append([]byte(nil), good...), p.caPEM...), keyPEM(ck)},
		"for servers":    {mk(func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }), keyPEM(ck)},
		"any use":        {mk(func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} }), keyPEM(ck)},
		"not yet": {mk(func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)
		}), keyPEM(ck)},
		"ended": {mk(func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
		}), keyPEM(ck)},
		"another key":    {good, keyPEM(ok)},
		"no key":         {good, []byte("junk")},
		"no key at all":  {good, nil},
		"junk":           {[]byte("junk"), keyPEM(ck)},
		"switched":       {keyPEM(ck), good},
		"a CA for a key": {good, p.caPEM},
	} {
		a, b := t.TempDir(), t.TempDir()
		w, err := SetCert(a, x[0], x[1])
		gow, goerr := goSetCert(b, x[0], x[1])
		if (err == nil) != (goerr == nil) || (err != nil && err.Error() != goerr.Error()) || strings.Join(w, "|") != strings.Join(gow, "|") {
			t.Errorf("%s:\n%v %q\n%v %q", name, err, w, goerr, gow)
		}
		fa, _ := os.ReadFile(filepath.Join(a, ClientFile))
		fb, _ := os.ReadFile(filepath.Join(b, ClientFile))
		if !bytes.Equal(fa, fb) {
			t.Errorf("%s: the files differ", name)
		}
	}
	// weaker than the project's level: refused here, with the reason
	weak, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c, k, _ := issued(t, &x509.Certificate{Subject: pkix.Name{CommonName: "w"}}, nil, weak, nil)
	if _, err := SetCert(t.TempDir(), c, k); err == nil || !strings.Contains(err.Error(), "its key is weaker than the unit uses") {
		t.Errorf("P-256: %v", err)
	}
	if err := SetCA(t.TempDir(), []byte("junk")); err == nil || err.Error() != "no certificate in it (PEM, -----BEGIN CERTIFICATE-----)" {
		t.Errorf("%v", err)
	}
}

// Go reads the C's request as its own; an address list and a host name of nothing do.
func TestRequestForms(t *testing.T) {
	for _, x := range []struct {
		host string
		ips  []net.IP
	}{{"", nil}, {"unit", nil}, {"unit.test", []net.IP{net.ParseIP("2001:db8::7"), net.ParseIP("192.0.2.1")}}} {
		b, err := MakeRequest(t.TempDir(), x.host, x.ips)
		if err != nil {
			t.Fatal(err)
		}
		g, err := goMakeRequest(t.TempDir(), x.host, x.ips)
		if err != nil {
			t.Fatal(err)
		}
		parse := func(p []byte) *x509.CertificateRequest {
			d, _ := pem.Decode(p)
			r, err := x509.ParseCertificateRequest(d.Bytes)
			if err != nil || r.CheckSignature() != nil {
				t.Fatal(err)
			}
			return r
		}
		r, w := parse(b), parse(g)
		if r.Subject.String() != w.Subject.String() || !reflect.DeepEqual(r.DNSNames, w.DNSNames) || len(r.IPAddresses) != len(w.IPAddresses) ||
			r.SignatureAlgorithm != x509.ECDSAWithSHA384 || len(r.Extensions) != len(w.Extensions) {
			t.Errorf("%q: %+v\n%+v", x.host, r, w)
		}
		for i := range r.IPAddresses {
			if !r.IPAddresses[i].Equal(w.IPAddresses[i]) {
				t.Errorf("%v %v", r.IPAddresses, w.IPAddresses)
			}
		}
	}
}

// The CA above a P-384 server: a P-256 key is refused (Go takes it), SHA-256 is not.
func TestWeakChains(t *testing.T) {
	weak, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, x := range []struct {
		name string
		ca   crypto.Signer
		alg  x509.SignatureAlgorithm
		want bool
	}{{"CA P-384, SHA-256", p384(t), x509.ECDSAWithSHA256, true}, {"CA P-256, SHA-256", weak, x509.ECDSAWithSHA256, false}} {
		p := newPKI(t)
		caPEM, _, ca := issued(t, &x509.Certificate{Subject: pkix.Name{CommonName: "ca"}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign}, nil, x.ca, nil)
		k := p384(t)
		c, kp, _ := issued(t, &x509.Certificate{Subject: pkix.Name{CommonName: "s"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, SignatureAlgorithm: x.alg}, ca, k, x.ca)
		dir := t.TempDir()
		writeTLSFiles(t, dir, p)
		if err := SetCA(dir, caPEM); err != nil {
			t.Fatal(err)
		}
		q := p
		q.serverCert, q.serverKey = c, kp
		cfg, _ := WithTLS(Config{Mode: "radius", Transport: "tls", Servers: []string{fakeRadSec(t, q)}, TimeoutS: 3}, dir)
		r := Check(context.Background(), cfg, "alice", "right", "")
		if r.OK != x.want || r.Reached != x.want {
			t.Errorf("%s: %+v", x.name, r)
		}
	}
}

// A helper that does not get the processor (stopped here) for longer than a server is waited
// for: the server's no, already there when it goes on, is still a no; and so is one that
// needs more of its work after that (TLS).
func TestHeldUpHelper(t *testing.T) {
	var proc *os.Process
	started := make(chan struct{}, 1)
	onStart = func(p *os.Process) { proc = p; started <- struct{}{} }
	defer func() { onStart = nil }()
	hold := func() {
		<-started
		proc.Signal(syscall.SIGSTOP)
		p := proc
		time.AfterFunc(2500*time.Millisecond, func() { p.Signal(syscall.SIGCONT) })
	}
	u, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer u.Close()
	go func() {
		b := make([]byte, 4096)
		n, a, err := u.ReadFrom(b)
		if err != nil || n < 20 {
			return
		}
		hold()
		resp := append([]byte{3, b[1], 0, 38}, b[4:20]...)
		resp = append(resp, 80, 18)
		resp = append(resp, make([]byte, 16)...)
		mac := hmac.New(md5.New, []byte("k"))
		mac.Write(resp)
		copy(resp[22:], mac.Sum(nil))
		copy(resp[4:], md5sum(append(append([]byte(nil), resp...), "k"...)))
		u.WriteTo(resp, a)
	}()
	r := Check(context.Background(), Config{Mode: "radius", Servers: []string{u.LocalAddr().String()}, Secret: "k", TimeoutS: 1}, "alice", "x", "")
	if r.OK || !r.Reached {
		t.Errorf("RADIUS: %+v", r)
	}
	p := newPKI(t)
	dir := t.TempDir()
	writeTLSFiles(t, dir, p)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	to := fakeTACACSTLS(t, p, 1)
	go func() { // in between: the helper is stopped as soon as it has connected
		c, err := l.Accept()
		if err != nil {
			return
		}
		hold()
		s, err := net.Dial("tcp", to)
		if err != nil {
			return
		}
		go io.Copy(s, c)
		io.Copy(c, s)
		c.Close()
	}()
	for len(started) > 0 {
		<-started
	}
	c, err := WithTLS(Config{Mode: "tacacs", Transport: "tls", Servers: []string{l.Addr().String()}, TimeoutS: 1}, dir)
	for len(started) > 0 { // WithTLS's own helper
		<-started
	}
	if err != nil {
		t.Fatal(err)
	}
	if r := Check(context.Background(), c, "alice", "wrong", ""); r.OK || !r.Reached {
		t.Errorf("TLS: %+v", r)
	}
}

// A flood of packets that do not check out (anyone can send them in the server's name) ends the
// wait, as "no time" and not as silence: it must not bring the unit's own passwords back. The
// same for a helper that is held up beyond the bound for all of it.
func TestNoTimeIsNoSilence(t *testing.T) {
	u, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer u.Close()
	go func() {
		b := make([]byte, 4096)
		_, a, err := u.ReadFrom(b)
		for err == nil {
			_, err = u.WriteTo([]byte("junk"), a)
		}
	}()
	start := time.Now()
	r := Check(context.Background(), Config{Mode: "radius", Servers: []string{u.LocalAddr().String()}, Secret: "k", TimeoutS: 1}, "alice", "x", "")
	if r.Reached || !busy || time.Since(start) > 4*time.Second {
		t.Errorf("junk: %+v, busy %v, after %v", r, busy, time.Since(start))
	}
	s, _ := net.ListenPacket("udp", "127.0.0.1:0") // silent
	defer s.Close()
	onStart = func(p *os.Process) {
		go func() {
			time.Sleep(200 * time.Millisecond)
			p.Signal(syscall.SIGSTOP)
			time.Sleep(9 * time.Second) // 1 s for the server, 7 s for the helper
			p.Signal(syscall.SIGCONT)
		}()
	}
	defer func() { onStart = nil }()
	if r := checkFor(1000, Config{Mode: "radius", Servers: []string{s.LocalAddr().String()}, Secret: "k", TimeoutS: 1}, "alice", "x", ""); r.Reached || !busy {
		t.Errorf("held up: %+v, busy %v", r, busy)
	}
}

// Handshakes that cost the unit seconds of work (imitated in SSL_new), and a first server that
// hangs: the second one's no is heard although no whole time-out is left for it; with both
// silent the unit's own password gets its turn, in time.
func TestSlowHandshakes(t *testing.T) {
	if os.Getenv("T_RUNNER") != "" {
		t.Skip("the imitation is this machine's own code")
	}
	lib := filepath.Join(t.TempDir(), "slow.so")
	cc := exec.Command("cc", "-shared", "-fPIC", "-D_GNU_SOURCE", "-o", lib, "-xc", "-")
	cc.Stdin = strings.NewReader(`#include <dlfcn.h>
#include <stdlib.h>
#include <time.h>
void *SSL_new(void *ctx)
{
	struct timespec a, b;
	clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &a);
	do
		clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &b);
	while ((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000 < atoi(getenv("SLOW_MS")));
	return ((void *(*)(void *))dlsym(RTLD_NEXT, "SSL_new"))(ctx);
}`)
	if out, err := cc.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	p := newPKI(t)
	dir := t.TempDir()
	writeTLSFiles(t, dir, p)
	silent := func(shake bool) string {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		if shake {
			l.Close()
			l = tlsListen(t, p, tls.VersionTLS13)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					if shake {
						io.Copy(io.Discard, c)
					} else {
						time.Sleep(time.Minute)
					}
					c.Close()
				}()
			}
		}()
		return l.Addr().String()
	}
	up := fakeTACACSTLS(t, p, 1)
	for _, k := range []struct {
		name          string
		first, second string
		timeout, work int
		no            bool
	}{
		{"handshake, then silent", silent(true), up, 10, 3000, true},
		{"handshake, then silent", silent(true), up, 8, 3200, true},
		{"never a handshake", silent(false), up, 10, 3200, true},
		{"both silent", silent(true), silent(true), 10, 3000, false},
	} {
		c, err := WithTLS(Config{Mode: "tacacs", Transport: "tls", Servers: []string{k.first, k.second}, TimeoutS: k.timeout}, dir)
		if err != nil {
			t.Fatal(err)
		}
		helperEnv = []string{"LD_PRELOAD=" + lib, "ASAN_OPTIONS=verify_asan_link_order=0", fmt.Sprintf("SLOW_MS=%d", k.work)}
		start := time.Now()
		r := Check(context.Background(), c, "alice", "the unit's own", "")
		helperEnv = nil
		took := time.Since(start)
		t.Logf("%s, %d s, %d ms of work: %+v, busy %v, after %.1f s", k.name, k.timeout, k.work, r, busy, took.Seconds())
		if r.OK || r.Reached != k.no || busy || took > 22*time.Second {
			t.Errorf("that is wrong")
		}
	}
}
