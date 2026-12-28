// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/auth"
)

// pki is a throwaway CA with a server certificate (for 127.0.0.1 and "aaa.test") and a
// client certificate, as PEM.
type pki struct {
	caPEM, serverCert, serverKey, clientCert, clientKey []byte
	pool                                                *x509.CertPool
	caCert                                              *x509.Certificate
	caKey                                               *ecdsa.PrivateKey
}

// sign issues a client certificate for a request (PEM).
func (p pki) sign(t *testing.T, csrPEM []byte) []byte {
	t.Helper()
	b, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: csr.Subject, DNSNames: csr.DNSNames,
		IPAddresses: csr.IPAddresses, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.caCert, csr.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func newPKI(t *testing.T) pki {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leaf := func(n int64, server bool) ([]byte, []byte) {
		k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: "leaf"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
		if server {
			tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			tpl.DNSNames = []string{"aaa.test"}
		} else {
			tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		kd, _ := x509.MarshalECPrivateKey(k)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
	}
	p := pki{caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), pool: x509.NewCertPool(), caCert: caCert, caKey: caKey}
	p.pool.AddCert(caCert)
	p.serverCert, p.serverKey = leaf(2, true)
	p.clientCert, p.clientKey = leaf(3, false)
	return p
}

// tlsListen is a TLS server that requires a client certificate from the CA.
func tlsListen(t *testing.T, p pki, min uint16) net.Listener {
	t.Helper()
	cert, err := tls.X509KeyPair(p.serverCert, p.serverKey)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: p.pool,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: min})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// fakeRadSec answers Access-Requests over TLS (the shared secret "radsec"), unsigned: over
// TLS no Message-Authenticator is required.
func fakeRadSec(t *testing.T, p pki) string {
	l := tlsListen(t, p, tls.VersionTLS12)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				hdr := make([]byte, 4)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				req := make([]byte, binary.BigEndian.Uint16(hdr[2:]))
				copy(req, hdr)
				io.ReadFull(c, req[4:])
				user, pw := radiusFields(req, "radsec")
				code := byte(3)
				if user == "alice" && pw == "right" {
					code = 2
				}
				resp := make([]byte, 20)
				resp[0], resp[1] = code, req[1]
				binary.BigEndian.PutUint16(resp[2:], 20)
				copy(resp[4:20], req[4:20])
				sum := md5sum(append(append([]byte(nil), resp...), "radsec"...))
				copy(resp[4:20], sum)
				c.Write(resp)
			}(c)
		}
	}()
	return l.Addr().String()
}

// fakeTACACSTLS answers PAP logins over TLS 1.3, in the clear inside TLS (RFC 9887: the
// unencrypted flag on every packet); unflagged replies if told to.
func fakeTACACSTLS(t *testing.T, p pki, flag byte) string {
	l := tlsListen(t, p, tls.VersionTLS13)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				hdr := make([]byte, 12)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				body := make([]byte, binary.BigEndian.Uint32(hdr[8:]))
				io.ReadFull(c, body)
				if hdr[3]&0x01 == 0 { // obfuscated inside TLS: refused, as RFC 9887 says
					return
				}
				ul, pl, rl, dl := int(body[4]), int(body[5]), int(body[6]), int(body[7])
				user, data := string(body[8:8+ul]), string(body[8+ul+pl+rl:8+ul+pl+rl+dl])
				status := byte(2)
				if user == "alice" && data == "right" {
					status = 1
				}
				reply := []byte{status, 0, 0, 0, 0, 0}
				rh := []byte{hdr[0], 1, 2, flag, hdr[4], hdr[5], hdr[6], hdr[7], 0, 0, 0, byte(len(reply))}
				c.Write(append(rh, reply...))
			}(c)
		}
	}()
	return l.Addr().String()
}

// writeTLSFiles keeps the CA and the client's key and certificate where Load looks.
func writeTLSFiles(t *testing.T, dir string, p pki) {
	t.Helper()
	os.WriteFile(filepath.Join(dir, CAFile), p.caPEM, 0o600)
	os.WriteFile(filepath.Join(dir, ClientFile), append(append([]byte(nil), p.clientCert...), p.clientKey...), 0o600)
}

func TestRadSec(t *testing.T) {
	p := newPKI(t)
	addr := fakeRadSec(t, p)
	dir := t.TempDir()
	writeTLSFiles(t, dir, p)
	path := filepath.Join(dir, File)
	if err := Save(path, Config{Mode: "radius", Transport: "tls", Servers: []string{addr}, TimeoutS: 2}); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if r := Check(ctx, c, "alice", "right", ""); !r.OK || !r.Reached {
		t.Fatalf("right: %+v", r)
	}
	if r := Check(ctx, c, "alice", "wrong", ""); r.OK || !r.Reached {
		t.Fatalf("wrong: %+v", r)
	}
	// A server certificate for another name: not believed, not reached.
	c.ServerName = "other.test"
	if r := Check(ctx, c, "alice", "right", ""); r.OK || r.Reached {
		t.Fatalf("wrong name: %+v", r)
	}
	c.ServerName = "aaa.test"
	if r := Check(ctx, c, "alice", "right", ""); !r.OK {
		t.Fatalf("by DNS name: %+v", r)
	}
	// Another CA: not believed.
	other := newPKI(t)
	os.WriteFile(filepath.Join(dir, CAFile), other.caPEM, 0o600)
	c2, _ := Load(path)
	if r := Check(ctx, c2, "alice", "right", ""); r.OK || r.Reached {
		t.Fatalf("another CA: %+v", r)
	}
}

func TestTACACSOverTLS(t *testing.T) {
	p := newPKI(t)
	dir := t.TempDir()
	writeTLSFiles(t, dir, p)
	path := filepath.Join(dir, File)
	addr := fakeTACACSTLS(t, p, 0x01)
	Save(path, Config{Mode: "tacacs", Transport: "tls", Servers: []string{addr}, TimeoutS: 2})
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if r := Check(ctx, c, "alice", "right", ""); !r.OK || !r.Reached {
		t.Fatalf("right: %+v", r)
	}
	if r := Check(ctx, c, "alice", "wrong", ""); r.OK || !r.Reached {
		t.Fatalf("wrong: %+v", r)
	}
	// A reply without the unencrypted flag ends the session (RFC 9887): no yes from it.
	bad := fakeTACACSTLS(t, p, 0)
	c.Servers = []string{bad}
	if r := Check(ctx, c, "alice", "right", ""); r.OK {
		t.Fatalf("unflagged: %+v", r)
	}
}

func TestTLSNeedsItsFiles(t *testing.T) {
	dir := t.TempDir()
	if err := Save(filepath.Join(dir, File), Config{Mode: "radius", Transport: "tls", Servers: []string{"10.0.0.9:2083"}}); err == nil {
		t.Fatal("TLS without a CA and a client certificate was saved")
	}
	if err := Save(filepath.Join(dir, File), Config{Mode: "radius", Transport: "tls", Servers: []string{"10.0.0.9:2083"}, Secret: ""}); err == nil {
		t.Fatal("again")
	}
}

// The unit's own key and request: P-384, its names in the request's SAN.
func TestMakeRequest(t *testing.T) {
	dir := t.TempDir()
	csrPEM, err := MakeRequest(dir, "con-ng.example", []net.IP{net.ParseIP("192.0.2.10")})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		t.Fatalf("%v", err)
	}
	if csr.DNSNames[0] != "con-ng.example" || !csr.IPAddresses[0].Equal(net.ParseIP("192.0.2.10")) {
		t.Fatalf("SAN %v %v", csr.DNSNames, csr.IPAddresses)
	}
	if fi, _ := os.Stat(filepath.Join(dir, PendingKeyFile)); fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", fi.Mode())
	}
	if k, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P384() {
		t.Fatal("not P-384")
	}
	ekuAsked := false
	for _, e := range csr.Extensions {
		if e.Id.Equal(oidExtKeyUsage) {
			var oids []asn1.ObjectIdentifier
			asn1.Unmarshal(e.Value, &oids)
			ekuAsked = len(oids) == 1 && oids[0].Equal(oidClientAuth)
		}
	}
	if !ekuAsked {
		t.Fatal("the request does not ask for client authentication")
	}
}

func md5sum(b []byte) []byte { s := md5.Sum(b); return s[:] }

// radiusFields reads a request's user name and password (unhidden with secret).
func radiusFields(req []byte, secret string) (string, string) {
	var user, hidden []byte
	for i := 20; i+2 <= len(req); {
		typ, l := req[i], int(req[i+1])
		if l < 2 || i+l > len(req) {
			break
		}
		switch typ {
		case 1:
			user = req[i+2 : i+l]
		case 2:
			hidden = req[i+2 : i+l]
		}
		i += l
	}
	var pw []byte
	prev := req[4:20]
	for i := 0; i+16 <= len(hidden); i += 16 {
		h := md5.Sum(append([]byte(secret), prev...))
		for j := 0; j < 16; j++ {
			pw = append(pw, hidden[i+j]^h[j])
		}
		prev = hidden[i : i+16]
	}
	for len(pw) > 0 && pw[len(pw)-1] == 0 {
		pw = pw[:len(pw)-1]
	}
	return string(user), string(pw)
}

// A new request does not stop the setting in use: the old key and certificate work until
// the new certificate comes, and then key and certificate change together.
func TestNewRequestKeepsTheOldUntilItsCertificate(t *testing.T) {
	p := newPKI(t)
	addr := fakeRadSec(t, p)
	dir := t.TempDir()
	writeTLSFiles(t, dir, p)
	path := filepath.Join(dir, File)
	Save(path, Config{Mode: "radius", Transport: "tls", Servers: []string{addr}, TimeoutS: 2})
	csrPEM, err := MakeRequest(dir, "unit.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("a request made: the setting no longer loads: %v", err)
	}
	if r := Check(context.Background(), c, "alice", "right", ""); !r.OK {
		t.Fatalf("with the old certificate: %+v", r)
	}
	if !Info(dir).Pending {
		t.Fatal("no pending key shown")
	}
	if _, err := SetCert(dir, p.clientCert, nil); err != nil {
		t.Fatalf("a renewal of the certificate in use: %v", err)
	}
	if !Info(dir).Pending {
		t.Fatal("the pending key went with a renewal of the old one")
	}
	if _, err := SetCert(dir, p.sign(t, csrPEM), nil); err != nil {
		t.Fatal(err)
	}
	if Info(dir).Pending {
		t.Fatal("the pending key is still pending")
	}
	c, _ = Load(path)
	if r := Check(context.Background(), c, "alice", "right", ""); !r.OK {
		t.Fatalf("with the new certificate: %+v", r)
	}
	if _, err := SetCert(dir, newPKI(t).clientCert, nil); err == nil {
		t.Fatal("a certificate for no key of the unit's was taken")
	}
}

// What is written is tried as it will be read: a key pasted into the certificate's field comes
// first in the file, and no login could use that. The file that works stays.
func TestSetCertTriesWhatItWrites(t *testing.T) {
	p, other := newPKI(t), newPKI(t)
	dir := t.TempDir()
	writeTLSFiles(t, dir, p)
	before, _ := os.ReadFile(filepath.Join(dir, ClientFile))
	both := append(append([]byte(nil), p.clientCert...), other.clientKey...)
	_, err := SetCert(dir, both, p.clientKey)
	if err == nil || !strings.HasPrefix(err.Error(), "the certificate cannot be used as given: ") {
		t.Fatalf("%v", err)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, ClientFile)); string(after) != string(before) {
		t.Fatal("the file has changed")
	}
	if _, err := SetCert(dir, append(append([]byte(nil), p.clientCert...), p.clientKey...), p.clientKey); err != nil {
		t.Fatalf("its own key beside it: %v", err)
	}
}

// expiredCert is a certificate (and key) for 127.0.0.1 from p's CA that ended an hour ago.
func expiredCert(t *testing.T, p pki) ([]byte, []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "old"},
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}, p.caCert, &k.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
}

// A server whose certificate has expired is as one that does not answer: the next one is asked,
// and with none left the unit's own password decides (the setting is not at fault, and no
// password is refused for it).
func TestExpiredServerCertificateIsNoAnswer(t *testing.T) {
	good := newPKI(t)
	old := good
	old.serverCert, old.serverKey = expiredCert(t, good)
	expired, up := fakeRadSec(t, old), fakeRadSec(t, good)
	dir := t.TempDir()
	writeTLSFiles(t, dir, good)
	users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	users.Create("alice", "the unit's", auth.RoleUser, nil, nil, false)
	ch := &Checker{Users: users, Path: filepath.Join(dir, File), Log: func(string) {}}
	for _, x := range []struct {
		servers  []string
		password string
		ok       bool
		how      string
	}{
		{[]string{expired}, "the unit's", true, "the unit's own password (no RADIUS server answered)"},
		{[]string{expired}, "right", false, "the unit's own password (no RADIUS server answered)"},
		{[]string{expired, up}, "right", true, "RADIUS server " + up},
		{[]string{expired, up}, "the unit's", false, "RADIUS server " + up},
	} {
		if err := Save(ch.Path, Config{Mode: "radius", Transport: "tls", Servers: x.servers, TimeoutS: 3}); err != nil {
			t.Fatal(err)
		}
		if _, ok, how := ch.Login(context.Background(), "alice", x.password, ""); ok != x.ok || how != x.how {
			t.Errorf("%d servers, %q: %v, %q", len(x.servers), x.password, ok, how)
		}
	}
}
