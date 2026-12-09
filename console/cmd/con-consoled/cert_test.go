// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testPair makes a key and a certificate for name, valid from notBefore to notAfter, as
// PEM, signed by itself.
func testPair(t *testing.T, curve elliptic.Curve, name string, notBefore, notAfter time.Time) (keyPEM, certPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pairPEM(t, key, name, notBefore, notAfter)
}

func pairPEM(t *testing.T, key crypto.Signer, name string, notBefore, notAfter time.Time) (keyPEM, certPEM []byte) {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		Issuer: pkix.Name{CommonName: name}, NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// con-cert install: the key and the full chain on standard input (as acme.sh's deploy
// hook sends them), checked whole, then the service's; anything wrong changes nothing.
func TestCertInstall(t *testing.T) {
	dir := stateDir(t, false)
	if _, err := loadOrMakeCert(dir); err != nil { // the unit's own, made at the first start
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "tls-cert.pem"))
	cfg := config{state: dir}
	now := time.Now()
	install := func(in []byte) (string, error) {
		var msg bytes.Buffer
		err := command(cfg, []string{"cert", "install"}, bytes.NewReader(in), &msg)
		return msg.String(), err
	}
	unchanged := func(what string) {
		t.Helper()
		if b, _ := os.ReadFile(filepath.Join(dir, "tls-cert.pem")); !bytes.Equal(b, before) {
			t.Errorf("%s: the certificate was changed", what)
		}
	}
	k1, c1 := testPair(t, elliptic.P256(), "con-ng.example.lan", now.Add(-time.Hour), now.AddDate(0, 0, 90))
	k2, c2 := testPair(t, elliptic.P256(), "other.example.lan", now.Add(-time.Hour), now.AddDate(0, 0, 90))
	kOld, cOld := testPair(t, elliptic.P256(), "con-ng.example.lan", now.AddDate(0, 0, -100), now.AddDate(0, 0, -10))
	kSmall, cSmall := testPair(t, elliptic.P224(), "con-ng.example.lan", now.Add(-time.Hour), now.AddDate(0, 0, 90))
	for what, in := range map[string][]byte{
		"a key that is not the certificate's": append(append([]byte{}, k2...), c1...),
		"an expired certificate":              append(append([]byte{}, kOld...), cOld...),
		"no key":                              c1,
		"no certificate":                      k1,
		"two keys":                            append(append(append([]byte{}, k1...), k2...), c1...),
		"a P-224 key":                         append(append([]byte{}, kSmall...), cSmall...),
		"not PEM":                             []byte("hello\n"),
		"nothing":                             nil,
	} {
		if _, err := install(in); err == nil {
			t.Errorf("%s: installed", what)
		}
		unchanged(what)
	}
	_ = c2
	// The key and the chain, in either order.
	out, err := install(append(append(append([]byte{}, c1...), k1...), c2...))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "con-ng.example.lan") || !strings.Contains(out, now.AddDate(0, 0, 90).UTC().Format("2006-01-02")) {
		t.Errorf("what it says: %q", out)
	}
	pair, err := loadPair(filepath.Join(dir, "tls-cert.pem"), filepath.Join(dir, "tls-key.pem"))
	if err != nil {
		t.Fatalf("the installed pair: %v", err)
	}
	if leaf, _ := x509.ParseCertificate(pair.Certificate[0]); leaf.Subject.CommonName != "con-ng.example.lan" || len(pair.Certificate) != 2 {
		t.Errorf("installed: %s, %d certificates", leaf.Subject.CommonName, len(pair.Certificate))
	}
	if fi, _ := os.Stat(filepath.Join(dir, "tls-key.pem")); fi.Mode().Perm() != 0o600 {
		t.Errorf("the key's mode: %v", fi.Mode().Perm())
	}
	// show: the names and the end of the certificate in force.
	var msg bytes.Buffer
	if err := command(cfg, []string{"cert", "show"}, nil, &msg); err != nil || !strings.Contains(msg.String(), "con-ng.example.lan") ||
		!strings.Contains(msg.String(), "days left") {
		t.Errorf("show: %q %v", msg.String(), err)
	}
	// Too much on standard input.
	if _, err := install(bytes.Repeat([]byte("a"), 200<<10)); err == nil {
		t.Error("200 KB: installed")
	}
}

// The web server takes a new certificate within seconds, without a restart; one that
// cannot be read leaves the one in use.
func TestCertReload(t *testing.T) {
	dir := stateDir(t, false)
	first, err := loadOrMakeCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	src := newCertSource(dir, first, 0)
	got, _ := src.get(nil)
	if !bytes.Equal(got.Certificate[0], first.Certificate[0]) {
		t.Fatal("not the first certificate")
	}
	now := time.Now()
	k, c := testPair(t, elliptic.P256(), "con-ng.example.lan", now.Add(-time.Hour), now.AddDate(0, 0, 90))
	if err := command(config{state: dir}, []string{"cert", "install"}, bytes.NewReader(append(k, c...)), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	got, _ = src.get(nil)
	if leaf, _ := x509.ParseCertificate(got.Certificate[0]); leaf.Subject.CommonName != "con-ng.example.lan" {
		t.Errorf("after the install: %s", leaf.Subject.CommonName)
	}
	os.WriteFile(filepath.Join(dir, "tls-cert.pem"), []byte("broken"), 0o600)
	again, _ := src.get(nil)
	if !bytes.Equal(again.Certificate[0], got.Certificate[0]) {
		t.Error("a broken file replaced the certificate in use")
	}
	var _ tls.Certificate = *again
}

// An install cut off between the key and the certificate (a full disk, power lost, the
// command killed) must not keep the service from starting: the pair in force before the
// install is kept, and a start that finds the two files not matching uses it.
func TestCertInstallCutOff(t *testing.T) {
	dir := stateDir(t, false)
	first, err := loadOrMakeCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	k, c := testPair(t, elliptic.P256(), "con-ng.example.lan", now.Add(-time.Hour), now.AddDate(0, 0, 90))
	if err := command(config{state: dir}, []string{"cert", "install"}, bytes.NewReader(append(k, c...)), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"tls-key.pem.prev", "tls-cert.pem.prev"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("the pair before the install was not kept: %v", err)
		}
	}
	// The next install cut off after the key: a new key, the old certificate.
	k2, _ := testPair(t, elliptic.P256(), "con-ng.example.lan", now.Add(-time.Hour), now.AddDate(0, 0, 90))
	os.WriteFile(filepath.Join(dir, "tls-key.pem"), k2, 0o600)
	got, err := loadOrMakeCert(dir)
	if err != nil {
		t.Fatalf("a start after a cut-off install: %v", err)
	}
	if !bytes.Equal(got.Certificate[0], first.Certificate[0]) {
		t.Error("the start did not use the pair kept from before the install")
	}
	// Nothing to fall back to: still an error, the files left alone.
	os.Remove(filepath.Join(dir, "tls-key.pem.prev"))
	if _, err := loadOrMakeCert(dir); err == nil {
		t.Error("a mismatched pair with nothing kept: no error")
	}
}

// What con-cert says about a certificate goes to a terminal as root: control characters in
// its names (a certificate the service account wrote itself) are not passed on.
func TestCertShowNoEscapes(t *testing.T) {
	dir := stateDir(t, false)
	now := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, c := pairPEM(t, key, "evil\x1b[2J\x07.example.lan", now.Add(-time.Hour), now.AddDate(0, 0, 90))
	os.WriteFile(filepath.Join(dir, "tls-key.pem"), k, 0o600)
	os.WriteFile(filepath.Join(dir, "tls-cert.pem"), c, 0o600)
	var msg bytes.Buffer
	if err := command(config{state: dir}, []string{"cert", "show"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	for _, b := range msg.Bytes() {
		if b != '\n' && (b < 0x20 || b == 0x7f) {
			t.Fatalf("a control character (%#x) in what it says: %q", b, msg.String())
		}
	}
	if !strings.Contains(msg.String(), "evil") {
		t.Errorf("the name is not shown at all: %q", msg.String())
	}
}
