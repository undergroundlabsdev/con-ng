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
	"syscall"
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
	if _, _, err := loadOrMakeCert(dir); err != nil { // the unit's own, made at the first start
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
	first, _, err := loadOrMakeCert(dir)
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
	first, _, err := loadOrMakeCert(dir)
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
	got, note, err := loadOrMakeCert(dir)
	if err != nil {
		t.Fatalf("a start after a cut-off install: %v", err)
	}
	if !bytes.Equal(got.Certificate[0], first.Certificate[0]) {
		t.Error("the start did not use the pair kept from before the install")
	}
	if !strings.Contains(note, "before the last install") {
		t.Errorf("the start says %q", note)
	}
	// Nothing to fall back to: a new pair, and what was there kept beside it.
	os.Remove(filepath.Join(dir, "tls-key.pem.prev"))
	if _, note, err := loadOrMakeCert(dir); err != nil || !strings.Contains(note, "self-signed") {
		t.Errorf("a mismatched pair with nothing kept: %v, %q", err, note)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "tls-key.pem.damaged")); !bytes.Equal(b, k2) {
		t.Error("the key that was there is not kept")
	}
}

// One half of the pair, or a damaged one: the service starts with a new self-signed pair,
// which stays, says so, and keeps what was there.
func TestHalfOrDamagedPairIsReplaced(t *testing.T) {
	for name, spoil := range map[string]func(dir string){
		"no certificate":  func(dir string) { os.Remove(filepath.Join(dir, "tls-cert.pem")) },
		"no key":          func(dir string) { os.Remove(filepath.Join(dir, "tls-key.pem")) },
		"empty key":       func(dir string) { os.Truncate(filepath.Join(dir, "tls-key.pem"), 0) },
		"cut certificate": func(dir string) { os.Truncate(filepath.Join(dir, "tls-cert.pem"), 100) },
		"both not a pair": func(dir string) { os.WriteFile(filepath.Join(dir, "tls-key.pem"), []byte("not a key"), 0o600) },
		"only a .prev half": func(dir string) {
			os.Rename(filepath.Join(dir, "tls-cert.pem"), filepath.Join(dir, "tls-cert.pem.prev"))
		},
	} {
		dir := stateDir(t, false)
		old, note, err := loadOrMakeCert(dir)
		if err != nil || note != "" {
			t.Fatalf("the first start: %v, note %q", err, note)
		}
		spoil(dir)
		key, _ := os.ReadFile(filepath.Join(dir, "tls-key.pem"))
		got, note, err := loadOrMakeCert(dir)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !strings.Contains(note, "self-signed") || bytes.Equal(got.Certificate[0], old.Certificate[0]) {
			t.Errorf("%s: note %q", name, note)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, "tls-key.pem.damaged")); !bytes.Equal(b, key) {
			t.Errorf("%s: the key that was there is not kept", name)
		}
		again, note, err := loadOrMakeCert(dir)
		if err != nil || note != "" || !bytes.Equal(again.Certificate[0], got.Certificate[0]) {
			t.Errorf("%s: the next start: %v, note %q, the same certificate %v", name, err, note, err == nil && bytes.Equal(again.Certificate[0], got.Certificate[0]))
		}
	}
}

// Files that are there but cannot be read (a bad sector, no descriptors left) say nothing of
// what is in them: they are left alone, and the service runs with a certificate of this run.
func TestUnreadablePairIsLeftAlone(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	dir := stateDir(t, false)
	if _, _, err := loadOrMakeCert(dir); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "tls-key.pem")
	before, _ := os.ReadFile(key)
	os.Chmod(key, 0)
	if _, note, err := loadOrMakeCert(dir); err != nil || !strings.Contains(note, "until the next start") {
		t.Errorf("%v, note %q", err, note)
	}
	os.Chmod(key, 0o600)
	if after, _ := os.ReadFile(key); !bytes.Equal(before, after) {
		t.Error("a key that could not be read was replaced")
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

// A read that fails in passing never retires a good pair, whenever the file can be read again.
func TestPassingReadErrorKeepsThePair(t *testing.T) {
	dir := stateDir(t, false)
	if _, _, err := loadOrMakeCert(dir); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "tls-key.pem")
	want, _ := os.ReadFile(key)
	n := 0
	real := readPart
	defer func() { readPart = real }()
	for fails := 1; fails <= 4; fails++ {
		n = 0
		readPart = func(p string) ([]byte, error) {
			if n++; n == fails {
				return nil, syscall.EIO
			}
			return real(p)
		}
		if _, _, err := loadOrMakeCert(dir); err != nil {
			t.Fatalf("read %d fails: %v", fails, err)
		}
		if got, _ := os.ReadFile(key); !bytes.Equal(got, want) {
			t.Fatalf("read %d fails: a good key was replaced", fails)
		}
		if _, err := os.Lstat(key + ".damaged"); err == nil {
			t.Fatalf("read %d fails: a good key was set aside", fails)
		}
	}
}

// With no room for a new pair what is there stays where it is, at every start.
func TestFullFlashKeepsTheKey(t *testing.T) {
	dir := stateDir(t, false)
	key, cert := filepath.Join(dir, "tls-key.pem"), filepath.Join(dir, "tls-cert.pem")
	os.WriteFile(key, []byte("the owner's key"), 0o600)
	real := writePart
	defer func() { writePart = real }()
	for part := 1; part <= 2; part++ {
		n := 0
		writePart = func(p string, data []byte, mode os.FileMode) error {
			if n++; n < part {
				return real(p, data, mode)
			}
			real(p, nil, mode)
			return syscall.ENOSPC
		}
		for range 3 {
			n = 0
			if _, note, err := loadOrMakeCert(dir); err != nil || !strings.Contains(note, "until the next start") {
				t.Fatalf("full: %v, note %q", err, note)
			}
			if b, _ := os.ReadFile(key); string(b) != "the owner's key" {
				t.Fatalf("full: the key is %q", b)
			}
			if left, _ := os.ReadDir(dir); len(left) != 1 {
				t.Fatalf("full: left %v", left)
			}
		}
	}
	writePart = real
	if _, note, err := loadOrMakeCert(dir); err != nil || !strings.Contains(note, "a new self-signed one was made") {
		t.Fatalf("room again: %v, note %q", err, note)
	}
	// Damaged again, and again: the first copy is never overwritten; an empty file is not kept.
	os.WriteFile(key, nil, 0o600)
	loadOrMakeCert(dir)
	os.WriteFile(key, []byte("another"), 0o600)
	loadOrMakeCert(dir)
	if b, _ := os.ReadFile(key + ".damaged"); string(b) != "the owner's key" {
		t.Errorf("the first copy is now %q", b)
	}
	if b, _ := os.ReadFile(key + ".damaged2"); string(b) != "another" {
		t.Errorf("the second copy is %q", b)
	}
	if _, err := loadPair(cert, key); err != nil {
		t.Error(err)
	}
}

// A certificate made while the clock is not set (a dead battery: 1970) is valid once it is.
func TestSelfSignedBeforeTheClockIsSet(t *testing.T) {
	defer func() { certNow = time.Now }()
	set := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct{ now, from, to time.Time }{
		{time.Unix(100, 0), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2040, 12, 31, 23, 59, 59, 0, time.UTC)},
		{set, set.Add(-24 * time.Hour), set.AddDate(10, 0, 0)},
	} {
		certNow = func() time.Time { return c.now }
		certPEM, _, err := selfSigned()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := pem.Decode(certPEM)
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if !cert.NotBefore.Equal(c.from) || !cert.NotAfter.Equal(c.to) {
			t.Errorf("made at %v: valid from %v to %v, want %v to %v", c.now, cert.NotBefore, cert.NotAfter, c.from, c.to)
		}
	}
}
