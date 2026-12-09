// SPDX-License-Identifier: GPL-2.0-only

// Package ca is mothership's private certificate authority. Everything it signs
// is ML-DSA-87: its own certificate, mothership's TLS server certificate, each
// unit's client certificate and the units' databases.
package ca

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"con-ng/console/internal/safefile"
)

const (
	certFile = "ca-cert.pem"
	keyFile  = "ca-key.pem"

	// clockAllowance is how far back every certificate's NotBefore is put, for
	// clocks that run behind.
	clockAllowance = 5 * time.Minute

	unitCertLife   = 90 * 24 * time.Hour
	serverCertLife = 365 * 24 * time.Hour
	caCertYears    = 20
)

var unitIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// CA is an opened authority: its certificate and private key.
type CA struct {
	cert *x509.Certificate
	der  []byte
	key  *mldsa.PrivateKey
}

// NewKey makes an ML-DSA-87 key.
func NewKey() (*mldsa.PrivateKey, error) { return mldsa.GenerateKey(mldsa.MLDSA87()) }

// KeyPEM encodes a key as PKCS #8 in a PEM "PRIVATE KEY" block.
func KeyPEM(k *mldsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseKeyPEM is the reverse of KeyPEM; it accepts only an ML-DSA-87 key.
func ParseKeyPEM(data []byte) (*mldsa.PrivateKey, error) {
	b, _ := pem.Decode(data)
	if b == nil || b.Type != "PRIVATE KEY" {
		return nil, errors.New("no PRIVATE KEY block")
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	mk, ok := k.(*mldsa.PrivateKey)
	if !ok || mk.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, errors.New("the key is not ML-DSA-87")
	}
	return mk, nil
}

// NewCSR makes a certificate request for k with the common name name.
func NewCSR(k *mldsa.PrivateKey, name string) ([]byte, error) {
	return x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, k)
}

func serial() (*big.Int, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	b[0] &= 0x7f // positive (127 random bits)
	return new(big.Int).SetBytes(b), nil
}

// Create makes a new CA in dir (created 0700 if missing), valid for 20 years
// from now. It refuses if either CA file already exists.
func Create(dir string, now time.Time) (*CA, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	for _, n := range []string{certFile, keyFile} {
		if _, err := os.Lstat(filepath.Join(dir, n)); err == nil {
			return nil, fmt.Errorf("%s already exists", filepath.Join(dir, n))
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	key, err := NewKey()
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: "mothership CA"},
		NotBefore:             now.Add(-clockAllowance),
		NotAfter:              now.AddDate(caCertYears, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
	if err != nil {
		return nil, err
	}
	kp, err := KeyPEM(key)
	if err != nil {
		return nil, err
	}
	if err := safefile.Write(filepath.Join(dir, keyFile), kp, 0o600); err != nil {
		return nil, err
	}
	if err := safefile.Write(filepath.Join(dir, certFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return Open(dir)
}

// Open loads the CA in dir and checks that the key belongs to the certificate.
func Open(dir string) (*CA, error) {
	cp, err := safefile.Read(filepath.Join(dir, certFile))
	if err != nil {
		return nil, err
	}
	kp, err := safefile.Read(filepath.Join(dir, keyFile))
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(cp)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, errors.New("no CERTIFICATE block in " + certFile)
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := ParseKeyPEM(kp)
	if err != nil {
		return nil, err
	}
	if !cert.IsCA || !key.PublicKey().Equal(cert.PublicKey) {
		return nil, errors.New("the CA key is not the CA certificate's, or the certificate is not a CA")
	}
	return &CA{cert: cert, der: b.Bytes, key: key}, nil
}

// Cert is the CA certificate.
func (c *CA) Cert() *x509.Certificate { return c.cert }

// Pool is a pool holding only the CA certificate.
func (c *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.cert)
	return p
}

// Fingerprint is the SHA-256 of the certificate's DER in lowercase hex, in
// sixteen groups of four digits joined by colons.
func Fingerprint(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	s := hex.EncodeToString(h[:])
	parts := make([]string, 0, 16)
	for i := 0; i < len(s); i += 4 {
		parts = append(parts, s[i:i+4])
	}
	return strings.Join(parts, ":")
}

// RenewDue says whether c is due for renewal at now: from half its life on (day 45 of a
// unit's 90, day 182.5 of a server certificate's 365).
func RenewDue(c *x509.Certificate, now time.Time) bool {
	return !now.Before(c.NotBefore.Add(c.NotAfter.Sub(c.NotBefore) / 2))
}

// ServerCert makes a new key and a one-year server certificate issued to the mothership's
// ID alone, with the CA certificate after it in the chain: CN = id, the one URI SAN
// con-ng:mothership:<id>, ServerAuth only. It has no IP address and no DNS name: units
// check the CA and the ID, never the address dialled.
func (c *CA) ServerCert(id string, now time.Time) (tls.Certificate, error) {
	if id == "" {
		return tls.Certificate{}, errors.New("no ID for the server certificate")
	}
	key, err := NewKey()
	if err != nil {
		return tls.Certificate{}, err
	}
	sn, err := serial()
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: id},
		NotBefore:             now.Add(-clockAllowance),
		NotAfter:              now.Add(serverCertLife),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{{Scheme: "con-ng", Opaque: "mothership:" + id}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, key.PublicKey(), c.key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der, c.der}, PrivateKey: key}, nil
}

// MothershipID returns the ID in the con-ng:mothership:<id> URI SAN of cert. It says false
// unless there is exactly one such SAN (unit SANs and others do not count).
func MothershipID(cert *x509.Certificate) (string, bool) {
	var id string
	n := 0
	for _, u := range cert.URIs {
		if u.Scheme == "con-ng" && strings.HasPrefix(u.Opaque, "mothership:") {
			id = strings.TrimPrefix(u.Opaque, "mothership:")
			n++
		}
	}
	if n != 1 || id == "" {
		return "", false
	}
	return id, true
}

// SignUnit issues a 90-day client certificate for the key in csrDER. The
// request's own signature is checked and its key must be ML-DSA-87. The
// certificate carries the name as CN and the URI SAN con-ng:unit:<unitID>.
func (c *CA) SignUnit(csrDER []byte, unitID, name string, now time.Time) ([]byte, error) {
	if !unitIDPattern.MatchString(unitID) {
		return nil, errors.New("bad unit id")
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, err
	}
	pk, ok := csr.PublicKey.(*mldsa.PublicKey)
	if !ok || pk.Parameters() != mldsa.MLDSA87() {
		return nil, errors.New("the request's key is not ML-DSA-87")
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("the request's signature: %w", err)
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-clockAllowance),
		NotAfter:              now.Add(unitCertLife),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{{Scheme: "con-ng", Opaque: "unit:" + unitID}},
	}
	return x509.CreateCertificate(rand.Reader, tmpl, c.cert, pk, c.key)
}

// Sign signs msg with the CA key (ML-DSA-87) under the ML-DSA context string context, which
// names what is signed: a signature made for one purpose does not verify for another.
func (c *CA) Sign(context string, msg []byte) ([]byte, error) {
	return c.key.Sign(nil, msg, &mldsa.Options{Context: context})
}

// Verify checks sig over msg, made under context, against the CA certificate's key.
func Verify(ca *x509.Certificate, context string, msg, sig []byte) error {
	pk, ok := ca.PublicKey.(*mldsa.PublicKey)
	if !ok || pk.Parameters() != mldsa.MLDSA87() {
		return errors.New("the certificate's key is not ML-DSA-87")
	}
	return mldsa.Verify(pk, msg, sig, &mldsa.Options{Context: context})
}
