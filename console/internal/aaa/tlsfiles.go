// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"con-ng/console/internal/safefile"
)

// The TLS transports' files, beside the setting (root's alone): the CA (or CAs) the
// servers' certificates must come from, and the unit's own certificate (its chain) and key
// in one file, so that they change together (TLS to an AAA server is mutual: RFC 9887,
// RFC 6614, Cisco ISE, ClearPass). A key made for a request waits in PendingKeyFile until
// its certificate comes: the setting in use keeps working meanwhile.
const (
	CAFile         = "aaa-ca.pem"
	ClientFile     = "aaa-client.pem"
	PendingKeyFile = "aaa-key.new.pem"
)

// loadTLS builds the TLS setting from the files in dir.
func loadTLS(dir string) (*tls.Config, error) {
	caPEM, err := safefile.Read(filepath.Join(dir, CAFile))
	if err != nil && !absent(filepath.Join(dir, CAFile)) {
		return nil, &unreadError{err}
	}
	if err != nil {
		return nil, errors.New("TLS needs the CA of the servers' certificates (none set)")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("the CA: no certificate in it")
	}
	both, err := readPEM(filepath.Join(dir, ClientFile))
	if IsLost(err) {
		return nil, err
	}
	if err != nil && !absent(filepath.Join(dir, ClientFile)) {
		return nil, &unreadError{err}
	}
	if err != nil {
		return nil, errors.New("TLS needs the unit's own certificate (make a request and have it signed, or give a key and certificate)")
	}
	pair, err := tls.X509KeyPair(both, both)
	if err != nil {
		return nil, fmt.Errorf("the unit's certificate: %w", err)
	}
	// Always this certificate, whatever CAs the server says it takes (a leaf pasted without
	// its intermediate would otherwise not be sent at all, and the handshake fail obscurely).
	return &tls.Config{RootCAs: pool, GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &pair, nil
	}}, nil
}

// WithTLS is c with the TLS setting from the files in dir (for a setting not yet saved).
func WithTLS(c Config, dir string) (Config, error) {
	t, err := loadTLS(dir)
	if err != nil {
		return c, err
	}
	c.TLS = t
	return c, nil
}

var (
	oidKeyUsage    = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidExtKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidClientAuth  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}
)

// MakeRequest makes a new P-384 key, kept as pending (the certificate in use stays until
// one for the new key is given), and returns a certificate request for it: the unit's host
// name and addresses in the SAN (Cisco ISE matches a device by them), and the key usage a
// TLS client certificate needs (digital signature, client authentication), for a CA that
// copies what a request asks for.
func MakeRequest(dir, host string, ips []net.IP) ([]byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	ku, _ := asn1.Marshal(asn1.BitString{Bytes: []byte{0x80}, BitLength: 1}) // digitalSignature
	eku, _ := asn1.Marshal([]asn1.ObjectIdentifier{oidClientAuth})
	tpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: host}, IPAddresses: ips,
		ExtraExtensions: []pkix.Extension{{Id: oidKeyUsage, Critical: true, Value: ku}, {Id: oidExtKeyUsage, Value: eku}}}
	if host != "" {
		tpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tpl, k)
	if err != nil {
		return nil, err
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	if err := writePrivate(filepath.Join(dir, PendingKeyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})); err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// SetCert keeps the unit's certificate (the full chain, PEM) with its key: keyPEM if given
// (a key made elsewhere), else the pending key of the last request, else the key in use
// (a renewal). Key and certificate change together, in one file. Warnings say what a
// server may refuse in it.
func SetCert(dir string, certPEM, keyPEM []byte) ([]string, error) {
	type try struct {
		key     []byte
		pending bool
	}
	var tries []try
	if keyPEM != nil {
		tries = append(tries, try{keyPEM, false})
	} else {
		var lost error
		b, err := readPEM(filepath.Join(dir, PendingKeyFile))
		if err == nil {
			tries = append(tries, try{b, true})
		}
		if IsLost(err) {
			lost = err
		}
		if b, err = readPEM(filepath.Join(dir, ClientFile)); err == nil {
			tries = append(tries, try{b, false})
		}
		if IsLost(err) {
			lost = err
		}
		if len(tries) == 0 && lost != nil {
			return nil, fmt.Errorf("%w: make a new request, or give the key with the certificate", lost)
		}
		if len(tries) == 0 {
			return nil, errors.New("the unit has no key yet: make a request first, or give the key with the certificate")
		}
	}
	var pair tls.Certificate
	var chosen try
	err := errors.New("no key")
	for _, t := range tries {
		if pair, err = tls.X509KeyPair(certPEM, t.key); err == nil {
			chosen = t
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("the certificate is not for the unit's key (nor the one just requested): %w", err)
	}
	key, pending := keyOnly(chosen.key), chosen.pending
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("the certificate ended on %s", leaf.NotAfter.Format("2006-01-02"))
	}
	var warn []string
	if now.Before(leaf.NotBefore) {
		warn = append(warn, "it is valid only from "+leaf.NotBefore.UTC().Format("2006-01-02 15:04")+" UTC (is the unit's clock right?)")
	}
	if len(leaf.ExtKeyUsage) > 0 && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		warn = append(warn, "it is not for client authentication (extended key usage): servers may refuse it")
	}
	if len(pair.Certificate) == 1 && !bytes.Equal(leaf.RawIssuer, leaf.RawSubject) {
		warn = append(warn, "no intermediate certificate with it: if the servers do not have it, paste the chain")
	}
	// As loadTLS will read it: a key among the certificates would come before the right one.
	both := append(append(bytes.Clone(bytes.TrimSpace(certPEM)), '\n'), key...)
	if _, err := tls.X509KeyPair(both, both); err != nil {
		return nil, fmt.Errorf("the certificate cannot be used as given: %w", err)
	}
	if err := writePrivate(filepath.Join(dir, ClientFile), both); err != nil {
		return nil, err
	}
	if pending {
		os.Remove(filepath.Join(dir, PendingKeyFile))
	}
	return warn, nil
}

// keyOnly is the private key's PEM block from a file that may hold certificates too.
func keyOnly(b []byte) []byte {
	var out []byte
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return out
		}
		if strings.HasSuffix(blk.Type, "PRIVATE KEY") {
			out = append(out, pem.EncodeToMemory(blk)...)
		}
	}
}

func fileExists(p string) bool { _, err := os.Lstat(p); return err == nil }

// CheckCA says whether there is a certificate in a CA (PEM).
func CheckCA(caPEM []byte) error {
	if len(caPEM) == 0 {
		return errors.New("the CA of the servers' certificates is needed (or the server's own certificate)")
	}
	if !x509.NewCertPool().AppendCertsFromPEM(caPEM) {
		return errors.New("the CA: no certificate in it (PEM, -----BEGIN CERTIFICATE-----)")
	}
	return nil
}

// SetCA keeps the CA (or CAs) the servers' certificates must come from.
func SetCA(dir string, caPEM []byte) error {
	if !x509.NewCertPool().AppendCertsFromPEM(caPEM) {
		return errors.New("no certificate in it (PEM, -----BEGIN CERTIFICATE-----)")
	}
	return writePrivate(filepath.Join(dir, CAFile), caPEM)
}

// TLSInfo describes the files, for the panel: the CA's subjects, and the unit's
// certificate (subject, names, end), "" if none.
type TLSInfo struct {
	CAs     []string `json:"cas"`
	Pending bool     `json:"pending"`  // a key made for a request, waiting for its certificate
	KeyLost string   `json:"key_lost"` // why the certificate's key cannot be read, "" if it can
	Cert    string   `json:"cert"`
	Names   []string `json:"names"`
	Expires string   `json:"expires"`
}

// Info reads the files in dir.
func Info(dir string) TLSInfo {
	var in TLSInfo
	in.CAs, in.Names = []string{}, []string{}
	if b, err := safefile.Read(filepath.Join(dir, CAFile)); err == nil {
		for {
			var blk *pem.Block
			blk, b = pem.Decode(b)
			if blk == nil {
				break
			}
			if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
				in.CAs = append(in.CAs, c.Subject.String())
			}
		}
	}
	in.Pending = fileExists(filepath.Join(dir, PendingKeyFile))
	if b, err := readPEM(filepath.Join(dir, ClientFile)); err == nil || IsLost(err) {
		of := infoOf(b)
		in.Cert, in.Names, in.Expires = of.Cert, of.Names, of.Expires
		if err != nil {
			in.KeyLost = err.Error()
		}
	}
	return in
}

// infoOf is the certificate's part of TLSInfo, of the first one in b.
func infoOf(b []byte) TLSInfo {
	in := TLSInfo{Names: []string{}}
	if blk, _ := pem.Decode(b); blk != nil {
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			in.Cert = c.Subject.String()
			in.Names = append(in.Names, c.DNSNames...)
			for _, ip := range c.IPAddresses {
				in.Names = append(in.Names, ip.String())
			}
			in.Expires = c.NotAfter.UTC().Format("2006-01-02")
		}
	}
	return in
}
