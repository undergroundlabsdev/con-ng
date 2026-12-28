// SPDX-License-Identifier: GPL-2.0-only

package main

// The web UI's certificate: the one the unit makes for itself at the first start, or one
// installed with con-cert (cert install), such as acme.sh's deploy hook sends over SSH
// (usr/share/con-ng/acme/conng.sh). The web server takes a new one within seconds, without
// a restart.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/safefile"
)

// maxCertInput bounds what cert install reads: a key and a chain of a few certificates.
const maxCertInput = 64 << 10

const (
	tlsKeyFile  = "tls-key.pem"
	tlsCertFile = "tls-cert.pem"
	// The pair in force before the last install: a start that finds the two files not
	// matching (an install cut off between them) uses it.
	tlsKeyPrev  = "tls-key.pem.prev"
	tlsCertPrev = "tls-cert.pem.prev"
)

func certCommand(cfg config, args []string, in io.Reader, msg io.Writer) error {
	switch {
	case len(args) == 1 && args[0] == "install":
		return certInstall(cfg.state, in, time.Now(), msg)
	case len(args) == 1 && args[0] == "show":
		return certShow(cfg.state, time.Now(), cfg.answers(msg))
	}
	return errors.New("usage: con-cert show | install (the private key and the full chain, PEM, on standard input)")
}

// certInstall reads a private key and a certificate chain (PEM blocks, in any order, the
// server's certificate first among the certificates) and makes them the web UI's, after
// checking them whole: one key, the first certificate's; valid now; a key the web server's
// TLS takes (ECDSA P-256 or P-384, RSA of 2048 bits or more). Anything wrong changes
// nothing.
func certInstall(dir string, in io.Reader, now time.Time, msg io.Writer) error {
	if in == nil {
		return errors.New("cert install: the key and the chain go on standard input")
	}
	data, err := io.ReadAll(io.LimitReader(in, maxCertInput+1))
	if err != nil {
		return err
	}
	if len(data) > maxCertInput {
		return fmt.Errorf("cert install: more than %d KB on standard input", maxCertInput>>10)
	}
	var keyPEM, chainPEM []byte
	keys := 0
	for rest := data; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		switch b.Type {
		case "CERTIFICATE":
			chainPEM = append(chainPEM, pem.EncodeToMemory(b)...)
		case "PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY":
			keys++
			keyPEM = pem.EncodeToMemory(b)
		default:
			return fmt.Errorf("cert install: a PEM block %q: only the private key and certificates may be sent", b.Type)
		}
	}
	if keys != 1 {
		return fmt.Errorf("cert install: %d private keys, want one", keys)
	}
	if len(chainPEM) == 0 {
		return errors.New("cert install: no certificate")
	}
	pair, err := tls.X509KeyPair(chainPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("cert install: the key and the certificate do not go together: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("cert install: %w", err)
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return fmt.Errorf("cert install: the certificate is valid from %s to %s, not now (%s)",
			leaf.NotBefore.Format(time.DateOnly), leaf.NotAfter.Format(time.DateOnly), now.Format(time.DateOnly))
	}
	switch k := leaf.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return fmt.Errorf("cert install: an ECDSA key on %s: the web server takes P-256 or P-384", k.Curve.Params().Name)
		}
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return fmt.Errorf("cert install: an RSA key of %d bits: at least 2048", k.N.BitLen())
		}
	default:
		return fmt.Errorf("cert install: a %T key: the web server takes ECDSA (P-256, P-384) or RSA", k)
	}
	keyPath, certPath := filepath.Join(dir, tlsKeyFile), filepath.Join(dir, tlsCertFile)
	// The pair in force kept first, then both new files written whole, and only then put in
	// place, the key first: until the certificate follows, the web server finds a pair that
	// does not go together and keeps the one it has; a start in between uses the kept pair.
	if _, err := loadPair(certPath, keyPath); err == nil {
		kb, kerr := safefile.Read(keyPath)
		cb, cerr := safefile.Read(certPath)
		if kerr == nil && cerr == nil {
			if err := writeOwned(filepath.Join(dir, tlsKeyPrev), kb); err != nil {
				return err
			}
			if err := writeOwned(filepath.Join(dir, tlsCertPrev), cb); err != nil {
				return err
			}
		}
	}
	if err := writeOwned(keyPath+".new", keyPEM); err != nil {
		return err
	}
	defer os.Remove(keyPath + ".new")
	if err := writeOwned(certPath+".new", chainPEM); err != nil {
		return err
	}
	defer os.Remove(certPath + ".new")
	if err := safefile.Rename(keyPath+".new", keyPath); err != nil {
		return err
	}
	if err := safefile.Rename(certPath+".new", certPath); err != nil {
		// The old key back, if it was kept: the pair in force stays a pair.
		if kb, kerr := safefile.Read(filepath.Join(dir, tlsKeyPrev)); kerr == nil {
			writeOwned(keyPath, kb)
		}
		return err
	}
	fmt.Fprintf(msg, "installed: %s, issued by %s, until %s; the web UI uses it within seconds\n",
		certNames(leaf), printable(leaf.Issuer.CommonName), leaf.NotAfter.Format(time.DateOnly))
	return nil
}

// certShow says what the web UI's certificate is and when it ends.
func certShow(dir string, now time.Time, msg io.Writer) error {
	data, err := safefile.Read(filepath.Join(dir, tlsCertFile))
	if err != nil {
		return err
	}
	b, _ := pem.Decode(data)
	if b == nil || b.Type != "CERTIFICATE" {
		return errors.New("cert show: the certificate file holds no certificate")
	}
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return err
	}
	fmt.Fprintf(msg, "%s\nissued by %s\nvalid from %s until %s (%d days left)\n", certNames(leaf), printable(leaf.Issuer.CommonName),
		leaf.NotBefore.Format(time.DateOnly), leaf.NotAfter.Format(time.DateOnly), int(leaf.NotAfter.Sub(now).Hours()/24))
	return nil
}

func certNames(c *x509.Certificate) string {
	names := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	if len(names) == 0 {
		return printable(c.Subject.CommonName)
	}
	return printable(strings.Join(names, ", "))
}

// printable: a name from a certificate as it may go to a terminal: anything but printable
// ASCII shown as "?" (a certificate may carry control characters in its names).
func printable(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			b[i] = '?'
		}
	}
	return string(b)
}

// certSource gives the web server its certificate, read again when the files change
// (looked at every so often): a certificate installed while the service runs is used for
// the next connections. A pair that cannot be read leaves the one in use.
type certSource struct {
	dir   string
	every time.Duration

	mu      sync.Mutex
	cert    *tls.Certificate
	checked time.Time
	stamp   string // the files as they were when cert, or a pair that failed, was read
}

func newCertSource(dir string, first tls.Certificate, every time.Duration) *certSource {
	s := &certSource{dir: dir, every: every, cert: &first, checked: time.Now()}
	s.stamp = s.stampNow()
	return s
}

func (s *certSource) stampNow() string {
	var b strings.Builder
	for _, f := range []string{tlsKeyFile, tlsCertFile} {
		if fi, err := os.Lstat(filepath.Join(s.dir, f)); err == nil {
			fmt.Fprintf(&b, "%d.%d ", fi.ModTime().UnixNano(), fi.Size())
		}
	}
	return b.String()
}

// get is the TLS configuration's GetCertificate.
func (s *certSource) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.checked) >= s.every {
		s.checked = time.Now()
		if st := s.stampNow(); st != s.stamp {
			s.stamp = st
			if c, err := loadPair(filepath.Join(s.dir, tlsCertFile), filepath.Join(s.dir, tlsKeyFile)); err == nil {
				s.cert = &c
			}
		}
	}
	return s.cert, nil
}
