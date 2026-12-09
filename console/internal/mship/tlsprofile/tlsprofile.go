// SPDX-License-Identifier: GPL-2.0-only

// Package tlsprofile is the TLS profile of the link between a unit and
// mothership: TLS 1.3 only, SecP384r1MLKEM1024 key exchange, AES-256-GCM, ML-DSA-87
// certificates. Check is made on both ends after every handshake.
//
// The suite restriction needs the patched Go toolchain (make go-patched):
// stock Go ignores Config.CipherSuites for TLS 1.3.
package tlsprofile

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"slices"
)

// Groups are the key exchange groups of the link: the hybrid SecP384r1MLKEM1024 only.
var Groups = []tls.CurveID{tls.SecP384r1MLKEM1024}

// Suite is the only cipher suite of the link.
const Suite = tls.TLS_AES_256_GCM_SHA384

// Server is the listening end's configuration. A client certificate is not
// required (enrolment has none) but is verified against clientCAs if given. No
// session tickets are issued: units never resume a session.
func Server(cert tls.Certificate, clientCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		Certificates:           []tls.Certificate{cert},
		ClientCAs:              clientCAs,
		ClientAuth:             tls.VerifyClientCertIfGiven,
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       slices.Clone(Groups),
		CipherSuites:           []uint16{Suite},
		SessionTicketsDisabled: true,
	}
}

// Client is the dialling end's configuration; cert is nil for enrolment.
func Client(cert *tls.Certificate, roots *x509.CertPool, serverName string) *tls.Config {
	c := &tls.Config{
		RootCAs:          roots,
		ServerName:       serverName,
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: slices.Clone(Groups),
		CipherSuites:     []uint16{Suite},
	}
	if cert != nil {
		c.Certificates = []tls.Certificate{*cert}
	}
	return c
}

// Check returns nil only if the connection is TLS 1.3 with Suite, a group in
// Groups, and (if the peer sent certificates) ML-DSA-87 leaf keys.
func Check(cs tls.ConnectionState) error {
	if cs.Version != tls.VersionTLS13 {
		return fmt.Errorf("link is not TLS 1.3 (version %#x)", cs.Version)
	}
	if cs.CipherSuite != Suite {
		return fmt.Errorf("link suite is %s, not %s", tls.CipherSuiteName(cs.CipherSuite), tls.CipherSuiteName(Suite))
	}
	if !slices.Contains(Groups, cs.CurveID) {
		return fmt.Errorf("link key exchange group is %s, not %s", cs.CurveID, Groups[0])
	}
	if len(cs.PeerCertificates) > 0 {
		if k, ok := cs.PeerCertificates[0].PublicKey.(*mldsa.PublicKey); !ok || k.Parameters() != mldsa.MLDSA87() {
			return fmt.Errorf("peer certificate key is %T, not ML-DSA-87", cs.PeerCertificates[0].PublicKey)
		}
	}
	return nil
}
