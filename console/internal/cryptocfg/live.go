// SPDX-License-Identifier: GPL-2.0-only

package cryptocfg

import (
	"crypto"
	"crypto/rsa"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"slices"
	"sync"
	"time"
)

// Live is the choice in force: the web server's TLS asks it at every handshake, the web UI
// changes it. The file is looked at again at most every so often, so that a change made to
// it directly (con-crypto, a settings restore) is taken too.
type Live struct {
	path  string
	every time.Duration

	mu      sync.Mutex
	cur     Config
	stamp   string
	checked time.Time
}

// NewLive loads the choice kept at path (the defaults if there is none). A damaged file
// gives the defaults and the error: the web UI must start all the same.
func NewLive(path string, every time.Duration) (*Live, error) {
	c, err := Load(path)
	stamp := stampOf(path)
	if err != nil { // looked at again: a read may have failed just this once
		c, stamp = Default(), "?"
	}
	return &Live{path: path, every: every, cur: c, stamp: stamp, checked: time.Now()}, err
}

func stampOf(path string) string {
	fi, err := os.Lstat(path)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d.%d", fi.ModTime().UnixNano(), fi.Size())
}

// Get is the choice in force. A file that cannot be read leaves the last good choice.
func (l *Live) Get() Config {
	l.mu.Lock()
	defer l.mu.Unlock()
	if time.Since(l.checked) >= l.every {
		l.checked = time.Now()
		if st := stampOf(l.path); st != l.stamp {
			if c, err := Load(l.path); err == nil {
				l.cur, l.stamp = c, st
			}
		}
	}
	return l.cur
}

// Refresh looks at the file now, whenever that was last done: with no error, what it holds is
// in force from here on. A file that cannot be read leaves the last good choice.
func (l *Live) Refresh() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := stampOf(l.path)
	c, err := Load(l.path)
	if err != nil {
		return err
	}
	l.cur, l.stamp, l.checked = c, st, time.Now()
	return nil
}

// Set keeps a new choice and puts it in force.
func (l *Live) Set(c Config) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := Save(l.path, c); err != nil {
		return err
	}
	l.cur, l.stamp, l.checked = c.Normal(), stampOf(l.path), time.Now()
	return nil
}

// suitesFor are the suites for a client offering these, with a certificate of this kind (rsa,
// else ECDSA): the ones chosen, AES-256 first. Go (patched) keeps that order for TLS 1.3, but
// on TLS 1.2 takes AES-128 first whatever the order; so a client with AES-256 on TLS 1.2 for
// the unit's certificate is not given AES-128 there. Else a browser would come with AES-128,
// and would use it for as long as it is on.
func (c Config) suitesFor(offered []uint16, rsa bool) []uint16 {
	suites := c.Suites()
	strong, weak := tlsSuites["AES-256-GCM"][1], tlsSuites["AES-128-GCM"][1:]
	if rsa {
		strong = tlsSuites["AES-256-GCM"][2]
	}
	if !slices.Contains(suites, strong) || !slices.Contains(offered, strong) {
		return suites
	}
	return slices.DeleteFunc(suites, func(s uint16) bool { return slices.Contains(weak, s) })
}

// rsaCert: the certificate base has for this hello is an RSA one.
func rsaCert(base *tls.Config, hello *tls.ClientHelloInfo) bool {
	var cert *tls.Certificate
	if base.GetCertificate != nil {
		cert, _ = base.GetCertificate(hello)
	}
	if cert == nil && len(base.Certificates) > 0 {
		cert = &base.Certificates[0]
	}
	if cert == nil {
		return false
	}
	key, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return false
	}
	_, ok = key.Public().(*rsa.PublicKey)
	return ok
}

// Offer is what of the unit's catalog a client's hello offered.
type Offer struct {
	Groups []tls.CurveID
	Suites []uint16
}

// offerOf keeps no more of a hello than the catalog has, however long it is.
func offerOf(hello *tls.ClientHelloInfo) *Offer {
	o := &Offer{}
	for _, g := range Groups {
		if id := curveIDs[g.Name]; slices.Contains(hello.SupportedCurves, id) {
			o.Groups = append(o.Groups, id)
		}
	}
	for _, s := range Default().Suites() {
		if slices.Contains(hello.CipherSuites, s) {
			o.Suites = append(o.Suites, s)
		}
	}
	return o
}

// ForClient is a tls.Config's GetConfigForClient: base with the versions, groups and ciphers
// in force. note, if not nil, is told what the client on a connection offered.
func (l *Live) ForClient(base *tls.Config, note func(net.Conn, *Offer)) func(*tls.ClientHelloInfo) (*tls.Config, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if note != nil {
			note(hello.Conn, offerOf(hello))
		}
		c := l.Get()
		cfg := base.Clone()
		cfg.GetConfigForClient = nil
		cfg.MinVersion, cfg.MaxVersion = c.MinVersion(), tls.VersionTLS13
		cfg.CurvePreferences = c.Curves()
		cfg.CipherSuites = c.suitesFor(hello.CipherSuites, rsaCert(base, hello))
		return cfg, nil
	}
}
