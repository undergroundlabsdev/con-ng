// SPDX-License-Identifier: GPL-2.0-only

package cryptocfg

import (
	"crypto/tls"
	"fmt"
	"os"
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
	if err != nil {
		c = Default()
	}
	return &Live{path: path, every: every, cur: c, stamp: stampOf(path), checked: time.Now()}, err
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

// tls12Suites are the TLS 1.2 suites offered when TLS 1.2 is on: forward secret, AES-GCM.
var tls12Suites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}

// ForClient is a tls.Config's GetConfigForClient: base with the versions and groups in
// force.
func (l *Live) ForClient(base *tls.Config) func(*tls.ClientHelloInfo) (*tls.Config, error) {
	return func(*tls.ClientHelloInfo) (*tls.Config, error) {
		c := l.Get()
		cfg := base.Clone()
		cfg.GetConfigForClient = nil
		cfg.MinVersion, cfg.MaxVersion = c.MinVersion(), tls.VersionTLS13
		cfg.CurvePreferences = c.Curves()
		cfg.CipherSuites = tls12Suites
		return cfg, nil
	}
}
