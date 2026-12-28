// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/cryptocfg"
	"con-ng/console/internal/systems"
)

func TestProxiedWanted(t *testing.T) {
	store, err := systems.Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mark := filepath.Join(t.TempDir(), "proxied")
	there := func(want bool, when string) {
		t.Helper()
		if _, err := os.Stat(mark); (err == nil) != want {
			t.Errorf("%s: the mark is there: %v", when, err == nil)
		}
	}
	os.WriteFile(mark, nil, 0o600) // a former run's
	proxiedWanted(store, mark, t.Logf)
	there(false, "no systems")
	set := func(d systems.Def) {
		t.Helper()
		if err := store.Set(d, "test"); err != nil {
			t.Fatal(err)
		}
	}
	set(systems.Def{N: 101, Name: "router", Host: "192.0.2.1", Username: "admin", TCPPort: 22})
	there(false, "one by SSH")
	set(systems.Def{N: 102, Name: "page", Host: "192.0.2.2", TCPPort: 80, Protocol: systems.WebTCP})
	there(true, "a web page")
	if err := store.Remove(102, "test"); err != nil {
		t.Fatal(err)
	}
	there(false, "removed")
}

func TestTLSOf(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := cryptocfg.Default()
	got, err := tlsOf(&tls.Certificate{Certificate: [][]byte{{1}, {2}}, PrivateKey: key}, c)
	if err != nil || strings.Count(got.Cert, "BEGIN CERTIFICATE") != 2 || !strings.HasPrefix(got.Key, "-----BEGIN "+"PRIVATE KEY") || !got.AES128 || got.TLS12 {
		t.Errorf("%v %v %v %v", err, strings.Count(got.Cert, "BEGIN"), got.AES128, got.TLS12)
	}
	c.TLSCiphers, c.TLS12 = []string{"AES-256-GCM"}, true
	if got, _ = tlsOf(&tls.Certificate{PrivateKey: key}, c); got.AES128 || !got.TLS12 {
		t.Error("the settings are not taken over")
	}
}
