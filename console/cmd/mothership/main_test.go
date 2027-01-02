// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/guard/guardtest"
	"con-ng/console/internal/mship/ca"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/tlsprofile"
	"con-ng/console/internal/mship/uplink"
)

// ---- helpers ----

// freePort is a local TCP address nobody listens on just now, below the ports that the system
// gives to connections: another test's could take one of those before it is used.
func freePort(t *testing.T) string {
	t.Helper()
	for range 100 {
		a := fmt.Sprintf("127.0.0.1:%d", 15000+mrand.IntN(17000))
		if l, err := net.Listen("tcp", a); err == nil {
			l.Close()
			return a
		}
	}
	t.Fatal("no free port")
	return ""
}

// newConfig is a configuration over a new private state directory, with free local ports.
func newConfig(t *testing.T) config {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return config{state: dir, listen: "127.0.0.1:0", link: freePort(t), name: "127.0.0.1"}
}

func cmd(cfg config, in string, args ...string) (string, error) {
	var out bytes.Buffer
	err := command(cfg, args, strings.NewReader(in), &out)
	return out.String(), err
}

func initialised(t *testing.T) config {
	t.Helper()
	cfg := newConfig(t)
	if out, err := cmd(cfg, "", "init"); err != nil {
		t.Fatalf("init: %v (%s)", err, out)
	}
	return cfg
}

// syncBuffer is a log both the server and the test use.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type running struct {
	cfg  config
	web  string // the web UI's address
	log  *syncBuffer
	stop func() error // ends the server and returns run's error
}

// serve runs mothership on cfg until the test ends (or stop).
func serve(t *testing.T, cfg config) *running {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	logs := &syncBuffer{}
	go func() { done <- run(ctx, cfg, logs, ready) }()
	var r *running
	select {
	case web := <-ready:
		var once sync.Once
		var err error
		r = &running{cfg: cfg, web: web, log: logs, stop: func() error {
			once.Do(func() { cancel(); err = <-done })
			return err
		}}
	case err := <-done:
		cancel()
		t.Fatalf("mothership did not start: %v\n%s", err, logs)
	case <-time.After(20 * time.Second):
		cancel()
		t.Fatal("mothership did not start in 20 s")
	}
	t.Cleanup(func() {
		if err := r.stop(); err != nil {
			t.Errorf("run: %v", err)
		}
	})
	return r
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("not in 15 s: %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func readCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := pem.Decode(b)
	if p == nil || p.Type != "CERTIFICATE" {
		t.Fatalf("%s: no certificate", path)
	}
	c, err := x509.ParseCertificate(p.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func openDB(t *testing.T, cfg config) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(cfg.state, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// linkClient is a client of the link as a unit is: the link certificate is checked against
// the CA only (it names no address), at the config's clock.
func linkClient(cert *tls.Certificate, pool *x509.CertPool) *tls.Config {
	conf := tlsprofile.Client(cert, nil, "")
	conf.InsecureSkipVerify = true
	conf.VerifyConnection = func(cs tls.ConnectionState) error {
		now := time.Now()
		if conf.Time != nil {
			now = conf.Time()
		}
		_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: pool, CurrentTime: now})
		return err
	}
	return conf
}

// webClient trusts the state's web certificate only.
func webClient(t *testing.T, cfg config, tweak func(*tls.Config)) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(readCert(t, filepath.Join(cfg.state, "web-cert.pem")))
	tc := &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}
	if tweak != nil {
		tweak(tc)
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: guardtest.Transport{Transport: &http.Transport{TLSClientConfig: tc}}}
}

// ---- init and serve ----

func TestInitThenServe(t *testing.T) {
	cfg := initialised(t)
	for _, f := range []string{"ca-cert.pem", "ca-key.pem", "link-cert.pem", "link-key.pem", "web-cert.pem", "web-key.pem"} {
		fi, err := os.Stat(filepath.Join(cfg.state, f))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %04o, want 0600", f, fi.Mode().Perm())
		}
	}
	fi, err := os.Stat(filepath.Join(cfg.state, "db"))
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("db: %v %v", fi, err)
	}

	// the web certificate: ECDSA P-384, self-signed, for -name
	wc := readCert(t, filepath.Join(cfg.state, "web-cert.pem"))
	if k, ok := wc.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P384() {
		t.Fatalf("web certificate key %T, want ECDSA P-384", wc.PublicKey)
	}
	if err := wc.CheckSignature(wc.SignatureAlgorithm, wc.RawTBSCertificate, wc.Signature); err != nil || wc.Issuer.String() != wc.Subject.String() {
		t.Fatalf("web certificate not self-signed: %v", err)
	}
	if err := wc.VerifyHostname("127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if left := time.Until(wc.NotAfter); left < 300*24*time.Hour {
		t.Fatalf("web certificate valid only %v", left)
	}

	// the database: Root, administrators, generation 1, this mothership as primary
	db := openDB(t, cfg)
	db.View(func(v *store.View) {
		m := v.Meta()
		if m.Generation != 1 || m.RootID == "" || m.UnitDBVersion < 1 {
			t.Errorf("meta %+v", m)
		}
		ms := v.Motherships()
		want := store.Mothership{ID: "", Name: "127.0.0.1", Address: cfg.link, Role: "primary"}
		if len(ms) != 1 {
			t.Fatalf("motherships %+v", ms)
		}
		want.ID = ms[0].ID
		if ms[0] != want || ms[0].ID == "" {
			t.Errorf("mothership %+v, want %+v", ms[0], want)
		}
		if g := v.Groups(); len(g) != 1 || g[0].Name != "administrators" {
			t.Errorf("groups %+v", g)
		}
	})
	db.Close()

	r := serve(t, cfg)

	// /login over TLS 1.3, AES-256-GCM, a group of ours
	resp, err := webClient(t, cfg, nil).Get("https://" + r.web + "/login")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/login: %s", resp.Status)
	}
	cs := resp.TLS
	if cs.Version != tls.VersionTLS13 || cs.CipherSuite != tls.TLS_AES_256_GCM_SHA384 {
		t.Fatalf("web TLS %#x %s", cs.Version, tls.CipherSuiteName(cs.CipherSuite))
	}
	if !slices.Contains(webGroups, cs.CurveID) {
		t.Fatalf("web group %s", cs.CurveID)
	}
	// nothing else is agreed
	for what, tweak := range map[string]func(*tls.Config){
		"TLS 1.2":         func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 },
		"AES-128-GCM":     func(c *tls.Config) { c.CipherSuites = []uint16{tls.TLS_AES_128_GCM_SHA256} },
		"X25519 and P256": func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} },
	} {
		if resp, err := webClient(t, cfg, tweak).Get("https://" + r.web + "/login"); err == nil {
			resp.Body.Close()
			t.Errorf("a client offering only %s was served", what)
		}
	}
	// a browser of today: X25519MLKEM768
	resp, err = webClient(t, cfg, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768} }).Get("https://" + r.web + "/login")
	if err != nil {
		t.Fatalf("X25519MLKEM768: %v", err)
	}
	resp.Body.Close()

	// the link: our CA's server certificate for -name; a client certificate from another CA
	// is refused
	ours, err := ca.Open(cfg.state)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ca.Create(t.TempDir(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key, err := ca.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ca.NewCSR(key, "intruder")
	if err != nil {
		t.Fatal(err)
	}
	der, err := other.SignUnit(csr, "x", "intruder", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	c, err := tls.Dial("tcp", cfg.link, linkClient(&cert, ours.Pool()))
	if err != nil {
		t.Fatalf("the link's server certificate: %v", err)
	}
	defer c.Close()
	if err := tlsprofile.Check(c.ConnectionState()); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || !strings.Contains(err.Error(), "unknown certificate authority") {
		t.Fatalf("a certificate of another CA: %v, want unknown certificate authority", err)
	}
	// and a client that does not know our CA cannot verify the link
	if c, err := tls.Dial("tcp", cfg.link, linkClient(nil, other.Pool())); err == nil {
		c.Close()
		t.Fatal("the link verified against another CA")
	}
}

func TestWebCheck(t *testing.T) {
	good := tls.ConnectionState{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_256_GCM_SHA384, CurveID: tls.SecP384r1MLKEM1024}
	if err := checkWeb(good); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []tls.ConnectionState{
		{Version: tls.VersionTLS12, CipherSuite: tls.TLS_AES_256_GCM_SHA384, CurveID: tls.SecP384r1MLKEM1024},
		{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256, CurveID: tls.SecP384r1MLKEM1024},
		{Version: tls.VersionTLS13, CipherSuite: tls.TLS_CHACHA20_POLY1305_SHA256, CurveID: tls.SecP384r1MLKEM1024},
		{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_256_GCM_SHA384, CurveID: tls.X25519},
		{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_256_GCM_SHA384, CurveID: tls.CurveP256},
	} {
		if checkWeb(bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestInitTwiceRefused(t *testing.T) {
	cfg := initialised(t)
	before, _ := os.ReadFile(filepath.Join(cfg.state, "ca-cert.pem"))
	if _, err := cmd(cfg, "", "init"); err == nil || !strings.Contains(err.Error(), "already") {
		t.Fatalf("second init: %v", err)
	}
	if after, _ := os.ReadFile(filepath.Join(cfg.state, "ca-cert.pem")); !bytes.Equal(before, after) {
		t.Fatal("the CA was replaced")
	}
	// a state with only a database left (or a running server) is refused too
	cfg2 := newConfig(t)
	if err := os.Mkdir(filepath.Join(cfg2.state, "db"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := cmd(cfg2, "", "init"); err == nil {
		t.Fatal("init over a database")
	}
	serve(t, cfg)
	if _, err := cmd(cfg, "", "init"); err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("init while mothership runs: %v", err)
	}
}

// A fresh init makes the user admin, password admin, one of mothership's administrators,
// who must change the password; it says so, and the change log records it as init's.
func TestInitMakesDefaultAdmin(t *testing.T) {
	cfg := newConfig(t)
	out, err := cmd(cfg, "", "init")
	if err != nil {
		t.Fatalf("init: %v (%s)", err, out)
	}
	if !strings.Contains(out, "\nLog in as admin with the password admin at once: the first login makes you change it.\n") {
		t.Fatalf("init said:\n%s", out)
	}
	if strings.Contains(out, "useradd") || strings.Contains(out, "first administrator") {
		t.Fatalf("init still asks for useradd:\n%s", out)
	}
	countUsers := func() int {
		db := openDB(t, cfg)
		defer db.Close()
		var n int
		db.View(func(v *store.View) {
			n = len(v.Users())
			u, ok := v.UserByName("admin")
			if !ok {
				t.Fatal("no user admin")
			}
			if !auth.VerifyPassword(u.Hash, "admin") || !u.MustChange || u.TOTPEnabled {
				t.Errorf("admin %+v", u)
			}
			if got := rights.LevelOn(v, u.ID, v.Meta().RootID); got != rights.Admin {
				t.Errorf("admin on Root: %v", got)
			}
			if g, err := adminGroups(v); err != nil || !slices.Equal(u.Groups, g) {
				t.Errorf("admin's groups %v, want administrators %v (%v)", u.Groups, g, err)
			}
		})
		return n
	}
	if n := countUsers(); n != 1 {
		t.Fatalf("%d users after init", n)
	}
	logged, _ := os.ReadFile(filepath.Join(cfg.state, "db", "changes.log"))
	var byInit bool
	for _, line := range strings.Split(strings.TrimSpace(string(logged)), "\n") {
		var raw struct {
			By  string `json:"by"`
			Ops []struct {
				Kind   string          `json:"kind"`
				Record json.RawMessage `json:"record"`
			} `json:"ops"`
		}
		if json.Unmarshal([]byte(line), &raw) != nil {
			continue
		}
		for _, o := range raw.Ops {
			if raw.By == "init" && o.Kind == store.KindUser && strings.Contains(string(o.Record), `"Name":"admin"`) {
				byInit = true
			}
		}
	}
	if !byInit {
		t.Fatalf("the change log has no user admin made by init:\n%s", logged)
	}

	// A second init is refused and makes no user.
	if _, err := cmd(cfg, "", "init"); err == nil {
		t.Fatal("second init accepted")
	}
	if n := countUsers(); n != 1 {
		t.Fatalf("%d users after a second init", n)
	}
}

// The default admin is made only in a database with no users.
func TestDefaultAdminOnlyWithoutUsers(t *testing.T) {
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := rights.Bootstrap(db); err != nil {
		t.Fatal(err)
	}
	if err := db.Update("test", func(tx *store.Tx) error {
		return tx.Put(store.User{ID: store.NewID(), Name: "amy", Hash: "x"})
	}); err != nil {
		t.Fatal(err)
	}
	made, err := makeDefaultAdmin(db)
	if err != nil || made {
		t.Fatalf("made %v, %v", made, err)
	}
	db.View(func(v *store.View) {
		if _, ok := v.UserByName("admin"); ok || len(v.Users()) != 1 {
			t.Fatalf("users %+v", v.Users())
		}
	})
}

// passwd at the terminal clears MustChange: the default admin can be given a password there.
func TestPasswdClearsMustChange(t *testing.T) {
	cfg := initialised(t)
	r := serve(t, cfg)
	if out, err := cmd(cfg, "terminal password\nterminal password\n", "passwd", "admin"); err != nil {
		t.Fatalf("passwd: %v (%s)", err, out)
	}
	if err := r.stop(); err != nil {
		t.Fatal(err)
	}
	db := openDB(t, cfg)
	db.View(func(v *store.View) {
		u, _ := v.UserByName("admin")
		if u.MustChange || !auth.VerifyPassword(u.Hash, "terminal password") {
			t.Fatalf("admin after passwd: %+v", u)
		}
	})
}

func TestStateMustBePrivate(t *testing.T) {
	cfg := initialised(t)
	if err := os.Chmod(cfg.state, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), cfg, io.Discard, nil); err == nil || !strings.Contains(err.Error(), "0700") {
		t.Fatalf("run on a 0750 state: %v", err)
	}
	if _, err := cmd(cfg, "", "devices"); err == nil || !strings.Contains(err.Error(), "0700") {
		t.Fatalf("a command on a 0750 state: %v", err)
	}
	cfg2 := newConfig(t)
	os.Chmod(cfg2.state, 0o755)
	if _, err := cmd(cfg2, "", "init"); err == nil || !strings.Contains(err.Error(), "0700") {
		t.Fatalf("init on a 0755 state: %v", err)
	}
	if _, err := cmd(config{state: filepath.Join(cfg2.state, "missing")}, "", "init"); err == nil {
		t.Fatal("init on a missing state")
	}
}

func TestNotInitialised(t *testing.T) {
	cfg := newConfig(t)
	if err := run(context.Background(), cfg, io.Discard, nil); err == nil || !strings.Contains(err.Error(), "init") {
		t.Fatalf("run before init: %v", err)
	}
	if _, err := cmd(cfg, "", "devices"); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("a command with no server: %v", err)
	}
}

func TestSecondServerRefused(t *testing.T) {
	cfg := initialised(t)
	serve(t, cfg)
	// the same state: refused before any port is tried
	if err := run(context.Background(), cfg, io.Discard, nil); err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("a second server: %v", err)
	}
}

func TestAddressMustMatchInit(t *testing.T) {
	cfg := initialised(t)
	other := cfg
	other.link = freePort(t)
	if err := run(context.Background(), other, io.Discard, nil); err == nil || !strings.Contains(err.Error(), cfg.link) {
		t.Fatalf("another link port: %v", err)
	}
	other = cfg
	other.name = "localhost"
	if err := run(context.Background(), other, io.Discard, nil); err == nil || !strings.Contains(err.Error(), cfg.link) {
		t.Fatalf("another name: %v", err)
	}
	// with no -name, the name given at init
	other = cfg
	other.name = ""
	r := serve(t, other)
	if err := r.stop(); err != nil {
		t.Fatal(err)
	}
}

func TestCertificatesRenewedAtStart(t *testing.T) {
	cfg := initialised(t)
	c, err := ca.Open(cfg.state)
	if err != nil {
		t.Fatal(err)
	}
	// a link certificate past half its life (25 days left)
	old, err := c.ServerCert("ms-id-1", time.Now().Add(-340*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeLinkCert(cfg.state, old); err != nil {
		t.Fatal(err)
	}
	webBefore, _ := os.ReadFile(filepath.Join(cfg.state, "web-cert.pem"))
	r := serve(t, cfg)
	leaf := readCert(t, filepath.Join(cfg.state, "link-cert.pem"))
	if left := time.Until(leaf.NotAfter); left < 300*24*time.Hour {
		t.Fatalf("the link certificate was not renewed: %v left", left)
	}
	if err := leaf.CheckSignatureFrom(c.Cert()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.log.String(), "renewed") {
		t.Fatalf("the renewal not logged:\n%s", r.log)
	}
	// the web certificate, far from due, is kept
	if after, _ := os.ReadFile(filepath.Join(cfg.state, "web-cert.pem")); !bytes.Equal(webBefore, after) {
		t.Fatal("the web certificate was replaced though it had a year left")
	}
	// the link answers with the new certificate
	tc, err := tls.Dial("tcp", cfg.link, linkClient(nil, c.Pool()))
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	if got := tc.ConnectionState().PeerCertificates[0]; !got.Equal(leaf) {
		t.Fatal("the link does not present the renewed certificate")
	}
}

// mothership's own certificates are made anew from half their life on: at 49 % of it the
// stored one is kept, at 51 % a new one is made, and why is said.
func TestOwnCertsRenewAtHalfLife(t *testing.T) {
	t0 := time.Now()
	authority, err := ca.Create(t.TempDir(), t0)
	if err != nil {
		t.Fatal(err)
	}
	at := func(c tls.Certificate, pct int64) time.Time {
		life := c.Leaf.NotAfter.Sub(c.Leaf.NotBefore)
		return c.Leaf.NotBefore.Add(time.Duration(int64(life) * pct / 100))
	}
	for _, k := range []struct {
		name string
		get  func(dir string, now time.Time) (tls.Certificate, string, error)
	}{
		{"link", func(dir string, now time.Time) (tls.Certificate, string, error) {
			return linkCert(dir, authority, "ms-id-1", now)
		}},
		{"web", func(dir string, now time.Time) (tls.Certificate, string, error) {
			return webCert(dir, "127.0.0.1", now)
		}},
	} {
		t.Run(k.name, func(t *testing.T) {
			dir := t.TempDir()
			first, why, err := k.get(dir, t0)
			if err != nil || why != "there was none" {
				t.Fatalf("first: %q %v", why, err)
			}
			kept, why, err := k.get(dir, at(first, 49))
			if err != nil || why != "" || !bytes.Equal(kept.Certificate[0], first.Certificate[0]) {
				t.Fatalf("at 49 %%: %q %v, want the stored certificate", why, err)
			}
			renewed, why, err := k.get(dir, at(first, 51))
			if err != nil || why != "it was past half its life" || bytes.Equal(renewed.Certificate[0], first.Certificate[0]) {
				t.Fatalf("at 51 %%: %q %v, want a new certificate", why, err)
			}
		})
	}
}

// ---- the commands ----

func TestUseraddAdmin(t *testing.T) {
	cfg := initialised(t)
	r := serve(t, cfg)
	if out, err := cmd(cfg, "first password 1\nfirst password 1\n", "useradd", "ada", "-admin"); err != nil {
		t.Fatalf("useradd -admin: %v", err)
	} else if !strings.Contains(out, "ada") {
		t.Fatalf("useradd said %q", out)
	}
	if _, err := cmd(cfg, "a new password\na new password\n", "useradd", "-admin", "carol"); err != nil {
		t.Fatalf("useradd -admin before the name: %v", err)
	}
	if _, err := cmd(cfg, "a new password\na new password\n", "useradd", "bob"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		in   string
		args []string
	}{
		{"a\nb\n", []string{"useradd", "dave"}},                         // not the same twice
		{"a\n", []string{"useradd", "dave"}},                            // only once
		{"thirteen char\nthirteen char\n", []string{"useradd", "dave"}}, // too short
		{"thirteen char\nthirteen char\n", []string{"passwd", "bob"}},
		{"\n\n", []string{"useradd", "dave"}},                                   // empty
		{"a new password\na new password\n", []string{"useradd", "ada"}},        // taken
		{"a new password\na new password\n", []string{"useradd", "Bad Name"}},   // bad name
		{"a new password\na new password\n", []string{"useradd"}},               // no name
		{"a new password\na new password\n", []string{"useradd", "x", "-root"}}, // unknown flag
		{"a new password\na new password\n", []string{"passwd", "nobody"}},      // no such user
		{"", []string{"totp-reset", "nobody"}},
	} {
		if _, err := cmd(cfg, c.in, c.args...); err == nil {
			t.Errorf("%q with %q accepted", c.args, c.in)
		}
	}
	if _, err := cmd(cfg, "second password\nsecond password\n", "passwd", "bob"); err != nil {
		t.Fatal(err)
	}
	if err := r.stop(); err != nil {
		t.Fatal(err)
	}

	db := openDB(t, cfg)
	db.View(func(v *store.View) {
		root := v.Meta().RootID
		for name, want := range map[string]rights.Level{"ada": rights.Admin, "carol": rights.Admin, "bob": rights.None} {
			u, ok := v.UserByName(name)
			if !ok {
				t.Fatalf("no user %s", name)
			}
			if got := rights.LevelOn(v, u.ID, root); got != want {
				t.Errorf("%s on Root: %v, want %v", name, got, want)
			}
		}
		if _, ok := v.UserByName("dave"); ok {
			t.Error("dave made")
		}
		a, _ := v.UserByName("ada")
		if !auth.VerifyPassword(a.Hash, "first password 1") || a.MustChange {
			t.Error("ada's password")
		}
		b, _ := v.UserByName("bob")
		if !auth.VerifyPassword(b.Hash, "second password") || b.MustChange {
			t.Error("bob's new password")
		}
	})
}

func TestTOTPReset(t *testing.T) {
	cfg := initialised(t)
	r := serve(t, cfg)
	if _, err := cmd(cfg, "a new password\na new password\n", "useradd", "ada", "-admin"); err != nil {
		t.Fatal(err)
	}
	r.stop()
	db := openDB(t, cfg)
	db.Update("test", func(tx *store.Tx) error {
		u, _ := tx.UserByName("ada")
		u.TOTPSecret, u.TOTPEnabled = []byte("0123456789abcdef0123"), true
		return tx.Put(u)
	})
	db.Close()

	r = serve(t, cfg)
	if out, err := cmd(cfg, "", "totp-reset", "ada"); err != nil {
		t.Fatal(err)
	} else if !strings.Contains(out, "ada") {
		t.Fatalf("totp-reset said %q", out)
	}
	r.stop()
	db = openDB(t, cfg)
	db.View(func(v *store.View) {
		if u, _ := v.UserByName("ada"); u.TOTPEnabled || u.TOTPSecret != nil {
			t.Fatalf("TOTP still set: %+v", u)
		}
	})
}

var codeRE = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){3}$`)

// fields reads "key: value" lines.
func fields(out string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(l, ": "); ok {
			m[k] = v
		}
	}
	return m
}

func TestAddDeviceOutput(t *testing.T) {
	cfg := initialised(t)
	serve(t, cfg)
	c, err := ca.Open(cfg.state)
	if err != nil {
		t.Fatal(err)
	}
	fp := ca.Fingerprint(c.Cert())

	if _, err := cmd(cfg, "", "adddevice", "sim1", "-branch", "Lab/Rack1"); err == nil || !strings.Contains(err.Error(), "addbranch") {
		t.Fatalf("a device in a missing branch: %v", err)
	}
	if out, err := cmd(cfg, "", "addbranch", "Lab/Rack1"); err != nil || !strings.Contains(out, "Root/Lab/Rack1") {
		t.Fatalf("addbranch: %v %q", err, out)
	}
	if _, err := cmd(cfg, "", "addbranch", "Root/Lab/Rack1"); err != nil {
		t.Fatalf("addbranch again: %v", err)
	}
	out, err := cmd(cfg, "", "adddevice", "sim1", "-branch", "Lab/Rack1")
	if err != nil {
		t.Fatal(err)
	}
	f := fields(out)
	if !codeRE.MatchString(f["code"]) {
		t.Fatalf("code %q in\n%s", f["code"], out)
	}
	if f["address"] != cfg.link || f["fingerprint"] != fp || f["branch"] != "Root/Lab/Rack1" {
		t.Fatalf("adddevice said\n%s", out)
	}
	// the line the unit's administrator types, as the web page gives it
	want := "doas con-mothership join " + cfg.link + " sim1 " + f["code"] + " " + fp
	if !strings.Contains(out, "\n"+want+"\nOn an Opengear: log in as root and leave out doas.\n") {
		t.Fatalf("no line %q in\n%s", want, out)
	}

	if _, err := cmd(cfg, "", "adddevice", "sim2"); err != nil { // Root
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"adddevice", "sim1"},     // taken
		{"adddevice", "Bad Name"}, // bad name
		{"adddevice", "sim3", "-branch", "Lab//Rack1"},
		{"adddevice", "sim3", "-branch"},
		{"addbranch", ""},
		{"addbranch", "Lab/a\tb"},
		{"removedevice", "nosuch"},
		{"devices", "extra"},
	} {
		if _, err := cmd(cfg, "", args...); err == nil {
			t.Errorf("%q accepted", args)
		}
	}
	got, err := cmd(cfg, "", "devices")
	if err != nil {
		t.Fatal(err)
	}
	if want := "sim1 Root/Lab/Rack1 offline no health\nsim2 Root offline no health\n"; got != want {
		t.Fatalf("devices:\n%s\nwant\n%s", got, want)
	}
	if _, err := cmd(cfg, "", "removedevice", "sim2"); err != nil {
		t.Fatal(err)
	}
	if got, _ := cmd(cfg, "", "devices"); got != "sim1 Root/Lab/Rack1 offline no health\n" {
		t.Fatalf("devices after removal:\n%s", got)
	}
}

func TestDeviceLine(t *testing.T) {
	now := time.Now()
	d := store.Device{Name: "sim1"}
	if got := deviceLine(d, "Root/Lab", registry.Live{Online: true, Health: &link.Health{}, HealthAt: now.Add(-12 * time.Second)}, now); got != "sim1 Root/Lab online health 12s ago" {
		t.Fatal(got)
	}
	if got := deviceLine(d, "Root", registry.Live{}, now); got != "sim1 Root offline no health" {
		t.Fatal(got)
	}
}

// A unit enrols with what adddevice printed, is seen online, and removedevice ends its link
// at once.
func TestDevicesOnlineAndRemoveDrops(t *testing.T) {
	cfg := initialised(t)
	serve(t, cfg)
	out, err := cmd(cfg, "", "adddevice", "sim1")
	if err != nil {
		t.Fatal(err)
	}
	f := fields(out)
	unit := t.TempDir()
	if err := uplink.Join(unit, f["address"], "sim1", f["code"], f["fingerprint"], false, time.Now()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	status := filepath.Join(t.TempDir(), "uplink.json")
	go func() {
		done <- uplink.Run(ctx, unit, status, "", "", nil, func() link.Unit { return link.Unit{Model: "SLC16", Ports: 16} },
			func() link.Health { return link.Health{} }, func(string, ...any) {})
	}()
	t.Cleanup(func() { cancel(); <-done })
	eventually(t, "sim1 online", func() bool {
		got, _ := cmd(cfg, "", "devices")
		return strings.HasPrefix(got, "sim1 Root online ")
	})
	if _, err := cmd(cfg, "", "removedevice", "sim1"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the unit told it was removed", func() bool {
		b, err := os.ReadFile(status)
		if err != nil {
			return false
		}
		var s uplink.Status
		return json.Unmarshal(b, &s) == nil && len(s.Links) == 1 && !s.Links[0].Connected &&
			s.Links[0].Error == "removed by mothership, or its certificate withdrawn: join again with a new join code"
	})
}

// newcode withdraws a linked unit's certificate (its link ends at once) and prints a new
// code, with which the unit, after leaving, joins again as the same device.
func TestNewCodeRejoins(t *testing.T) {
	cfg := initialised(t)
	serve(t, cfg)
	if _, err := cmd(cfg, "", "newcode", "nosuch"); err == nil {
		t.Fatal("newcode for no device accepted")
	}
	out, err := cmd(cfg, "", "adddevice", "sim1")
	if err != nil {
		t.Fatal(err)
	}
	f := fields(out)
	unit := t.TempDir()
	if err := uplink.Join(unit, f["address"], "sim1", f["code"], f["fingerprint"], false, time.Now()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	status := filepath.Join(t.TempDir(), "uplink.json")
	go func() {
		done <- uplink.Run(ctx, unit, status, "", "", nil, func() link.Unit { return link.Unit{Model: "SLC16", Ports: 16} },
			func() link.Health { return link.Health{} }, func(string, ...any) {})
	}()
	t.Cleanup(func() { cancel(); <-done })
	online := func() bool {
		got, _ := cmd(cfg, "", "devices")
		return strings.HasPrefix(got, "sim1 Root online ")
	}
	eventually(t, "sim1 online", online)

	out, err = cmd(cfg, "", "newcode", "sim1")
	if err != nil {
		t.Fatal(err)
	}
	g := fields(out)
	if !codeRE.MatchString(g["code"]) || g["code"] == f["code"] || g["address"] != f["address"] || g["fingerprint"] != f["fingerprint"] {
		t.Fatalf("newcode said\n%s", out)
	}
	if want := "doas con-mothership join " + g["address"] + " sim1 " + g["code"] + " " + g["fingerprint"]; !strings.Contains(out, "\n"+want+"\n") {
		t.Fatalf("no line %q in\n%s", want, out)
	}
	eventually(t, "the unit told it was refused", func() bool {
		b, err := os.ReadFile(status)
		if err != nil {
			return false
		}
		var s uplink.Status
		return json.Unmarshal(b, &s) == nil && len(s.Links) == 1 && !s.Links[0].Connected &&
			s.Links[0].Error == "removed by mothership, or its certificate withdrawn: join again with a new join code"
	})
	if got, _ := cmd(cfg, "", "devices"); !strings.HasPrefix(got, "sim1 Root offline ") {
		t.Fatalf("devices after newcode:\n%s", got)
	}

	if err := uplink.Leave(unit); err != nil {
		t.Fatal(err)
	}
	if err := uplink.Join(unit, g["address"], "sim1", g["code"], g["fingerprint"], false, time.Now()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "sim1 online again", online)
}

// ---- the control socket ----

func TestControlRefusesMalformed(t *testing.T) {
	cfg := initialised(t)
	serve(t, cfg)
	sock := filepath.Join(cfg.state, "control.sock")
	fi, err := os.Stat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("control.sock mode %04o", fi.Mode().Perm())
	}
	ask := func(line string) reply {
		t.Helper()
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		io.WriteString(c, line)
		c.(*net.UnixConn).CloseWrite() // the request ends here, line ended or not
		b, err := bufio.NewReader(c).ReadBytes('\n')
		if err != nil {
			t.Fatalf("%q: no reply: %v", line, err)
		}
		var r reply
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatalf("%q: reply %q: %v", line, b, err)
		}
		return r
	}
	if r := ask(`{"cmd":"devices"}` + "\n"); r.Error != "" {
		t.Fatalf("devices: %+v", r)
	}
	for _, line := range []string{
		"not json\n",
		`{"cmd":"devices","extra":1}` + "\n",
		`{"cmd":"devices"} {"cmd":"devices"}` + "\n",
		`{"cmd":"rmrf"}` + "\n",
		`{"cmd":"useradd","password":"x"}` + "\n",
		`{"cmd":"devices","name":"x"}` + "\n",
		`{"cmd":"renamedevice","name":"x"}` + "\n",          // no new name
		`{"cmd":"renameuser","to":"x"}` + "\n",              // no name
		`{"cmd":"removedevice","name":"x","to":"y"}` + "\n", // takes no new name
		`{"cmd":"porttags","name":"x"}` + "\n",              // no port
		`{"cmd":"tags","port":3}` + "\n",                    // takes no port
		`{"cmd":"deltag","name":"x","color":"#000000"}` + "\n",
		`{"cmd":"constellations","all":true}` + "\n",   // takes no -all
		`{"cmd":"addconstellation","name":"x"}` + "\n", // no tags
		`{"cmd":"delconstellation","name":"x","path":"y"}` + "\n",
		`{"cmd":"devices"}`, // no end of line
	} {
		if r := ask(line); r.Error == "" {
			t.Errorf("%q accepted: %+v", line, r)
		}
	}
	// a request longer than the limit
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	go io.WriteString(c, `{"cmd":"devices","name":"`+strings.Repeat("x", 128<<10)+`"}`+"\n")
	b, _ := bufio.NewReader(c).ReadBytes('\n')
	var r reply
	if json.Unmarshal(b, &r) != nil || r.Error == "" {
		t.Fatalf("a long request: %q", b)
	}
}

// ---- the link listener kept up ----

type failingListener struct{ addr net.Addr }

func (failingListener) Accept() (net.Conn, error) {
	return nil, errors.New("accept: too many open files")
}
func (failingListener) Close() error     { return nil }
func (l failingListener) Addr() net.Addr { return l.addr }

func TestLinkServeRestarts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var waits []time.Duration
	var logs []string
	listens, serves := 0, 0
	clock := time.Now()
	listen := func() (net.Listener, error) {
		listens++
		if listens == 2 {
			return nil, errors.New("listen: too many open files")
		}
		return failingListener{}, nil
	}
	serveFn := func(ctx context.Context, ln net.Listener) error {
		serves++
		if serves == 4 {
			clock = clock.Add(2 * time.Minute) // a long good run: the waits start again
		}
		if serves == 6 {
			cancel()
			return nil
		}
		_, err := ln.Accept()
		return err
	}
	wait := func(ctx context.Context, d time.Duration) bool { waits = append(waits, d); return ctx.Err() == nil }
	keepServing(ctx, failingListener{}, listen, serveFn,
		func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }, wait, func() time.Time { return clock })
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, time.Second, 2 * time.Second}
	if !slices.Equal(waits, want) {
		t.Fatalf("waits %v, want %v", waits, want)
	}
	if serves != 6 || listens != 6 {
		t.Fatalf("%d serves, %d listens", serves, listens)
	}
	if len(logs) == 0 || !strings.Contains(strings.Join(logs, "\n"), "too many open files") {
		t.Fatalf("logs %q", logs)
	}
	// the waits stop at 30 s
	waits, serves, listens = nil, 0, 0
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	n := 0
	keepServing(ctx2, failingListener{}, func() (net.Listener, error) { return failingListener{}, nil },
		func(ctx context.Context, ln net.Listener) error {
			if n++; n == 10 {
				cancel2()
			}
			_, err := ln.Accept()
			return err
		}, func(string, ...any) {}, wait, time.Now)
	if got := waits[len(waits)-1]; got != 30*time.Second {
		t.Fatalf("waits %v, want up to 30 s", waits)
	}
}

// A unix socket's path has at most 107 bytes: a state too deep is refused in plain words.
func TestStatePathTooLongForSocket(t *testing.T) {
	cfg := newConfig(t)
	deep := filepath.Join(cfg.state, strings.Repeat("d", 100))
	if err := os.Mkdir(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg.state = deep
	// refused up front: init makes nothing
	if _, err := cmd(cfg, "", "init"); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("init: %v", err)
	}
	if entries, _ := os.ReadDir(deep); len(entries) != 0 {
		t.Fatalf("init left %v", entries)
	}
	if err := run(context.Background(), cfg, io.Discard, nil); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("run: %v", err)
	}
	if _, err := cmd(cfg, "", "devices"); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("devices: %v", err)
	}
}

// Files made by root (mothership run by hand with sudo) could not be opened by the
// service's account: init and run refuse to work on a state that is not the running
// account's, and say whose it is.
func TestStateOfAnotherAccountRefused(t *testing.T) {
	cfg := initialised(t)
	fresh := newConfig(t)
	euid := os.Geteuid()
	geteuid = func() int { return euid + 1 }
	t.Cleanup(func() { geteuid = os.Geteuid })
	want := fmt.Sprintf("belongs to uid %d", euid)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second) // were it to serve
	defer cancel()
	if err := run(ctx, cfg, io.Discard, nil); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("run: %v", err)
	}
	if _, err := cmd(fresh, "", "init"); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("init: %v", err)
	}
}

// A failed init removes what it made, at whichever step it failed, so that init can be run
// again.
func TestFailedInitLeavesNothing(t *testing.T) {
	t.Cleanup(func() { initFault = nil })
	for _, step := range []string{"ca", "link", "web", "db"} {
		cfg := newConfig(t)
		initFault = func(s string) error {
			if s == step {
				return errors.New("injected failure")
			}
			return nil
		}
		if _, err := cmd(cfg, "", "init"); err == nil || !strings.Contains(err.Error(), "injected failure") {
			t.Fatalf("init failing at %s: %v", step, err)
		}
		if entries, _ := os.ReadDir(cfg.state); len(entries) != 0 {
			var names []string
			for _, e := range entries {
				names = append(names, e.Name())
			}
			t.Fatalf("init failing at %s left %v", step, names)
		}
		initFault = nil
		if out, err := cmd(cfg, "", "init"); err != nil {
			t.Fatalf("init after a failure at %s: %v (%s)", step, err, out)
		}
	}
	// init's files are all checked for before anything is made
	for _, f := range []string{"link-key.pem", "web-cert.pem"} {
		cfg := newConfig(t)
		os.WriteFile(filepath.Join(cfg.state, f), []byte("x"), 0o600)
		if _, err := cmd(cfg, "", "init"); err == nil || !strings.Contains(err.Error(), "already") {
			t.Fatalf("init over %s: %v", f, err)
		}
		if entries, _ := os.ReadDir(cfg.state); len(entries) != 1 {
			t.Fatalf("init over %s made %v", f, entries)
		}
	}
}

// fakeClock is now plus an offset the test moves.
type fakeClock struct{ off atomic.Int64 }

func (c *fakeClock) now() time.Time          { return time.Now().Add(time.Duration(c.off.Load())) }
func (c *fakeClock) advance(d time.Duration) { c.off.Add(int64(d)) }

// While mothership runs, the certificates are looked at again (once a day; here often):
// one past half its life is renewed, and new handshakes get the new one at once.
func TestCertificatesRenewedWhileRunning(t *testing.T) {
	cfg := initialised(t)
	var fc fakeClock
	clock, renewEvery = fc.now, 20*time.Millisecond
	t.Cleanup(func() { clock, renewEvery = time.Now, 24*time.Hour })
	r := serve(t, cfg)
	c, err := ca.Open(cfg.state)
	if err != nil {
		t.Fatal(err)
	}
	linkLeaf := func() *x509.Certificate {
		conf := linkClient(nil, c.Pool())
		conf.Time = fc.now
		tc, err := tls.Dial("tcp", cfg.link, conf)
		if err != nil {
			t.Fatal(err)
		}
		defer tc.Close()
		return tc.ConnectionState().PeerCertificates[0]
	}
	webLeaf := func() *x509.Certificate {
		// not verified: the file may be the new certificate a moment before it is in use
		tc, err := tls.Dial("tcp", r.web, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer tc.Close()
		return tc.ConnectionState().PeerCertificates[0]
	}
	link0, web0 := linkLeaf(), webLeaf()
	time.Sleep(100 * time.Millisecond) // several checks: nothing due
	if !linkLeaf().Equal(link0) || !webLeaf().Equal(web0) {
		t.Fatal("a certificate far from due was replaced")
	}

	fc.advance(340 * 24 * time.Hour) // past half their life
	// Waited for on the web UI alone: the link listener takes 10 connections a minute from a
	// source (linkserver.Limits), fewer than a wait on a slow disk would make. A check puts
	// the link's certificate in use before the web UI's, so one look at the link then does.
	eventually(t, "the web certificate renewed", func() bool { return !webLeaf().Equal(web0) })
	l := linkLeaf()
	if l.Equal(link0) {
		t.Fatal("the link's certificate not renewed")
	}
	if left := l.NotAfter.Sub(fc.now()); left < 300*24*time.Hour {
		t.Fatalf("the new link certificate has %v left", left)
	}
	if !l.Equal(readCert(t, filepath.Join(cfg.state, "link-cert.pem"))) {
		t.Fatal("the new link certificate is not the one stored")
	}
	if left := webLeaf().NotAfter.Sub(fc.now()); left < 300*24*time.Hour {
		t.Fatalf("the new web certificate has %v left", left)
	}
	if !strings.Contains(r.log.String(), "renewed") {
		t.Fatalf("the renewals not logged:\n%s", r.log)
	}
}

// The old days of the events are pruned once a day while mothership runs (here often).
func TestEventsPrunedWhileRunning(t *testing.T) {
	cfg := initialised(t)
	renewEvery = 20 * time.Millisecond
	t.Cleanup(func() { renewEvery = 24 * time.Hour })
	serve(t, cfg)
	old := filepath.Join(cfg.state, eventsDir, "2000-01-01.jsonl")
	if err := os.WriteFile(old, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the old day pruned", func() bool { _, err := os.Stat(old); return err != nil })
}

// The CLI's passwd, like the web UI's password reset, clears the user name's lockout.
func TestPasswdClearsLockout(t *testing.T) {
	cfg := initialised(t)
	r := serve(t, cfg)
	if _, err := cmd(cfg, "an old password\nan old password\n", "useradd", "lena"); err != nil {
		t.Fatal(err)
	}
	client := webClient(t, cfg, nil)
	login := func() int {
		req, _ := http.NewRequest("POST", "https://"+r.web+"/login",
			strings.NewReader(url.Values{"name": {"lena"}, "password": {"bad pass"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://"+r.web)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for i := 0; i < 3; i++ {
		if got := login(); got != http.StatusUnauthorized {
			t.Fatalf("bad login %d: status %d", i, got)
		}
	}
	if got := login(); got != http.StatusTooManyRequests {
		t.Fatalf("after three failures: status %d, want 429", got)
	}
	if _, err := cmd(cfg, "a new password\na new password\n", "passwd", "lena"); err != nil {
		t.Fatal(err)
	}
	if got := login(); got != http.StatusUnauthorized {
		t.Fatalf("after passwd: status %d, want 401 (not locked)", got)
	}
}

// goesTo is where an answer sends the browser; its body can be read again.
func goesTo(resp *http.Response) string {
	b, _ := io.ReadAll(resp.Body)
	resp.Body = io.NopCloser(bytes.NewReader(b))
	return guardtest.Next(resp.StatusCode, resp.Header, string(b))
}

// passwd ends the user's web sessions: a session begun with the old password is gone.
func TestPasswdEndsWebSessions(t *testing.T) {
	cfg := initialised(t)
	r := serve(t, cfg)
	if _, err := cmd(cfg, "an old password\nan old password\n", "useradd", "amy"); err != nil {
		t.Fatal(err)
	}
	client := webClient(t, cfg, nil)
	jar, _ := cookiejar.New(nil)
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	do := func(method, path string, form url.Values) *http.Response {
		req, _ := http.NewRequest(method, "https://"+r.web+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://"+r.web)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		goesTo(resp) // the whole body, kept
		return resp
	}
	// A password login of a user without TOTP: a session.
	if resp := do("POST", "/login", url.Values{"name": {"amy"}, "password": {"an old password"}}); goesTo(resp) != "/" {
		t.Fatalf("login: %d to %q", resp.StatusCode, goesTo(resp))
	}
	if resp := do("GET", "/totp", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("before passwd: status %d", resp.StatusCode)
	}
	if _, err := cmd(cfg, "a new password\na new password\n", "passwd", "amy"); err != nil {
		t.Fatal(err)
	}
	if resp := do("GET", "/totp", nil); goesTo(resp) != "/login" {
		t.Fatalf("after passwd: %d to %q, want a redirect to /login", resp.StatusCode, goesTo(resp))
	}
}

// newcode says the certificate is withdrawn only for a device that had one.
func TestNewCodeWordingNeverEnrolled(t *testing.T) {
	cfg := initialised(t)
	serve(t, cfg)
	if _, err := cmd(cfg, "", "adddevice", "fresh1"); err != nil {
		t.Fatal(err)
	}
	out, err := cmd(cfg, "", "newcode", "fresh1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "withdrawn") || !strings.Contains(out, "device fresh1: new join code\n") {
		t.Fatalf("newcode for a device never enrolled said\n%s", out)
	}
}

// renamedevice changes a linked device's name only: it stays linked, and the unit is not
// told.
func TestRenameDeviceKeepsLink(t *testing.T) {
	cfg := initialised(t)
	r := serve(t, cfg)
	out, err := cmd(cfg, "", "adddevice", "sim1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cmd(cfg, "", "adddevice", "sim2"); err != nil {
		t.Fatal(err)
	}
	f := fields(out)
	unit := t.TempDir()
	if err := uplink.Join(unit, f["address"], "sim1", f["code"], f["fingerprint"], false, time.Now()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	status := filepath.Join(t.TempDir(), "uplink.json")
	go func() {
		done <- uplink.Run(ctx, unit, status, "", "", nil, func() link.Unit { return link.Unit{Model: "SLC16", Ports: 16} },
			func() link.Health { return link.Health{} }, func(string, ...any) {})
	}()
	t.Cleanup(func() { cancel(); <-done })
	eventually(t, "sim1 online", func() bool {
		got, _ := cmd(cfg, "", "devices")
		return strings.HasPrefix(got, "sim1 Root online ")
	})
	var since time.Time
	readStatus := func() (uplink.Status, error) {
		var s uplink.Status
		b, err := os.ReadFile(status)
		if err != nil {
			return s, err
		}
		return s, json.Unmarshal(b, &s)
	}
	eventually(t, "the unit connected", func() bool {
		s, err := readStatus()
		if err == nil && len(s.Links) == 1 && s.Links[0].Connected {
			since = s.Links[0].Since
			return true
		}
		return false
	})

	for _, args := range [][]string{
		{"renamedevice", "nosuch", "sim3"},
		{"renamedevice", "sim1", "sim2"},     // taken
		{"renamedevice", "sim1", "Bad Name"}, // bad name
		{"renamedevice", "sim1"},             // no new name
		{"renamedevice", "sim1", "a", "b"},
		{"renamedevice", "sim1", "-x", "sim3"},
	} {
		if _, err := cmd(cfg, "", args...); err == nil {
			t.Errorf("%q accepted", args)
		}
	}
	out, err = cmd(cfg, "", "renamedevice", "sim1", "sim-lab-1")
	if err != nil {
		t.Fatal(err)
	}
	if out != "device sim1 renamed to sim-lab-1\n" {
		t.Fatalf("renamedevice said %q", out)
	}
	time.Sleep(500 * time.Millisecond) // time enough for a dropped link to show on both sides
	got, _ := cmd(cfg, "", "devices")
	if !strings.HasPrefix(got, "sim-lab-1 Root online ") || !strings.Contains(got, "\nsim2 Root offline ") {
		t.Fatalf("devices after the rename:\n%s", got)
	}
	if s, err := readStatus(); err != nil {
		t.Fatalf("the unit's status: %v", err)
	} else if len(s.Links) != 1 || !s.Links[0].Connected || !s.Links[0].Since.Equal(since) || s.Name != "sim1" {
		t.Fatalf("the link changed, or the unit was told: %+v", s)
	}
	if !strings.Contains(r.log.String(), "cli: device sim1 renamed to sim-lab-1") {
		t.Fatalf("the rename not logged:\n%s", r.log)
	}
}

// renameuser: the name changes, the user's web sessions end and the count of failed logins
// follows the new name.
func TestRenameUser(t *testing.T) {
	cfg := initialised(t)
	r := serve(t, cfg)
	for _, name := range []string{"amy", "bob"} {
		if _, err := cmd(cfg, "pass word and more\npass word and more\n", "useradd", name); err != nil {
			t.Fatal(err)
		}
	}
	client := webClient(t, cfg, nil)
	jar, _ := cookiejar.New(nil)
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	do := func(method, path string, form url.Values) *http.Response {
		req, _ := http.NewRequest(method, "https://"+r.web+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://"+r.web)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		goesTo(resp) // the whole body, kept
		return resp
	}
	// A password login of a user without TOTP: a session.
	if resp := do("POST", "/login", url.Values{"name": {"amy"}, "password": {"pass word and more"}}); goesTo(resp) != "/" {
		t.Fatalf("login: %d to %q", resp.StatusCode, goesTo(resp))
	}
	for i := 0; i < 2; i++ {
		if resp := do("POST", "/login", url.Values{"name": {"amy"}, "password": {"bad pass"}}); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("bad login %d: status %d", i, resp.StatusCode)
		}
	}
	// The failed logins ended nothing: the browser's session is the one it had.
	if resp := do("GET", "/totp", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("before renameuser: status %d", resp.StatusCode)
	}

	for _, args := range [][]string{
		{"renameuser", "nobody", "amy3"},
		{"renameuser", "amy", "bob"},      // taken
		{"renameuser", "amy", "Bad Name"}, // bad name
		{"renameuser", "amy"},             // no new name
	} {
		if _, err := cmd(cfg, "", args...); err == nil {
			t.Errorf("%q accepted", args)
		}
	}
	out, err := cmd(cfg, "", "renameuser", "amy", "amy2")
	if err != nil {
		t.Fatal(err)
	}
	if out != "user amy renamed to amy2\n" {
		t.Fatalf("renameuser said %q", out)
	}
	if resp := do("GET", "/totp", nil); goesTo(resp) != "/login" {
		t.Fatalf("after renameuser: %d to %q, want a redirect to /login", resp.StatusCode, goesTo(resp))
	}
	if resp := do("POST", "/login", url.Values{"name": {"amy2"}, "password": {"bad pass"}}); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a third failure: status %d", resp.StatusCode)
	}
	if resp := do("POST", "/login", url.Values{"name": {"amy2"}, "password": {"pass word and more"}}); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("after three failures under two names: status %d, want 429", resp.StatusCode)
	}
	if resp := do("POST", "/login", url.Values{"name": {"amy"}, "password": {"pass word and more"}}); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the old name: status %d, want 401", resp.StatusCode)
	}
	if !strings.Contains(r.log.String(), "cli: user amy renamed to amy2") {
		t.Fatalf("the rename not logged:\n%s", r.log)
	}
}

// tags, addtag, deltag and porttags: the tag database from the command line, each refusal
// with the tags package's message.
func TestTagCommands(t *testing.T) {
	cfg := initialised(t)
	r := serve(t, cfg)
	if _, err := cmd(cfg, "", "adddevice", "sim1"); err != nil {
		t.Fatal(err)
	}
	if out, err := cmd(cfg, "", "tags"); err != nil || out != "" {
		t.Fatalf("tags with none: %q, %v", out, err)
	}
	out, err := cmd(cfg, "", "addtag", "firewall", "-color", "#C0392B", "-comment", "edge firewalls")
	if err != nil || out != "tag firewall made\n" {
		t.Fatalf("addtag: %q, %v", out, err)
	}
	if out, err = cmd(cfg, "", "addtag", "load balancers"); err != nil || out != "tag load balancers made\n" {
		t.Fatalf("addtag without a colour: %q, %v", out, err)
	}
	for _, c := range []struct {
		args []string
		msg  string
	}{
		{[]string{"addtag", "FIREWALL"}, "already exists"},
		{[]string{"addtag", strings.Repeat("n", 65)}, "at most 64 characters (it is 65)"},
		{[]string{"addtag", "red", "-color", "red"}, "the colour must be #rrggbb"},
		{[]string{"addtag", "red", "-comment", strings.Repeat("c", 129)}, "at most 128 characters (it is 129)"},
		{[]string{"addtag", "red", "-color"}, "-color needs a colour"},
		{[]string{"addtag", "red", "-x"}, "unknown flag"},
		{[]string{"addtag"}, "needs one NAME"},
		{[]string{"deltag", "nosuch"}, "there is no tag nosuch"},
		{[]string{"deltag"}, "needs one NAME"},
		{[]string{"tags", "x"}, "takes no arguments"},
		{[]string{"porttags", "sim1"}, "needs a DEVICE and a PORT"},
		{[]string{"porttags", "sim1", "x", "firewall"}, "PORT is a number"},
		{[]string{"porttags", "sim1", "49", "firewall"}, "there is no port 49 (ports are 1 to 48)"},
		{[]string{"porttags", "nosuch", "3", "firewall"}, "there is no device nosuch"},
		{[]string{"porttags", "sim1", "3", "nosuch"}, "there is no tag nosuch"},
	} {
		if _, err := cmd(cfg, "", c.args...); err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%q: %v, want %q", c.args, err, c.msg)
		}
	}
	// The 9th tag on a port.
	var many []string
	for i := 1; i <= 9; i++ {
		name := fmt.Sprintf("t%02d", i)
		if _, err := cmd(cfg, "", "addtag", name); err != nil {
			t.Fatal(err)
		}
		many = append(many, name)
	}
	if _, err := cmd(cfg, "", append([]string{"porttags", "sim1", "3"}, many...)...); err == nil ||
		!strings.Contains(err.Error(), "a port carries at most 8 tags (9 were given)") {
		t.Fatalf("9 tags on a port: %v", err)
	}

	out, err = cmd(cfg, "", "porttags", "sim1", "3", "Firewall", "load balancers")
	if err != nil || out != "port 3 of sim1: firewall, load balancers\n" {
		t.Fatalf("porttags: %q, %v", out, err)
	}
	if _, err := cmd(cfg, "", "porttags", "sim1", "4", "firewall"); err != nil {
		t.Fatal(err)
	}
	out, err = cmd(cfg, "", "tags")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out, "\n")
	if lines[0] != "firewall\t#c0392b\t2 ports\tedge firewalls" || lines[1] != "load balancers\t#4a5262\t1 port\t" {
		t.Fatalf("tags:\n%s", out)
	}
	if out, err = cmd(cfg, "", "deltag", "FireWall"); err != nil || out != "tag firewall deleted: it was on 2 ports and in 0 constellations\n" {
		t.Fatalf("deltag: %q, %v", out, err)
	}
	if out, err = cmd(cfg, "", "porttags", "sim1", "3"); err != nil || out != "port 3 of sim1: no tags\n" {
		t.Fatalf("porttags with no names: %q, %v", out, err)
	}
	for _, want := range []string{"cli: tag firewall made", "cli: tags of port 3 of sim1 set: firewall, load balancers", "cli: tag firewall deleted"} {
		if !strings.Contains(r.log.String(), want) {
			t.Errorf("not logged: %q\n%s", want, r.log)
		}
	}
}

// constellations, addconstellation and delconstellation: constellations from the command
// line, whose user is trusted as Root's admins are.
func TestConstellationCommands(t *testing.T) {
	cfg := initialised(t)
	r := serve(t, cfg)
	for _, a := range [][]string{{"addbranch", "Datacenters/Primary"}, {"adddevice", "sim1", "-branch", "Datacenters/Primary"},
		{"adddevice", "sim2"}, {"addtag", "firewall"}, {"addtag", "Load Balancers"},
		{"porttags", "sim1", "1", "firewall"}, {"porttags", "sim1", "2", "firewall", "load balancers"},
		{"porttags", "sim2", "3", "load balancers"}} {
		if _, err := cmd(cfg, "", a...); err != nil {
			t.Fatalf("%q: %v", a, err)
		}
	}
	if out, err := cmd(cfg, "", "constellations"); err != nil || out != "" {
		t.Fatalf("constellations with none: %q, %v", out, err)
	}
	out, err := cmd(cfg, "", "addconstellation", "Load Balancers", "-tags", "load balancers")
	if err != nil || out != "constellation Load Balancers made\n" {
		t.Fatalf("addconstellation: %q, %v", out, err)
	}
	out, err = cmd(cfg, "", "addconstellation", "Edges", "-tags", "Firewall, load balancers", "-all", "-scope", "Datacenters")
	if err != nil || out != "constellation Edges made\n" {
		t.Fatalf("addconstellation -all -scope: %q, %v", out, err)
	}
	for _, c := range []struct {
		args []string
		msg  string
	}{
		{[]string{"addconstellation", "x"}, "needs -tags"},
		{[]string{"addconstellation", "x", "-tags"}, "-tags needs the names of tags"},
		{[]string{"addconstellation", "x", "-tags", "nosuch"}, "there is no tag nosuch"},
		{[]string{"addconstellation", "x", "-tags", "firewall", "-scope", "Nowhere"}, "there is no branch Root/Nowhere"},
		{[]string{"addconstellation", "x", "-tags", "firewall", "-scope"}, "-scope needs a branch path"},
		{[]string{"addconstellation", "x", "-tags", "firewall", "-x"}, "unknown flag"},
		{[]string{"addconstellation", "-tags", "firewall"}, "needs one NAME"},
		{[]string{"addconstellation", strings.Repeat("n", 101), "-tags", "firewall"}, "at most 100 characters"},
		{[]string{"delconstellation", "nosuch"}, "there is no constellation nosuch"},
		{[]string{"delconstellation"}, "needs one NAME"},
		{[]string{"constellations", "x"}, "takes no arguments"},
	} {
		if _, err := cmd(cfg, "", c.args...); err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%q: %v, want %q", c.args, err, c.msg)
		}
	}
	out, err = cmd(cfg, "", "constellations")
	if err != nil {
		t.Fatal(err)
	}
	// By name: the rule, the branch, the ports it gathers (all of them: the command line's
	// user is trusted as Root's admins are).
	if out != "Edges\tall of firewall, Load Balancers\tRoot/Datacenters\t1 port\n"+
		"Load Balancers\tany of Load Balancers\tRoot\t2 ports\n" {
		t.Fatalf("constellations:\n%s", out)
	}

	// Two of one name: delconstellation cannot tell them apart.
	if _, err := cmd(cfg, "", "addconstellation", "edges", "-tags", "firewall"); err != nil {
		t.Fatal(err)
	}
	if _, err := cmd(cfg, "", "delconstellation", "Edges"); err == nil || !strings.Contains(err.Error(), "there are 2 constellations called Edges") {
		t.Fatalf("delconstellation of a name two have: %v", err)
	}
	if out, err = cmd(cfg, "", "delconstellation", "Load Balancers"); err != nil || out != "constellation Load Balancers deleted\n" {
		t.Fatalf("delconstellation: %q, %v", out, err)
	}
	// A deleted tag leaves the rule; with none left, "no tags".
	if _, err := cmd(cfg, "", "deltag", "firewall"); err != nil {
		t.Fatal(err)
	}
	if out, err = cmd(cfg, "", "constellations"); err != nil || out != "Edges\tall of Load Balancers\tRoot/Datacenters\t1 port\n"+
		"edges\tno tags\tRoot\t0 ports\n" {
		t.Fatalf("constellations after deltag:\n%s %v", out, err)
	}
	for _, want := range []string{"cli: constellation Load Balancers made", "cli: constellation Load Balancers deleted"} {
		if !strings.Contains(r.log.String(), want) {
			t.Errorf("not logged: %q\n%s", want, r.log)
		}
	}
}

// selfID reads the ID of the mothership's own record from the (stopped) mothership's database.
func selfID(t *testing.T, cfg config) string {
	t.Helper()
	db, err := store.Open(filepath.Join(cfg.state, dbDir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var id string
	db.View(func(v *store.View) {
		for _, m := range v.Motherships() {
			if m.Role == "primary" {
				id = m.ID
			}
		}
	})
	if id == "" {
		t.Fatal("no record of the mothership itself")
	}
	return id
}

func TestLinkCertCarriesSelfID(t *testing.T) {
	authority, err := ca.Create(t.TempDir(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	now := time.Now()
	cert, _, err := linkCert(dir, authority, "ms-self", now)
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := ca.MothershipID(cert.Leaf); !ok || id != "ms-self" {
		t.Fatalf("ID %q %v", id, ok)
	}
	// kept while the ID is the same
	again, why, err := linkCert(dir, authority, "ms-self", now)
	if err != nil || why != "" || !bytes.Equal(again.Certificate[0], cert.Certificate[0]) {
		t.Fatalf("%q %v, want the stored certificate", why, err)
	}
}

func TestLinkCertReissuedWhenIDMissing(t *testing.T) {
	cfg := initialised(t)
	c, err := ca.Open(cfg.state)
	if err != nil {
		t.Fatal(err)
	}
	// an old-style certificate: valid, not due, but with no ID in it
	old, err := c.ServerCert("ms-other", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	old.Certificate[0] = reshaped(t, cfg.state, old, func(c *x509.Certificate) {
		c.URIs = nil
		c.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	})
	if err := writeLinkCert(cfg.state, old); err != nil {
		t.Fatal(err)
	}
	if _, ok := ca.MothershipID(readCert(t, filepath.Join(cfg.state, "link-cert.pem"))); ok {
		t.Fatal("the test certificate has an ID")
	}
	r := serve(t, cfg)
	leaf := readCert(t, filepath.Join(cfg.state, "link-cert.pem"))
	if id, ok := ca.MothershipID(leaf); !ok || id != selfID(t, cfg) {
		t.Fatalf("ID %q %v after start", id, ok)
	}
	if !strings.Contains(r.log.String(), "the mothership's ID was not in it") {
		t.Fatalf("the reissue not logged:\n%s", r.log)
	}
}

// reshaped makes a certificate like cert, with the template changed by mod, signed with
// the CA's key from the state directory (as a mothership of another version would have
// made it). The public key is cert's own.
func reshaped(t *testing.T, dir string, cert tls.Certificate, mod func(*x509.Certificate)) []byte {
	t.Helper()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	caCert := readCert(t, filepath.Join(dir, "ca-cert.pem"))
	kb, err := os.ReadFile(filepath.Join(dir, "ca-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(kb)
	if blk == nil {
		t.Fatal("no CA key")
	}
	caKey, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: leaf.SerialNumber, Subject: leaf.Subject, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter,
		KeyUsage: leaf.KeyUsage, ExtKeyUsage: leaf.ExtKeyUsage, BasicConstraintsValid: true,
		URIs: leaf.URIs, IPAddresses: leaf.IPAddresses, DNSNames: leaf.DNSNames,
	}
	mod(tmpl)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, leaf.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// A link certificate that is for an address (an IP or DNS SAN, or a CN that is not the
// ID) is reissued to the ID alone, and why is said; one that is exactly right is kept.
func TestLinkCertReissuedWhenIssuedToAnAddress(t *testing.T) {
	const reason = "it was issued to an address, not to the mothership's ID"
	cases := map[string]func(*x509.Certificate){
		"IP SAN":   func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")} },
		"IPv6 SAN": func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("::1")} },
		"DNS SAN":  func(c *x509.Certificate) { c.DNSNames = []string{"mothership.example"} },
		"CN":       func(c *x509.Certificate) { c.Subject.CommonName = "127.0.0.1" },
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			caDir := t.TempDir()
			authority, err := ca.Create(caDir, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			now := time.Now()
			first, _, err := linkCert(dir, authority, "ms-self", now)
			if err != nil {
				t.Fatal(err)
			}
			if first.Leaf.Subject.CommonName != "ms-self" || len(first.Leaf.IPAddresses) != 0 || len(first.Leaf.DNSNames) != 0 {
				t.Fatalf("first certificate: CN %q %v %v", first.Leaf.Subject.CommonName, first.Leaf.IPAddresses, first.Leaf.DNSNames)
			}
			again, why, err := linkCert(dir, authority, "ms-self", now)
			if err != nil || why != "" || !bytes.Equal(again.Certificate[0], first.Certificate[0]) {
				t.Fatalf("exact certificate: %q %v, want it kept", why, err)
			}
			old := first
			old.Certificate = [][]byte{reshaped(t, caDir, first, mod), first.Certificate[1]}
			if err := writeLinkCert(dir, old); err != nil {
				t.Fatal(err)
			}
			fresh, why, err := linkCert(dir, authority, "ms-self", now)
			if err != nil || why != reason {
				t.Fatalf("%q %v, want %q", why, err, reason)
			}
			if fresh.Leaf.Subject.CommonName != "ms-self" || len(fresh.Leaf.IPAddresses) != 0 || len(fresh.Leaf.DNSNames) != 0 {
				t.Fatalf("reissued: CN %q %v %v", fresh.Leaf.Subject.CommonName, fresh.Leaf.IPAddresses, fresh.Leaf.DNSNames)
			}
			if id, ok := ca.MothershipID(fresh.Leaf); !ok || id != "ms-self" {
				t.Fatalf("ID %q %v", id, ok)
			}
		})
	}
}

func TestInitCertHasID(t *testing.T) {
	cfg := initialised(t)
	leaf := readCert(t, filepath.Join(cfg.state, "link-cert.pem"))
	if id, ok := ca.MothershipID(leaf); !ok || id != selfID(t, cfg) {
		t.Fatalf("link certificate ID %q %v, record %q", id, ok, selfID(t, cfg))
	}
}

// ---- reset ----

func resetBackups(t *testing.T, dir string) []string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(dir, "reset-*"))
	return m
}

func TestResetRefusals(t *testing.T) {
	// never initialised
	cfg := newConfig(t)
	cfg.yes = true
	if _, err := cmd(cfg, "", "reset"); err == nil || !strings.Contains(err.Error(), "init") {
		t.Fatalf("reset of an empty state: %v", err)
	}
	if e, _ := os.ReadDir(cfg.state); len(e) != 0 {
		t.Fatal("reset of an empty state made something")
	}
	// running
	cfg = initialised(t)
	cfg.yes = true
	serve(t, cfg)
	if _, err := cmd(cfg, "", "reset"); err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("reset while mothership runs: %v", err)
	}
	if len(resetBackups(t, cfg.state)) != 0 {
		t.Fatal("a backup was made while running")
	}
}

func TestResetNeedsTypedReset(t *testing.T) {
	cfg := initialised(t)
	before, _ := os.ReadFile(filepath.Join(cfg.state, "ca-cert.pem"))
	for _, in := range []string{"", "no\n", "yes\n", "RESET\n"} {
		if _, err := cmd(cfg, in, "reset"); err == nil {
			t.Fatalf("reset on input %q went ahead", in)
		}
		after, _ := os.ReadFile(filepath.Join(cfg.state, "ca-cert.pem"))
		if !bytes.Equal(before, after) || len(resetBackups(t, cfg.state)) != 0 {
			t.Fatalf("input %q changed the state", in)
		}
	}
}

func TestResetWipes(t *testing.T) {
	cfg := initialised(t)
	st := cfg.state
	oldID := certID(readCert(t, filepath.Join(st, "link-cert.pem")))
	oldCA, _ := os.ReadFile(filepath.Join(st, "ca-cert.pem"))
	if oldID == "" {
		t.Fatal("no mothership ID before the reset")
	}
	os.MkdirAll(filepath.Join(st, "events", "x"), 0o700)
	os.WriteFile(filepath.Join(st, "events", "x", "e"), []byte("e"), 0o600)
	os.WriteFile(filepath.Join(st, "stray"), []byte("s"), 0o600)

	out, err := cmd(cfg, "reset\n", "reset")
	if err != nil {
		t.Fatalf("reset: %v (%s)", err, out)
	}
	if len(resetBackups(t, st)) != 0 {
		t.Fatal("a backup was made")
	}
	for _, n := range []string{"events", "stray"} {
		if _, err := os.Lstat(filepath.Join(st, n)); err == nil {
			t.Fatalf("%s survived", n)
		}
	}
	newCA, _ := os.ReadFile(filepath.Join(st, "ca-cert.pem"))
	if bytes.Equal(newCA, oldCA) {
		t.Fatal("same CA after reset")
	}
	if id := certID(readCert(t, filepath.Join(st, "link-cert.pem"))); id == "" || id == oldID {
		t.Fatalf("mothership ID after reset: %q (before %q)", id, oldID)
	}
	for _, want := range []string{"leave", "join", "CA fingerprint"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	// -y needs no input; the new state serves
	cfg.yes = true
	if out, err := cmd(cfg, "", "reset"); err != nil {
		t.Fatalf("reset -y: %v (%s)", err, out)
	}
	if len(resetBackups(t, st)) != 0 {
		t.Fatal("a backup was made")
	}
	r := serve(t, cfg)
	if out, err := cmd(cfg, "", "devices"); err != nil || strings.TrimSpace(out) != "" && !strings.Contains(out, "no devices") {
		t.Fatalf("devices after reset: %q %v", out, err)
	}
	_ = r
}

// A failed fresh start after the wipe leaves the directory empty, which init accepts.
func TestResetFailureLeavesEmpty(t *testing.T) {
	t.Cleanup(func() { initFault = nil })
	cfg := initialised(t)
	cfg.yes = true
	initFault = func(s string) error {
		if s == "web" {
			return errors.New("injected failure")
		}
		return nil
	}
	if _, err := cmd(cfg, "", "reset"); err == nil || !strings.Contains(err.Error(), "init") {
		t.Fatalf("reset failing: %v", err)
	}
	if e, _ := os.ReadDir(cfg.state); len(e) != 0 {
		t.Fatalf("left %d entries", len(e))
	}
	initFault = nil
	if out, err := cmd(cfg, "", "init"); err != nil {
		t.Fatalf("init after: %v (%s)", err, out)
	}
}

// reset wipes only a mothership's state: all of init's files, and a database holding the
// mothership's own record. Anything else is refused and left as it is, also with -y.
func TestResetRefusesWhatIsNotAMothershipState(t *testing.T) {
	snapshot := func(dir string) map[string]string {
		m := map[string]string{}
		filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				b, _ := os.ReadFile(p)
				m[p] = string(b)
			}
			return nil
		})
		return m
	}
	same := func(a, b map[string]string) bool {
		if len(a) != len(b) {
			return false
		}
		for k, v := range a {
			if w, ok := b[k]; !ok || w != v {
				return false
			}
		}
		return true
	}
	refused := func(t *testing.T, cfg config, want string) {
		t.Helper()
		before := snapshot(cfg.state)
		for _, yes := range []bool{false, true} {
			cfg.yes = yes
			_, err := cmd(cfg, "reset\n", "reset")
			if err == nil || !strings.Contains(err.Error(), "does not look like a mothership") || !strings.Contains(err.Error(), want) {
				t.Fatalf("reset (yes=%v): %v (want a refusal naming %q)", yes, err, want)
			}
			if !same(before, snapshot(cfg.state)) {
				t.Fatalf("reset (yes=%v) changed the directory", yes)
			}
		}
	}

	// a db entry and other files only (a home directory)
	cfg := newConfig(t)
	os.MkdirAll(filepath.Join(cfg.state, "db"), 0o700)
	os.WriteFile(filepath.Join(cfg.state, "notes.txt"), []byte("mine"), 0o600)
	os.WriteFile(filepath.Join(cfg.state, "db", "x"), []byte("x"), 0o600)
	refused(t, cfg, "ca-cert.pem")

	// every file present, but the database is not a mothership's
	cfg = newConfig(t)
	for _, n := range initFiles {
		if n == "db" {
			os.MkdirAll(filepath.Join(cfg.state, n), 0o700)
		} else {
			os.WriteFile(filepath.Join(cfg.state, n), []byte("x"), 0o600)
		}
	}
	refused(t, cfg, "database")

	// a real state with one init file removed
	for _, n := range initFiles {
		if n == "db" {
			continue
		}
		cfg = initialised(t)
		os.Remove(filepath.Join(cfg.state, n))
		refused(t, cfg, n)
	}
}

// A temporary folder without room for the database's copy is said as that, not as a database
// that cannot be read; nothing changes.
func TestResetSaysTheTemporaryFolderIsFull(t *testing.T) {
	cfg := initialised(t)
	cfg.yes = true
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	copyFS = func(dir string, _ fs.FS) error {
		return &os.PathError{Op: "Copy", Path: dir, Err: &os.PathError{Op: "write", Path: dir, Err: syscall.ENOSPC}}
	}
	t.Cleanup(func() { copyFS = os.CopyFS })
	before, _ := self(t, cfg)
	_, err := cmd(cfg, "", "reset")
	if err == nil || !strings.Contains(err.Error(), tmp) || !strings.Contains(err.Error(), "no space left on device") ||
		strings.Contains(err.Error(), "cannot be read") || strings.Contains(err.Error(), "does not look like") {
		t.Fatalf("a full temporary folder: %v", err)
	}
	if now, _ := self(t, cfg); now != before {
		t.Fatal("the state changed")
	}
	// another failure is the database's
	copyFS = func(string, fs.FS) error { return syscall.EIO }
	if _, err := cmd(cfg, "", "reset"); err == nil || !strings.Contains(err.Error(), "the database cannot be read") {
		t.Fatalf("a database that cannot be read: %v", err)
	}
}

// self is the mothership's own record in the state's database, and the units' database
// version.
func self(t *testing.T, cfg config) (m store.Mothership, version uint64) {
	t.Helper()
	db, err := store.Open(filepath.Join(cfg.state, dbDir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.View(func(v *store.View) {
		version = uint64(v.Meta().UnitDBVersion)
		for _, x := range v.Motherships() {
			if x.Role == "primary" {
				m = x
			}
		}
	})
	return m, version
}

// rename changes the name and the link address units are told, and nothing else: the ID,
// the CA and the link's certificate stay, so no unit joins again.
func TestRename(t *testing.T) {
	cfg := initialised(t)
	was, v0 := self(t, cfg)
	ca0, _ := os.ReadFile(filepath.Join(cfg.state, "ca-cert.pem"))
	link0, _ := os.ReadFile(filepath.Join(cfg.state, "link-cert.pem"))
	_, port, _ := net.SplitHostPort(cfg.link)

	to := cfg
	to.name = "::1"
	out, err := cmd(to, "", "rename")
	if err != nil {
		t.Fatalf("rename: %v (%s)", err, out)
	}
	now, v1 := self(t, cfg)
	want := net.JoinHostPort("::1", port)
	if now.ID != was.ID || now.Role != "primary" || now.Name != "::1" || now.Address != want {
		t.Fatalf("the record is %+v, was %+v", now, was)
	}
	if v1 <= v0 {
		t.Errorf("the units' database version did not go up: %d, was %d", v1, v0)
	}
	if !strings.Contains(out, was.Address) || !strings.Contains(out, want) {
		t.Errorf("the output names neither address: %s", out)
	}
	if b, _ := os.ReadFile(filepath.Join(cfg.state, "ca-cert.pem")); !bytes.Equal(b, ca0) {
		t.Error("the CA changed")
	}
	if b, _ := os.ReadFile(filepath.Join(cfg.state, "link-cert.pem")); !bytes.Equal(b, link0) {
		t.Error("the link's certificate changed")
	}

	// it serves under the new name (given, or none), not under the old one
	if err := run(context.Background(), cfg, io.Discard, nil); err == nil {
		t.Fatal("served under the old name")
	}
	r := serve(t, to)
	if err := r.stop(); err != nil {
		t.Fatal(err)
	}
	if c := readCert(t, filepath.Join(cfg.state, "web-cert.pem")); c.VerifyHostname("::1") != nil {
		t.Errorf("the web UI's certificate is not for the new name: %v %v", c.DNSNames, c.IPAddresses)
	}
	if b, _ := os.ReadFile(filepath.Join(cfg.state, "link-cert.pem")); !bytes.Equal(b, link0) {
		t.Error("the link's certificate changed at the start after the rename")
	}

	// the same name again: nothing to do, and the version stays
	if out, err := cmd(to, "", "rename"); err != nil || !strings.Contains(out, "already") {
		t.Fatalf("the same name again: %v (%s)", err, out)
	}
	if _, v2 := self(t, cfg); v2 != v1 {
		t.Errorf("a rename to the same name changed the version: %d, was %d", v2, v1)
	}
}

// Without -link the port units are told stays the one given at init; with it, it changes.
func TestRenameKeepsThePort(t *testing.T) {
	cfg := initialised(t)
	_, port, _ := net.SplitHostPort(cfg.link)
	to := cfg
	to.name, to.link = "localhost", ":7022" // the flag's default: -link not given
	if out, err := cmd(to, "", "rename"); err != nil {
		t.Fatalf("rename: %v (%s)", err, out)
	}
	if now, _ := self(t, cfg); now.Address != net.JoinHostPort("localhost", port) {
		t.Fatalf("without -link the address is %s, want port %s", now.Address, port)
	}
	to.link, to.linkGiven = ":7500", true
	if out, err := cmd(to, "", "rename"); err != nil {
		t.Fatalf("rename with -link: %v (%s)", err, out)
	}
	if now, _ := self(t, cfg); now.Address != "localhost:7500" {
		t.Fatalf("with -link the address is %s", now.Address)
	}
}

func TestRenameRefusals(t *testing.T) {
	// never initialised
	cfg := newConfig(t)
	if _, err := cmd(cfg, "", "rename"); err == nil || !strings.Contains(err.Error(), "init") {
		t.Fatalf("rename of an empty state: %v", err)
	}
	if e, _ := os.ReadDir(cfg.state); len(e) != 0 {
		t.Fatal("rename of an empty state made something")
	}
	cfg = initialised(t)
	was, v0 := self(t, cfg)
	same := func(what string) {
		t.Helper()
		if now, v := self(t, cfg); now != was || v != v0 {
			t.Fatalf("%s changed the record: %+v", what, now)
		}
	}
	// no name: the host's own is not guessed at
	to := cfg
	to.name = ""
	if _, err := cmd(to, "", "rename"); err == nil || !strings.Contains(err.Error(), "-name") {
		t.Fatalf("rename without -name: %v", err)
	}
	same("no -name")
	for _, bad := range []string{"a b", "host:7022", "[::1]", "-x", "a/b"} {
		to.name = bad
		if _, err := cmd(to, "", "rename"); err == nil {
			t.Fatalf("rename to %q went ahead", bad)
		}
		same(bad)
	}
	to.name = "localhost"
	if _, err := cmd(to, "", "rename", "extra"); err == nil {
		t.Fatal("rename with an argument went ahead")
	}
	same("an argument")
	// running
	serve(t, cfg)
	if _, err := cmd(to, "", "rename"); err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("rename while mothership runs: %v", err)
	}
}

// The login notice from the command line: notice shows it, setnotice takes it from
// standard input (blank: none), and the login page shows what was set.
func TestNoticeCommands(t *testing.T) {
	cfg := initialised(t)
	r := serve(t, cfg)
	if out, err := cmd(cfg, "", "notice"); err != nil || out != "there is no login notice\n" {
		t.Fatalf("notice with none: %q, %v", out, err)
	}
	text := "NOTICE: authorized users only.\nActivity is recorded.\n"
	if out, err := cmd(cfg, text+"\n\n", "setnotice"); err != nil || out != "the login notice is set (2 lines)\n" {
		t.Fatalf("setnotice: %q, %v", out, err)
	}
	if out, err := cmd(cfg, "", "notice"); err != nil || out != text {
		t.Fatalf("notice: %q, %v", out, err)
	}
	resp, err := webClient(t, cfg, nil).Get("https://" + r.web + "/login")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(page), "NOTICE: authorized users only.") {
		t.Fatalf("the login page lacks the notice:\n%s", page)
	}
	for _, c := range []struct{ in, want string }{
		{"café\n", "plain letters"},
		{strings.Repeat("x", 2049), "at most 2048"},
		{strings.Repeat("x", 70<<10), "too long"},
	} {
		if _, err := cmd(cfg, c.in, "setnotice"); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("setnotice of a bad text: %v, want %q", err, c.want)
		}
	}
	if out, _ := cmd(cfg, "", "notice"); out != text {
		t.Fatalf("a refused notice changed it: %q", out)
	}
	for _, args := range [][]string{{"notice", "x"}, {"setnotice", "x"}} {
		if _, err := cmd(cfg, "", args...); err == nil || !strings.Contains(err.Error(), "takes no arguments") {
			t.Fatalf("%v: %v", args, err)
		}
	}
	if out, err := cmd(cfg, " \n", "setnotice"); err != nil || out != "the login notice is removed\n" {
		t.Fatalf("setnotice of a blank text: %q, %v", out, err)
	}
	if out, _ := cmd(cfg, "", "notice"); out != "there is no login notice\n" {
		t.Fatalf("after the removal: %q", out)
	}
}

func TestVersionCommand(t *testing.T) {
	if version != "dev" {
		t.Fatalf("version = %q in a test build, want dev", version)
	}
	if got, want := versionLine(), "mothership "+version+"\n"; got != want {
		t.Fatalf("versionLine() = %q, want %q", got, want)
	}
}

// The version command needs no -state: main prints the line and exits 0.
func TestVersionNeedsNoState(t *testing.T) {
	if os.Getenv("MOTHERSHIP_TEST_VERSION") == "1" {
		os.Args = []string{"mothership", "version"}
		main()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestVersionNeedsNoState$")
	cmd.Env = append(os.Environ(), "MOTHERSHIP_TEST_VERSION=1")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("mothership version: %v: %s", err, errb.String())
	}
	if !strings.HasPrefix(out.String(), "mothership dev\n") {
		t.Fatalf("output = %q", out.String())
	}
}

// asMain runs main with args in a process of its own.
func asMain(t *testing.T, args ...string) (out, errs string, code int) {
	t.Helper()
	c := exec.Command(os.Args[0], "-test.run=^TestMainAlone$")
	c.Env = append(os.Environ(), "MOTHERSHIP_TEST_ARGS="+strings.Join(args, "\n"), "MOTHERSHIP_TEST_MAIN=1")
	var o, e bytes.Buffer
	c.Stdout, c.Stderr = &o, &e
	if err := c.Run(); err != nil && c.ProcessState == nil {
		t.Fatal(err)
	}
	return o.String(), e.String(), c.ProcessState.ExitCode()
}

func TestMainAlone(t *testing.T) {
	if os.Getenv("MOTHERSHIP_TEST_MAIN") != "1" {
		t.Skip("only as another test's program")
	}
	os.Args = []string{"mothership"}
	if a := os.Getenv("MOTHERSHIP_TEST_ARGS"); a != "" {
		os.Args = append(os.Args, strings.Split(a, "\n")...)
	}
	main()
	os.Exit(0)
}

func TestHelp(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"-h"}, {"--help"}, {"-state", "/nonexistent", "help"}} {
		out, errs, code := asMain(t, args...)
		if code != 0 || errs != "" || !strings.HasPrefix(out, "usage: mothership ") {
			t.Fatalf("%v: %d, %q, %q", args, code, out, errs)
		}
		for c := range commandFields {
			if !strings.Contains(out, "\n  "+c) {
				t.Errorf("the help lacks %s", c)
			}
		}
	}
}

// Serving needs -state; a command without it is for the installed service.
func TestWithoutState(t *testing.T) {
	for _, args := range [][]string{nil, {"-listen", "127.0.0.1:0"}} {
		if out, errs, code := asMain(t, args...); code != 2 || out != "" || !strings.HasPrefix(errs, "usage: ") {
			t.Fatalf("%v: %d, %q, %q", args, code, out, errs)
		}
	}
	if _, err := os.Stat(defaultState); err == nil {
		t.Skip("a mothership is installed here")
	}
	if _, errs, code := asMain(t, "users"); code != 1 || !strings.Contains(errs, defaultState) {
		t.Fatalf("a command: %d, %q", code, errs)
	}
}

func TestUsersCommand(t *testing.T) {
	cfg := initialised(t)
	serve(t, cfg)
	if _, err := cmd(cfg, "a long password\na long password\n", "useradd", "zoe"); err != nil {
		t.Fatal(err)
	}
	out, err := cmd(cfg, "", "users")
	if want := "admin\tadministrators\tadministrator\tTOTP off\nzoe\tno groups\tnot an administrator\tTOTP off\n"; err != nil || out != want {
		t.Fatalf("users: %q, %v", out, err)
	}
	if _, err := cmd(cfg, "", "users", "zoe"); err == nil {
		t.Fatal("users takes a name")
	}
}

// Idle connections, as many as there may be and from many addresses, keep nobody out of the
// web UI, do not push out who is logged in, and do not touch a unit's link.
func TestIdleConnectionsKeepNobodyOut(t *testing.T) {
	cfg := initialised(t)
	r := serve(t, cfg)
	out, err := cmd(cfg, "", "adddevice", "sim1")
	if err != nil {
		t.Fatal(err)
	}
	dev := fields(out)
	unit := t.TempDir()
	if err := uplink.Join(unit, dev["address"], "sim1", dev["code"], dev["fingerprint"], false, time.Now()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- uplink.Run(ctx, unit, filepath.Join(t.TempDir(), "uplink.json"), "", "", nil, func() link.Unit { return link.Unit{Model: "SLC16", Ports: 16} },
			func() link.Health { return link.Health{} }, func(string, ...any) {})
	}()
	t.Cleanup(func() { cancel(); <-done })
	online := func() bool {
		got, _ := cmd(cfg, "", "devices")
		return strings.HasPrefix(got, "sim1 Root online ")
	}
	eventually(t, "sim1 online", online)
	links := strings.Count(r.log.String(), "ended")

	if _, err := cmd(cfg, "pass word and more\npass word and more\n", "useradd", "amy"); err != nil {
		t.Fatal(err)
	}
	from := func(ip string) *net.Dialer {
		return &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}, Timeout: 10 * time.Second}
	}
	person := func(ip string) (get func(method, path string, form url.Values) *http.Response, dials *atomic.Int32) {
		dials = new(atomic.Int32)
		c := webClient(t, cfg, nil)
		c.Timeout = 30 * time.Second
		c.Jar, _ = cookiejar.New(nil)
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		tr := c.Transport.(guardtest.Transport).Transport
		tr.ForceAttemptHTTP2 = true
		tr.DialContext = func(ctx context.Context, network, a string) (net.Conn, error) {
			dials.Add(1)
			return from(ip).DialContext(ctx, network, a)
		}
		return func(method, path string, form url.Values) *http.Response {
			t.Helper()
			req, _ := http.NewRequest(method, "https://"+r.web+path, strings.NewReader(form.Encode()))
			req.Header.Set("Origin", "https://"+r.web)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			goesTo(resp) // the whole body, kept
			return resp
		}, dials
	}
	amy := url.Values{"name": {"amy"}, "password": {"pass word and more"}}
	first, dials := person("127.0.0.2")
	if resp := first("POST", "/login", amy); goesTo(resp) != "/" {
		t.Fatalf("the first login: %d", resp.StatusCode)
	}
	var idle []net.Conn
	for i := range maxConns + maxConnsPerIP {
		c, err := from(fmt.Sprintf("127.0.1.%d", i%8+1)).Dial("tcp", r.web)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		idle = append(idle, c)
	}
	second, _ := person("127.0.0.3")
	if resp := second("POST", "/login", amy); goesTo(resp) != "/" {
		t.Errorf("a login beside them: %d", resp.StatusCode)
	}
	if resp := first("GET", "/totp", nil); resp.StatusCode != http.StatusOK || dials.Load() != 1 {
		t.Errorf("who was logged in: %d, %d connections", resp.StatusCode, dials.Load())
	}
	open := 0
	for _, c := range idle {
		c.SetReadDeadline(time.Now().Add(5 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); errors.Is(err, os.ErrDeadlineExceeded) {
			open++
		}
	}
	if open > maxConns-2 || open < maxConns/2 {
		t.Errorf("%d idle connections open", open)
	}
	if !online() || strings.Count(r.log.String(), "ended") != links {
		t.Errorf("the unit's link was touched:\n%s", r.log)
	}
}
