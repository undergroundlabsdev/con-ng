// SPDX-License-Identifier: GPL-2.0-only

package ups

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/masterkey/masterkeytest"
)

func newCert(t *testing.T, name string, key any) *tls.Certificate {
	t.Helper()
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotAfter: time.Now().Add(time.Hour)}
	var pub any
	switch k := key.(type) {
	case *rsa.PrivateKey:
		pub = &k.PublicKey
	case *ecdsa.PrivateKey:
		pub = &k.PublicKey
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func rsaCert(t *testing.T, name string) *tls.Certificate {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return newCert(t, name, k)
}

// upsd is a NUT server as far as the client asks: what it was told is in got.
type upsd struct {
	l    net.Listener
	mu   sync.Mutex
	cert *tls.Certificate // nil: no STARTTLS
	cfg  *tls.Config
	vars map[string]string // of the UPS name
	name string
	pw   string
	got  []string
	hold chan struct{} // a handshake waits for it

	behind string // sent with OK STARTTLS
	answer string // to every GET VAR
	serve  int    // so many commands on a connection, then it closes; 0: no limit
	conns  int
}

func newUpsd(t *testing.T, name string) *upsd {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &upsd{l: l, name: name, vars: map[string]string{"ups.status": "OL", "battery.charge": "97", "battery.runtime": "1820", "ups.mfr": "ACME", "ups.model": `Pow "X" 1500`}}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go u.one(c)
		}
	}()
	return u
}

func (u *upsd) entry(link string) Entry {
	return Entry{Server: "127.0.0.1", Port: u.l.Addr().(*net.TCPAddr).Port, Name: u.name, Link: link, Feeds: true}
}

func (u *upsd) set(f func()) { u.mu.Lock(); f(); u.mu.Unlock() }

func (u *upsd) told(s string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	n := 0
	for _, g := range u.got {
		if strings.Contains(g, s) {
			n++
		}
	}
	return n
}

func (u *upsd) one(c net.Conn) {
	defer func() { c.Close() }()
	u.set(func() { u.conns++ })
	r := bufio.NewReader(c)
	secure := false
	for n := 1; ; n++ {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		u.mu.Lock()
		u.got = append(u.got, fmt.Sprintf("%v %s", secure, line))
		cert, cfg, vars, behind, answer, serve, hold := u.cert, u.cfg, u.vars, u.behind, u.answer, u.serve, u.hold
		v, has := "", false
		if q := "GET VAR " + quoted(u.name) + " "; strings.HasPrefix(line, q) {
			v, has = vars[line[len(q):]]
		}
		pw := u.pw
		u.mu.Unlock()
		if serve > 0 && n > serve {
			return
		}
		switch w, rest, _ := strings.Cut(line, " "); w {
		case "STARTTLS":
			if cert == nil {
				io.WriteString(c, "ERR FEATURE-NOT-CONFIGURED\n")
				continue
			}
			io.WriteString(c, "OK STARTTLS\n"+behind)
			if hold != nil {
				<-hold
			}
			k := &tls.Config{}
			if cfg != nil {
				k = cfg.Clone()
			}
			k.Certificates = []tls.Certificate{*cert}
			s := tls.Server(c, k)
			if s.Handshake() != nil {
				return
			}
			c, r, secure = s, bufio.NewReader(s), true
		case "GET":
			switch {
			case answer != "":
				io.WriteString(c, answer)
			case has:
				fmt.Fprintf(c, "VAR %s %s %s\n", u.name, rest[strings.LastIndex(rest, " ")+1:], quoted(v))
			default:
				io.WriteString(c, "ERR VAR-NOT-SUPPORTED\n")
			}
		case "LIST":
			fmt.Fprintf(c, "BEGIN LIST UPS\nUPS %s \"Rack UPS\"\nUPS other \"x\"\nEND LIST UPS\n", u.name)
		case "USERNAME":
			io.WriteString(c, "OK\n")
		case "PASSWORD":
			pw = rest
			u.set(func() { u.pw = pw })
			io.WriteString(c, "OK\n")
		case "LOGIN":
			if pw != quoted(`p"w\1`) {
				io.WriteString(c, "ERR ACCESS-DENIED\n")
				continue
			}
			io.WriteString(c, "OK\n")
		case "LOGOUT":
			io.WriteString(c, "OK Goodbye\n")
			return
		default:
			io.WriteString(c, "ERR UNKNOWN-COMMAND\n")
		}
	}
}

func free() gates { return gates{func(string) (func(), error) { return func() {}, nil }} }

func shortTime(t *testing.T, d time.Duration) {
	was := connectTime
	connectTime = d
	t.Cleanup(func() { connectTime = was })
}

func TestValue(t *testing.T) {
	for _, c := range []struct {
		line, name, want string
		ok               bool
	}{
		{`VAR rack ups.status "OL CHRG"`, "rack", "OL CHRG", true},
		{`VAR rack ups.status "Pow \"X\" \\ 1500"`, "rack", `Pow "X" \ 1500`, true},
		{`VAR a b ups.status "OL"`, "a b", "OL", true},
		{`VAR "a \"b" ups.status "OL"`, `a "b`, "OL", true},
		{`VAR rack ups.status ""`, "rack", "", true},
		{`VAR rack ups.status "OL`, "rack", "", false},
		{`VAR rack ups.status "OL" x`, "rack", "OL", false},
		{`VAR other ups.status "OL"`, "rack", "", false},
		{`VAR rack ups.load "OL"`, "rack", "", false},
		{`OK`, "rack", "", false}, {``, "rack", "", false}, {`VAR rack ups.status OL`, "rack", "", false},
	} {
		if v, ok := value(c.line, c.name, "ups.status"); ok != c.ok || ok && v != c.want {
			t.Errorf("%s: %q %v", c.line, v, ok)
		}
	}
	for s, want := range map[string]int{"97": 97, "97.0": 97, "0": 0, "100": 100, "101": -1, "-1": -1, "+5": -1, "": -1, "x": -1, "5x": -1, "5.x": -1, "99999999999999999999": -1, "007": 7} {
		if n := number(s, 100); n != want {
			t.Errorf("%q: %d", s, n)
		}
	}
}

func TestReadsInClear(t *testing.T) {
	u := newUpsd(t, `ra"c\k 1`)
	l, err := open(t.Context(), u.entry(Clear), free(), false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.close()
	r, err := l.read()
	if err != nil || r != (Reading{"OL", 97, 1820}) {
		t.Fatal(r, err)
	}
	a, err := l.about()
	if err != nil || a != (about{"ACME", `Pow "X" 1500`, -1}) {
		t.Fatal(a, err)
	}
	if n, err := l.names(); err != nil || !slices.Equal(n, []string{u.name, "other"}) {
		t.Fatal(n, err)
	}
	u.set(func() { u.vars = map[string]string{"ups.status": "OB"} })
	if r, err := l.read(); err != nil || r != (Reading{"OB", -1, -1}) {
		t.Fatal(r, err)
	}
	u.set(func() { u.vars = nil })
	if _, err := l.read(); err != errNoState {
		t.Fatal(err)
	}
	for word, want := range map[string]string{"DATA-STALE": "what the server knows of it is old (DATA-STALE)", "X\x1b[2J": "the server answered X?[2J"} {
		u.set(func() { u.answer = "ERR " + word + "\n" })
		var s said
		if _, err := l.read(); !errors.As(err, &s) || err.Error() != want {
			t.Error(err)
		}
	}
	// A line with no end ends the connection.
	u.set(func() { u.answer = "VAR " + strings.Repeat("a", 9000) + "\n" })
	if _, err := l.read(); err != errLine {
		t.Fatal(err)
	}
}

func TestSilence(t *testing.T) {
	shortTime(t, 300*time.Millisecond)
	l, err := net.Listen("tcp", "127.0.0.1:0") // the kernel takes the connection, nobody answers
	if err != nil {
		t.Fatal(err)
	}
	e := Entry{Server: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, Name: "x", Link: Clear}
	if _, err := open(t.Context(), e, free(), false, false); err == nil || err.Error() != "no answer in time" {
		t.Error(err)
	}
	l.Close()
	if _, err := open(t.Context(), e, free(), false, false); err == nil || err.Error() != "connection refused" {
		t.Error(err)
	}
	e.Server = "no-such-host.invalid"
	if _, err := open(t.Context(), e, free(), false, false); err == nil || strings.Contains(err.Error(), "127.") {
		t.Error(err)
	}
}

func TestEncrypted(t *testing.T) {
	shortTime(t, 5*time.Second)
	u := newUpsd(t, "rack")
	u.cert = rsaCert(t, "nas") // as a NAS makes it itself
	e := u.entry(TLS)
	l, err := open(t.Context(), e, free(), true, false)
	if err != nil {
		t.Fatal(err)
	}
	l.close()
	if l.cert == nil || len(l.cert.Fingerprint) != 96 || l.cert.Subject != "nas" || l.cert.Key != "RSA 2048" {
		t.Fatalf("%+v", l.cert)
	}
	e.Cert = l.cert.Fingerprint
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		u.set(func() {
			u.cfg = &tls.Config{MaxVersion: version, CipherSuites: []uint16{tls.TLS_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384}}
		})
		l, err = open(t.Context(), e, free(), false, false)
		if err != nil {
			t.Fatalf("%x: %v", version, err)
		}
		if r, err := l.read(); err != nil || r.Status != "OL" {
			t.Fatal(r, err)
		}
		l.close()
	}
	// Another certificate: the server gets nothing.
	u.set(func() { u.cert, u.got = rsaCert(t, "nas"), nil })
	if _, err := open(t.Context(), e, free(), false, false); err != errOtherCert {
		t.Error(err)
	}
	time.Sleep(100 * time.Millisecond)
	if u.told("") != 1 {
		t.Errorf("sent: %q", u.got)
	}
	// Weaker than this unit takes.
	for i, weak := range []*tls.Config{{CurvePreferences: []tls.CurveID{tls.CurveP256}}, {MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}}} {
		u.set(func() { u.cfg = weak })
		if _, err := open(t.Context(), e, free(), true, false); err != errWeak {
			t.Error(i, err)
		}
	}
	// Something in clear behind OK STARTTLS.
	u.set(func() { u.cfg, u.behind = nil, "VAR rack ups.status \"OB LB\"\n" })
	if _, err := open(t.Context(), e, free(), true, false); err != errBehind {
		t.Error(err)
	}
	// No encryption any more.
	u.set(func() { u.behind, u.cert, u.got = "", nil, nil })
	if _, err := open(t.Context(), e, free(), false, false); err != errNoTLS {
		t.Error(err)
	}
	if u.told("") != 1 {
		t.Errorf("sent: %q", u.got)
	}
	// One that has it now, and a link set to clear.
	u.set(func() { u.cert = newCert(t, "e", ecKey(t)) })
	if _, err := open(t.Context(), u.entry(Clear), free(), false, false); err != errOffersTLS {
		t.Error(err)
	}
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// unit is a Manager on a clock of its own: a second is 5 ms.
type unit struct {
	*Manager
	mu     sync.Mutex
	alerts []string
	asks   []bool
	state  string
	why    string
	refuse error
}

func newUnit(t *testing.T, c Config) *unit {
	t.Helper()
	u := &unit{Manager: &Manager{State: t.TempDir(), Run: t.TempDir(), second: 5 * time.Millisecond}}
	began := time.Now()
	u.Uptime = func() int64 { return 1000 + int64(time.Since(began)/u.second) }
	u.Alert = func(s string) { u.mu.Lock(); u.alerts = append(u.alerts, s); u.mu.Unlock() }
	u.Note = u.Alert
	u.Power = func(again bool) error {
		u.mu.Lock()
		defer u.mu.Unlock()
		u.asks = append(u.asks, again)
		return u.refuse
	}
	u.PowerState = func() (string, string) { u.mu.Lock(); defer u.mu.Unlock(); return u.state, u.why }
	if err := Save(u.State, c); err != nil {
		t.Fatal(err)
	}
	if err := u.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	return u
}

func (u *unit) said(s string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.ContainsFunc(u.alerts, func(a string) bool { return strings.Contains(a, s) })
}

func (u *unit) asksNow() []bool { u.mu.Lock(); defer u.mu.Unlock(); return slices.Clone(u.asks) }

func until(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !f(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not within 20 s: %s", what)
		}
	}
}

func one(e Entry, f func(c *Config)) Config {
	c := Default()
	c.Entries = []Entry{e}
	if f != nil {
		f(&c)
	}
	return c
}

func TestAcceptAndPassword(t *testing.T) {
	masterkeytest.New(t, 7, "clear") // whatever form the others are in, this one is never in clear
	s := newUpsd(t, "rack")
	s.cert = rsaCert(t, "nas")
	u := newUnit(t, one(s.entry(TLS), func(c *Config) { c.Entries[0].User = "monitor" }))
	until(t, "not accepted", func() bool { return strings.Contains(u.Page().Entries[0].Now.Text, "not been accepted") })
	if s.told("") != 0 {
		t.Error("connected before")
	}
	if err := u.Accept(1, strings.Repeat("a", 96)); err == nil {
		t.Error("a certificate nobody has seen")
	}
	r, err := u.Test(t.Context(), 1)
	if err != nil || r.Certificate == nil || r.Accepted || r.Error != errNotAccepted.Error() || s.told("true ") != 0 {
		t.Fatalf("%+v %v %q", r, err, s.got)
	}
	if err := u.Accept(1, r.Certificate.Fingerprint); err != nil {
		t.Fatal(err)
	}
	until(t, "read", func() bool { return u.Status().Text == "on mains, 97 %, 30 min" })
	if err := u.SetPassword(1, `p"w\1`); err != nil {
		t.Fatal(err)
	}
	masterkeytest.Nowhere(t, u.State, `w\\1`)
	masterkeytest.Nowhere(t, u.State, `w\1`)
	until(t, "read again", func() bool { return s.told("true GET VAR \"rack\" ups.status") > 2 })
	if s.told("PASSWORD") != 0 {
		t.Error("logged in without the safe shutdown")
	}
	if r, _ = u.Test(t.Context(), 1); r.Error != "" || r.Login != "ok" || !r.Accepted || !r.Encrypted || r.Text != "on mains, 97 %, 30 min" || r.Model != `Pow "X" 1500` {
		t.Fatalf("%+v", r)
	}
	c := u.Config()
	c.Shutdown = true
	c.Entries = slices.Clone(c.Entries)
	c.Entries[0].Cert = strings.Repeat("b", 96) // what a page sends is not what is accepted
	if err := u.Set(c); err != nil {
		t.Fatal(err)
	}
	until(t, "logged in", func() bool { return u.Page().Entries[0].Login == "ok" })
	if s.told("false PASSWORD") != 0 {
		t.Error("in clear")
	}
	// Another server: neither the password nor the certificate goes with it.
	o := newUpsd(t, "rack")
	o.cert = s.cert
	c.Entries = []Entry{o.entry(TLS)}
	c.Entries[0].User, c.Entries[0].Cert = "monitor", r.Certificate.Fingerprint
	if err := u.Set(c); err != nil {
		t.Fatal(err)
	}
	if p := u.Page().Entries[0]; p.PasswordSet || p.Cert != "" {
		t.Errorf("%+v", p)
	}
	if _, err := os.Stat(filepath.Join(u.State, masterkey.UPSFile)); !os.IsNotExist(err) {
		t.Error(err)
	}
}

func TestNoMasterKey(t *testing.T) {
	masterkeytest.New(t, 0, "clear")
	s := newUpsd(t, "rack")
	u := newUnit(t, one(s.entry(Clear), func(c *Config) { c.Entries[0].User = "monitor" }))
	if err := u.SetPassword(1, "geheim"); err == nil || !strings.Contains(err.Error(), "no master key") {
		t.Error(err)
	}
	masterkeytest.Nowhere(t, u.State, "geheim")
	if err := u.SetPassword(1, ""); err != nil {
		t.Error(err)
	}
	// Another unit's key: said, and kept until it is entered again.
	masterkeytest.New(t, 7, "clear")
	if err := u.SetPassword(1, "geheim"); err != nil {
		t.Fatal(err)
	}
	masterkeytest.New(t, 8, "clear")
	v := &unit{Manager: &Manager{State: u.State, Run: t.TempDir(), Uptime: u.Uptime}}
	v.Alert = func(string) {}
	v.Note = func(s string) { v.alerts = append(v.alerts, s) }
	if err := v.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if p := v.Page().Entries[0]; p.PasswordSet || p.PasswordLost == "" || !v.said("the password for UPS 1 cannot be read") {
		t.Errorf("%+v %q", p, v.alerts)
	}
}

func TestClearLinkSendsNoPasswordUnlessTicked(t *testing.T) {
	masterkeytest.New(t, 7, "sealed")
	s := newUpsd(t, "rack")
	u := newUnit(t, one(s.entry(Clear), func(c *Config) { c.Entries[0].User, c.Shutdown = "monitor", true }))
	u.SetPassword(1, `p"w\1`)
	until(t, "said why", func() bool { return strings.Contains(u.Page().Entries[0].Login, "does not go over a link in clear") })
	c := u.Config()
	c.Entries = slices.Clone(c.Entries)
	c.Entries[0].ClearPassword = true
	u.Set(c)
	until(t, "logged in", func() bool { return u.Page().Entries[0].Login == "ok" })
	// The server has encryption now, and has started again.
	s.set(func() { s.cert, s.got, s.serve = rsaCert(t, "nas"), nil, 6 })
	until(t, "offers", func() bool {
		p := u.Page().Entries[0]
		return p.OffersTLS && strings.Contains(p.Login, "encryption now") && s.told("GET VAR") > 2
	})
	if n := s.told("PASSWORD"); n != 0 {
		t.Errorf("%d passwords in clear", n)
	}
	r, err := u.Test(t.Context(), 1)
	if err != nil || r.Certificate == nil || r.Encrypted {
		t.Fatalf("%+v %v", r, err)
	}
	s.set(func() { s.serve = 0 })
	if err := u.Accept(1, r.Certificate.Fingerprint); err != nil {
		t.Fatal(err)
	}
	until(t, "encrypted", func() bool { return s.told("true GET VAR") > 0 && !strings.Contains(u.Status().Text, "not encrypted") })
}

// upsd stands still in a handshake: the second entry waits for the first one's, and one at another
// server does not.
func TestOneHandshakeAtATime(t *testing.T) {
	s, o := newUpsd(t, "a"), newUpsd(t, "x")
	s.cert, s.hold = rsaCert(t, "nas"), make(chan struct{})
	l, _ := x509.ParseCertificate(s.cert.Certificate[0])
	e, f := s.entry(TLS), s.entry(TLS)
	e.Cert, f.Cert, f.Name = certificate(l).Fingerprint, certificate(l).Fingerprint, "b"
	u := newUnit(t, Config{Entries: []Entry{e, f}, Wait: 30})
	time.Sleep(200 * time.Millisecond)
	if n := s.told("STARTTLS"); n != 1 {
		t.Errorf("%d handshakes at once", n)
	}
	close(s.hold)
	until(t, "both", func() bool { return s.told("true GET VAR") >= 2 && s.told("STARTTLS") == 2 })
	s.set(func() { s.hold = make(chan struct{}) })
	if err := u.Set(Config{Entries: []Entry{e, o.entry(Clear)}, Wait: 30}); err != nil {
		t.Fatal(err)
	}
	until(t, "the other", func() bool { return u.Page().Entries[1].Now.State == "mains" })
	close(s.hold)
}

func TestReconnects(t *testing.T) {
	s := newUpsd(t, "rack")
	s.serve = 9
	u := newUnit(t, one(s.entry(Clear), nil))
	until(t, "three connections", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.conns >= 3 })
	if u.said("does not answer") {
		t.Errorf("%q", u.alerts)
	}
	s.set(func() { s.serve = 1 })
	until(t, "silent", func() bool { return u.said("UPS 1 (rack) does not answer: the server closed the connection") })
	s.set(func() { s.serve = 0 })
	until(t, "back", func() bool { return u.said("answers again") })
}

func TestShutdown(t *testing.T) {
	s := newUpsd(t, "rack")
	u := newUnit(t, one(s.entry(Clear), func(c *Config) { c.Shutdown, c.Again, c.Wait = true, true, 30 }))
	count := func() string {
		b, _ := os.ReadFile(filepath.Join(u.State, againFile))
		return strings.TrimSpace(string(b))
	}
	until(t, "read", func() bool { return u.Page().Entries[0].Now.State == "mains" })
	low := func(st string) { s.set(func() { s.vars = map[string]string{"ups.status": st} }) }
	u.refuse = errors.New("an update is under way")
	low("OB LB")
	until(t, "wait", func() bool { return u.Page().Down.Phase == Waiting })
	until(t, "refused twice", func() bool { return len(u.asksNow()) >= 2 })
	if !u.said("refused and is tried again every 30 s: an update is under way") || count() != "" && count() != "0" && count() != "1" {
		t.Errorf("%q %q", u.alerts, count())
	}
	u.mu.Lock()
	u.refuse, u.state = nil, "going"
	u.mu.Unlock()
	until(t, "going", func() bool { return u.Page().Down.Phase == Going })
	if a := u.asksNow(); !a[len(a)-1] || count() != "1" {
		t.Error(a, count())
	}
	// It did not come about after all, and the mains is back: the count begins anew.
	u.mu.Lock()
	u.state, u.why = "refused", "it was begun but did not come about"
	u.mu.Unlock()
	until(t, "refused", func() bool { return u.Page().Down.Phase == Waiting })
	low("OL")
	until(t, "off", func() bool { return u.said("called off: the mains is back") && count() == "" })
	// Three starts without mains in between: the next shutdown is for good.
	u.Manager.mu.Lock()
	u.setAgain(mostAgain)
	u.g.e[0].mains = 0
	u.Manager.mu.Unlock()
	n := len(u.asksNow())
	low("OB LB")
	until(t, "asked", func() bool { return len(u.asksNow()) > n })
	if a := u.asksNow(); a[n] {

		t.Error("a fourth time")
	}
}

// A fourth start without mains does not come by way of a refusal either; and one shutdown counts
// once, however often it is refused, and not at all if it is called off.
func TestRefusedAtTheThird(t *testing.T) {
	for _, had := range []int{mostAgain, 1} {
		s := newUpsd(t, "rack")
		u := newUnit(t, one(s.entry(Clear), func(c *Config) { c.Shutdown, c.Again, c.Wait = true, true, 30 }))
		until(t, "read", func() bool { return u.Page().Entries[0].Now.State == "mains" })
		u.Manager.mu.Lock()
		u.setAgain(had)
		u.g.e[0].mains = 0
		u.refuse = errors.New("an update is under way")
		u.Manager.mu.Unlock()
		s.set(func() { s.vars = map[string]string{"ups.status": "OB LB"} })
		until(t, "asked four times", func() bool { return len(u.asksNow()) >= 4 })
		if a := u.asksNow(); slices.Contains(a, had == mostAgain) {
			t.Errorf("%d starts before: %v", had, a)
		}
		if n := u.Page().Starts; n != min(had+1, mostAgain) {
			t.Errorf("%d starts before: counted %d", had, n)
		}
		until(t, "refused", func() bool { return u.Page().Down.Phase == Waiting && u.Stop() == nil })
		until(t, "off", func() bool { return u.Page().Starts == had })
	}
}

func TestStopWhileAsking(t *testing.T) {
	s := newUpsd(t, "rack")
	u := newUnit(t, one(s.entry(Clear), func(c *Config) { c.Shutdown, c.Wait = true, 30 }))
	if err := u.Stop(); err == nil || err.Error() != "no safe shutdown is waiting" {
		t.Error(err)
	}
	u.mu.Lock()
	u.state = "asked"
	u.mu.Unlock()
	s.set(func() { s.vars = map[string]string{"ups.status": "OB LB"} })
	until(t, "asked", func() bool { return len(u.asksNow()) == 1 })
	if err := u.Stop(); err == nil || !strings.Contains(err.Error(), "just been asked for") {
		t.Error(err)
	}
}

// The service was away during the wait, and mains is back: nothing is shut down on what was known.
func TestAwayInTheWait(t *testing.T) {
	for _, away := range []int64{20, 3600} {
		s := newUpsd(t, "rack")
		c := one(s.entry(Clear), func(c *Config) { c.Shutdown = true })
		u := &unit{Manager: &Manager{State: t.TempDir(), Run: t.TempDir(), second: 20 * time.Millisecond}}
		began := time.Now()
		u.Uptime = func() int64 { return 5000 + int64(time.Since(began)/u.second) }
		u.Alert = func(s string) { u.mu.Lock(); u.alerts = append(u.alerts, s); u.mu.Unlock() }
		u.Power = func(again bool) error { u.mu.Lock(); u.asks = append(u.asks, again); u.mu.Unlock(); return nil }
		u.PowerState = func() (string, string) { return "going", "" }
		st, _ := json.Marshal(State{Waiting: true, Due: 5000 - away, UPS: []EntryState{{ID: c.Entries[0].id(), Down: true, Seen: 5000 - away}}})
		if err := errors.Join(Save(u.State, c), os.WriteFile(filepath.Join(u.Run, runState), st, 0o600), u.Start(t.Context())); err != nil {
			t.Fatal(err)
		}
		until(t, "called off", func() bool { return u.said("the safe shutdown is called off") })
		if a := u.asksNow(); len(a) != 0 {
			t.Errorf("away for %d s: shut down with the mains on", away)
		}
	}
}

// The server is gone from the wait's beginning on, and back, on mains, shortly before its end.
func TestBackLateInTheWait(t *testing.T) {
	s := newUpsd(t, "rack")
	s.vars = map[string]string{"ups.status": "OB LB"}
	c := one(s.entry(Clear), func(c *Config) { c.Shutdown = true })
	u := newUnit(t, c)
	until(t, "wait", func() bool { return u.Page().Down.Phase == Waiting })
	at := u.Uptime()
	s.set(func() { s.serve, s.answer = 1, "x\n" })
	until(t, "90 s", func() bool { return u.Uptime() >= at+90 })
	s.set(func() { s.serve, s.answer, s.vars = 0, "", map[string]string{"ups.status": "OL"} })
	until(t, "the end", func() bool { return len(u.asksNow()) > 0 || u.said("called off: the mains is back") })
	if len(u.asksNow()) > 0 {
		t.Error("shut down with the mains on and a server that says so")
	}
}

// Only an administrator ends it: a handshake costs both sides seconds, so there is one every 5
// minutes, also with the safe shutdown on; and one at once when the setting changes.
func TestRefusedServerIsLeftInPeace(t *testing.T) {
	s := newUpsd(t, "rack")
	s.cert = rsaCert(t, "nas")
	e := s.entry(TLS)
	e.Cert = strings.Repeat("a", 96)
	c := one(e, func(c *Config) { c.Shutdown = true })
	u := newUnit(t, c)
	until(t, "the first attempt", func() bool { return s.told("STARTTLS") == 1 })
	at := u.Uptime()
	until(t, "the second", func() bool { return s.told("STARTTLS") == 2 })
	if d := u.Uptime() - at; d < 290 {
		t.Errorf("asked again after %d seconds", d)
	}
	at = u.Uptime()
	c.Entries[0].Cert = strings.Repeat("b", 96)
	if err := u.Set(c); err != nil {
		t.Fatal(err)
	}
	until(t, "the third", func() bool { return s.told("STARTTLS") == 3 })
	if d := u.Uptime() - at; d > 200 {
		t.Errorf("asked after the change only after %d seconds", d)
	}
}

func TestNetWhyNamesNoAddress(t *testing.T) {
	a := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 3493}
	for e, want := range map[error]string{
		os.NewSyscallError("connect", syscall.EACCES):    "permission denied",
		os.NewSyscallError("connect", syscall.EHOSTDOWN): "host is down",
		os.NewSyscallError("connect", syscall.ENETDOWN):  "network is down",
		&net.AddrError{Err: "no", Addr: a.String()}:      "the connection failed",
		net.ErrClosed: "the connection failed",
	} {
		if got := netWhy(&net.OpError{Op: "dial", Net: "tcp", Addr: a, Err: e}).Error(); got != want {
			t.Errorf("%v: %s", e, got)
		}
	}
}

func TestStopAndKeep(t *testing.T) {
	s := newUpsd(t, "rack")
	s.vars["ups.status"] = "OB LB"
	c := one(s.entry(Clear), func(c *Config) { c.Shutdown, c.Wait = true, 600 })
	u := newUnit(t, c)
	until(t, "wait", func() bool { return u.Page().Down.Phase == Waiting })
	if u.Stop() != nil || u.Stop() == nil {
		t.Error("stop")
	}
	v := &Manager{State: u.State, Run: u.Run, Uptime: u.Uptime, second: u.second, Alert: func(string) {}}
	if err := v.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !v.Page().Down.Stopped {
		t.Error("not kept over a start of the service")
	}
	if !v.Allow() || v.Page().Down.Stopped {
		t.Error("allow")
	}
	until(t, "con-ups", func() bool {
		b, _ := os.ReadFile(filepath.Join(v.Run, runText))
		return strings.HasPrefix(string(b), "UPS 1 (rack): on battery, low") && strings.Contains(string(b), "link not encrypted")
	})
	if err := v.Set(Default()); err != nil {
		t.Fatal(err)
	}
	if v.Status() != nil {
		t.Error("a status without a UPS")
	}
}

func TestConfig(t *testing.T) {
	ok := Entry{Server: "nas.example", Port: 3493, Name: "ups", Link: TLS, Feeds: true}
	for i, f := range []func(c *Config){
		func(c *Config) { c.Entries[0].Server = "a b" }, func(c *Config) { c.Entries[0].Server = "" },
		func(c *Config) { c.Entries[0].Port = 0 }, func(c *Config) { c.Entries[0].Name = "a\nLOGOUT" },
		func(c *Config) { c.Entries[0].Name = "" }, func(c *Config) { c.Entries[0].User = "a\tb" },
		func(c *Config) { c.Entries[0].Link = "ssl" }, func(c *Config) { c.Entries[0].Cert = "AB" },
		func(c *Config) { c.Wait = 29 }, func(c *Config) { c.Wait = 1801 }, func(c *Config) { c.Percent = 96 },
		func(c *Config) { c.Entries = append(c.Entries, ok) }, func(c *Config) { c.Entries = append(c.Entries, ok, ok) },
		func(c *Config) { c.Shutdown = true; c.Entries[0].Feeds = false },
	} {
		c := one(ok, nil)
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		f(&c)
		if c.Validate() == nil {
			t.Errorf("%d is taken: %+v", i, c)
		}
	}
	d := Default()
	if d.Shutdown || d.Again || d.Percent != 0 || d.Minutes != 0 {
		t.Error("a shutdown nobody chose")
	}
	b, err := one(ok, func(c *Config) { c.Shutdown = true }).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if b, err = Foreign(b); err != nil {
		t.Fatal(err)
	}
	if c, err := Parse(b); err != nil || c.Shutdown || len(c.Entries) != 1 {
		t.Error(c, err)
	}
	for _, bad := range []string{``, `{}{}`, `{"x":1}`, `[]`, `{"wait":"1"}`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s is taken", bad)
		}
	}
}

func marshalKey(k *ecdsa.PrivateKey) ([]byte, error) { return x509.MarshalPKCS8PrivateKey(k) }
