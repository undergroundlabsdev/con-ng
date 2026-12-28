// SPDX-License-Identifier: GPL-2.0-only

package systems

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/audit"
)

var (
	certA = strings.Repeat("aa00", 24)
	certB = strings.Repeat("bb11", 24)
	certC = strings.Repeat("cc22", 24)
)

// screen is a system with a screen that can be defined.
func screen(protocol string) Def {
	return Def{N: 104, Name: "desk", Host: "desk.example", TCPPort: DefaultPort(protocol), SSHOff: true, Protocol: protocol,
		Screen: &Screen{User: "operator1"}}
}

func accepted(sec, tls, cert string) Accepted {
	a := Accepted{Sec: sec, TLS: tls}
	if cert != "" {
		a.Cert = &Cert{SHA384: cert, TLS: "1.2", At: "2026-12-25"}
	}
	return a
}

func defOf(t *testing.T, s *Store, n int) Def {
	t.Helper()
	d, ok := s.Def(n)
	if !ok {
		t.Fatalf("there is no system %d", n)
	}
	return d
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// TestScreenFile: each kind on disk and back, with the mark of its own in the user name.
func TestScreenFile(t *testing.T) {
	for _, c := range []struct {
		protocol string
		port     int
		a        Accepted
	}{
		{VNC, 5900, accepted("x509-plain", "new", certA)},
		{VNC, 5900, accepted("vnc", "", "")},
		{RDP, 3389, accepted("nla", "old", certA)},
		{ILO4, 443, accepted("login", "old", certA)},
	} {
		s, dir, lines := open(t)
		d := screen(c.protocol)
		if d.TCPPort != c.port {
			t.Errorf("%s: the usual port is %d, want %d", c.protocol, d.TCPPort, c.port)
		}
		if c.protocol == RDP {
			d.Screen.Domain = "EXAMPLE"
		}
		must(t, s.Set(d, "alice"))
		if len(*lines) != 1 || strings.Contains((*lines)[0], "operator1") {
			t.Errorf("%s: recorded %q, want one line without the name at the device", c.protocol, *lines)
		}
		must(t, acceptNow(s, 104, c.a, "alice"))
		got := onDisk(t, dir)
		for _, want := range []string{`"protocol": "` + c.protocol + `"`, `"username": "` + c.protocol + `(no-login)"`, `"ssh_off": true`, `"sec": "` + c.a.Sec + `"`} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: the file has no %s:\n%s", c.protocol, want, got)
			}
		}
		again, err := Load(dir)
		must(t, err)
		d.Screen.Sec, d.Screen.TLS, d.Cert = c.a.Sec, c.a.TLS, c.a.Cert
		d.ID = defOf(t, again, 104).ID // the store gives it
		if back := defOf(t, again, 104); !reflect.DeepEqual(back, d) {
			t.Errorf("%s: read as %+v %+v, want %+v", c.protocol, back, back.Screen, d)
		}
		if v := again.Views()[0]; v.NeedsCredentials || v.PasswordSet || v.Protocol != c.protocol {
			t.Errorf("%s: shown as %+v", c.protocol, v)
		}
		if err := defOf(t, again, 104).ScreenReady(); err != nil {
			t.Errorf("%s: does not open: %v", c.protocol, err)
		}
	}
}

// TestScreenRefuses: what a system with a screen cannot have, each with a text.
func TestScreenRefuses(t *testing.T) {
	for _, p := range []string{VNC, RDP, ILO4} {
		must(t, screen(p).Validate())
		for what, change := range map[string]func(*Def){
			"a user name of SSH's": func(d *Def) { d.Username = "admin" },
			"a key":                func(d *Def) { d.Key = "k1" },
			"an algorithm":         func(d *Def) { d.Algorithms.Kex = []string{"diffie-hellman-group1-sha1"} },
			"SSH through the unit": func(d *Def) { d.SSHOff = false },
			"a port on the unit":   func(d *Def) { d.SSHPort = 3104 },
			"alerts":               func(d *Def) { d.Alerts = []string{"x"} },
			"idle 4":               func(d *Def) { d.IdleMin = 4 },
			"idle 1441":            func(d *Def) { d.IdleMin = 1441 },
			"a line break":         func(d *Def) { d.Screen.User = "a\nb" },
			"a long user":          func(d *Def) { d.Screen.User = strings.Repeat("a", 257) },
			"no text":              func(d *Def) { d.Screen.User = "a\xff" },
		} {
			d := screen(p)
			change(&d)
			if err := d.Validate(); err == nil {
				t.Errorf("%s with %s can be defined", p, what)
			}
		}
	}
	d := screen(RDP)
	d.Screen.ViewOnly = true
	if d.Validate() == nil {
		t.Error("RDP with view only")
	}
	for _, p := range []string{VNC, ILO4} {
		d := screen(p)
		d.Screen.ViewOnly = true
		must(t, d.Validate())
		d.Screen.Domain = "EXAMPLE"
		if d.Validate() == nil {
			t.Errorf("%s with a domain", p)
		}
	}
	for _, d := range []Def{good(), telnet()} {
		d.Screen = &Screen{User: "a"}
		if d.Validate() == nil {
			t.Errorf("%s with a screen", d.Proto())
		}
	}
	for _, p := range []string{Telnet, VNC, RDP, ILO4} {
		d := good()
		d.Username = p + "(no-login)"
		if d.Validate() == nil {
			t.Errorf("an SSH system may have the mark %q", d.Username)
		}
	}
}

// TestScreenIdle: 60 minutes if none is given; never is not offered.
func TestScreenIdle(t *testing.T) {
	d := screen(VNC)
	if got := d.ScreenIdle(); got != time.Hour {
		t.Errorf("none given: %v", got)
	}
	d.IdleMin = 5
	if got := d.ScreenIdle(); got != 5*time.Minute || d.Validate() != nil {
		t.Errorf("5: %v", got)
	}
}

// TestAcceptScreen: only words of the protocol, with a certificate where there has to be one.
func TestAcceptScreen(t *testing.T) {
	withUntil := accepted("nla", "new", certA)
	withUntil.Cert.Until = "2027-06-25"
	cert := func(sha, tls, at string) Accepted {
		return Accepted{Sec: "x509-vnc", TLS: "new", Cert: &Cert{SHA384: sha, TLS: tls, At: at}}
	}
	seen := cert(certA, "1.2", "2026-12-25")
	seen.Via = "mothership"
	for _, c := range []struct {
		protocol string
		a        Accepted
		ok       bool
	}{
		{VNC, accepted("x509-vnc", "new", certA), true},
		{VNC, accepted("x509-vnc", "new", ""), false},
		{VNC, accepted("x509-vnc", "", certA), false},
		{VNC, accepted("tls-vnc", "old", ""), true},
		{VNC, accepted("tls-vnc", "old", certA), false},
		{VNC, accepted("tls-plain", "new", ""), true},
		{VNC, accepted("none", "", ""), true},
		{VNC, accepted("none", "new", ""), false},
		{VNC, accepted("nla", "new", certA), false},
		{VNC, accepted("plain", "", ""), false},
		{RDP, withUntil, true},
		{RDP, accepted("nla-old", "old", certA), true},
		{RDP, accepted("tls", "new", certA), true},
		{RDP, accepted("rdp", "", ""), false},
		{RDP, accepted("vnc", "", ""), false},
		{ILO4, accepted("login", "old", certA), true},
		{ILO4, accepted("login", "new", certA), false},
		{VNC, cert(strings.ToUpper(certA), "1.2", "2026-12-25"), false},
		{VNC, cert(certA[:64], "1.2", "2026-12-25"), false},
		{VNC, cert(certA, "1.4", "2026-12-25"), false},
		{VNC, cert(certA, "1.2", "today"), false},
		{VNC, Accepted{Sec: "vnc", Via: "mothership"}, true},
		{VNC, Accepted{Sec: "vnc", Via: "somebody"}, false},
		{VNC, seen, true},
	} {
		s, _, _ := open(t)
		must(t, s.Set(screen(c.protocol), "alice"))
		if defOf(t, s, 104).ScreenReady() == nil {
			t.Fatal("it opens before First connection")
		}
		err := acceptNow(s, 104, c.a, "alice")
		if (err == nil) != c.ok {
			t.Errorf("%s %+v: %v", c.protocol, c.a, err)
		}
		d := defOf(t, s, 104)
		if (d.ScreenReady() == nil) != c.ok {
			t.Errorf("%s %+v: ready %v", c.protocol, c.a, d.ScreenReady())
			continue
		}
		if c.ok && c.a.Via != "" {
			via := d.Screen.Via
			if d.Cert != nil {
				via = d.Cert.Via
			}
			if via != c.a.Via || d.Cert != nil && d.Screen.Via != "" {
				t.Errorf("%s: by whom it was seen: %+v %+v", c.a.Sec, d.Screen, d.Cert)
			}
		}
	}
	s, _, _ := open(t)
	must(t, s.Set(good(), "alice"))
	if acceptNow(s, 101, accepted("vnc", "", ""), "alice") == nil || acceptNow(s, 105, accepted("vnc", "", ""), "alice") == nil {
		t.Error("accepted for a system without a screen")
	}
}

// TestScreenSetKeepsAccepted: a definition as the form sends it says nothing of what was
// accepted; that stays while the device's address does.
func TestScreenSetKeepsAccepted(t *testing.T) {
	s, _, _ := open(t)
	must(t, s.Set(screen(VNC), "alice"))
	must(t, acceptNow(s, 104, accepted("x509-plain", "new", certA), "alice"))
	d := screen(VNC)
	d.Name, d.Screen.ViewOnly = "desk2", true
	d.Screen.Sec, d.Screen.TLS, d.Cert = "none", "", &Cert{SHA384: certB, TLS: "1.0", At: "2026-12-25"}
	must(t, s.Set(d, "alice"))
	if d := defOf(t, s, 104); d.Screen.Sec != "x509-plain" || d.Cert == nil || d.Cert.SHA384 != certA || !d.Screen.ViewOnly {
		t.Errorf("after a change of the name: %+v %+v", d.Screen, d.Cert)
	}
	d = defOf(t, s, 104)
	d.Screen.Sec, d.Cert.SHA384 = "none", certB
	if d := defOf(t, s, 104); d.Screen.Sec != "x509-plain" || d.Cert.SHA384 != certA {
		t.Error("the store's own definition can be changed from outside")
	}
	for what, change := range map[string]func(*Def){
		"host": func(d *Def) { d.Host = "other.example" }, "port": func(d *Def) { d.TCPPort++ },
		"protocol": func(d *Def) { d.Protocol = RDP },
	} {
		s, _, _ := open(t)
		must(t, s.Set(screen(VNC), "alice"))
		must(t, acceptNow(s, 104, accepted("x509-plain", "new", certA), "alice"))
		d := screen(VNC)
		change(&d)
		must(t, s.Set(d, "alice"))
		if d := defOf(t, s, 104); d.ScreenReady() == nil || d.Cert != nil || d.Screen.Sec != "" {
			t.Errorf("another %s: %+v %+v", what, d.Screen, d.Cert)
		}
	}
}

// saved is a store with an RDP system whose login is saved.
func saved(t *testing.T) (*Store, string, *[]string) {
	t.Helper()
	s, dir, lines := open(t)
	d := screen(RDP)
	d.Screen.Domain = "EXAMPLE"
	must(t, s.Set(d, "alice"))
	must(t, acceptNow(s, 104, accepted("nla", "new", certA), "alice"))
	must(t, passwordNow(s, 104, ptr("pa55")))
	return s, dir, lines
}

// passwordAt says how system 104's password is, in s and once more read from its files.
func passwordAt(t *testing.T, what string, s *Store, dir, want string) {
	t.Helper()
	again, err := Load(dir)
	must(t, err)
	for i, s := range []*Store{s, again} {
		sec, usable, err := s.Credentials(104)
		got := "none"
		switch {
		case err != nil:
			got = err.Error()
		case sec.Password == "pa55" && usable:
			got = "usable"
		}
		v := s.Views()[0]
		if got != want || v.PasswordSet != (want != "none") {
			t.Errorf("%s (read again: %v): the password is %s, want %s; shown as set %v", what, i == 1, got, want, v.PasswordSet)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, SecretsFile)); strings.Contains(string(b), "pa55") != (want != "none") {
		t.Errorf("%s: on disk: %v", what, !(want != "none"))
	}
}

// TestScreenPasswordBound: a saved password is taken away when what it was saved for changes,
// whether an administrator changes it or the file.
func TestScreenPasswordBound(t *testing.T) {
	for what, change := range map[string]func(*Def){
		"host": func(d *Def) { d.Host = "other.example" }, "port": func(d *Def) { d.TCPPort++ },
		"user": func(d *Def) { d.Screen.User = "operator2" }, "domain": func(d *Def) { d.Screen.Domain = "OTHER" },
		// joined by a backslash these two would be the same
		"user and domain moved": func(d *Def) { d.Screen.User, d.Screen.Domain = `EXAMPLE\operator1`, "" },
		"SSH":                   func(d *Def) { d.Protocol, d.Username, d.Screen = SSH, "operator1", nil },
	} {
		s, dir, lines := saved(t)
		d := defOf(t, s, 104)
		change(&d)
		*lines = nil
		must(t, s.Set(d, "bob"))
		passwordAt(t, what, s, dir, "none")
		if len(*lines) != 1 || !strings.HasSuffix((*lines)[0], "saved password are removed") && !strings.HasSuffix((*lines)[0], "saved password is removed") {
			t.Errorf("%s: recorded %q", what, *lines)
		}
	}
	for what, a := range map[string]Accepted{
		"a login that con-ng does not make": accepted("tls", "new", certA), "nothing accepted": {},
	} {
		s, dir, _ := saved(t)
		must(t, acceptNow(s, 104, a, "bob"))
		passwordAt(t, what, s, dir, "none")
	}
	for what, change := range map[string][3]string{
		"certificate": {certA, certB, "none"},
		"login":       {`"sec": "nla"`, `"sec": "nla-old"`, "none"}, "strength": {`"tls": "new"`, `"tls": "old"`, "none"},
		"user": {`"user": "operator1"`, `"user": "operator2"`, "none"}, "domain": {`"domain": "EXAMPLE"`, `"domain": "E"`, "none"},
		"host": {`"host": "desk.example"`, `"host": "d.example"`, "none"},
	} {
		_, dir, _ := saved(t)
		was := onDisk(t, dir)
		now := strings.Replace(was, change[0], change[1], 1)
		if now == was {
			t.Fatalf("%s: not in the file:\n%s", what, was)
		}
		putFile(t, dir, File, now)
		s, err := OpenMarked(dir, nil)
		must(t, err)
		passwordAt(t, what+", in the file", s, dir, change[2])
	}
}

// TestScreenPasswordStays: once another certificate, or another strength, is accepted, the saved
// password goes on being used, as SSH's does with another host key; the log says who accepted what.
func TestScreenPasswordStays(t *testing.T) {
	for _, p := range []struct{ protocol, sec, tls string }{{RDP, "nla", "new"}, {VNC, "x509-plain", "new"}, {ILO4, "login", "old"}} {
		s, dir, lines := open(t)
		must(t, s.Set(screen(p.protocol), "alice"))
		must(t, acceptNow(s, 104, accepted(p.sec, p.tls, certA), "alice"))
		must(t, passwordNow(s, 104, ptr("pa55")))
		must(t, acceptNow(s, 104, accepted(p.sec, p.tls, certA), "manager"))
		passwordAt(t, p.protocol+", the same accepted again", s, dir, "usable")
		*lines = nil
		must(t, acceptNow(s, 104, accepted(p.sec, p.tls, certB), "manager"))
		passwordAt(t, p.protocol+", another certificate", s, dir, "usable")
		if len(*lines) != 1 || !strings.HasPrefix((*lines)[0], "manager: system NET-D: accepted for its screen") || !strings.Contains((*lines)[0], certB) ||
			!strings.HasSuffix((*lines)[0], "; its saved password goes on being used") {
			t.Errorf("%s: recorded %q", p.protocol, *lines)
		}
		if p.tls == "new" { // iLO 4 has one strength only
			must(t, acceptNow(s, 104, accepted(p.sec, "old", certB), "alice"))
			passwordAt(t, p.protocol+", another strength", s, dir, "usable")
		}
		must(t, passwordNow(s, 104, nil))
		passwordAt(t, p.protocol+", kept", s, dir, "usable")
	}
}

// TestScreenPasswordAnotherLogin: once an administrator accepted another login, a weaker one too,
// the saved password goes on being used, sealed anew (owner: "leave it simple"). Only where con-ng
// saves none it is removed, and the log says so.
func TestScreenPasswordAnotherLogin(t *testing.T) {
	for _, c := range []struct {
		protocol string
		from, to Accepted
		want     string
	}{
		{VNC, accepted("x509-vnc", "new", certA), accepted("vnc", "", ""), "usable"},
		{VNC, accepted("vnc", "", ""), accepted("x509-vnc", "new", certA), "usable"},
		{VNC, accepted("x509-plain", "new", certA), accepted("tls-vnc", "old", ""), "usable"},
		{RDP, accepted("nla", "new", certA), accepted("nla-old", "new", certB), "usable"},
		{RDP, accepted("nla-old", "new", certA), accepted("nla", "new", certB), "usable"},
		{VNC, accepted("x509-plain", "new", certA), accepted("tls-plain", "new", ""), "none"},
		{VNC, accepted("vnc", "", ""), accepted("none", "", ""), "none"},
	} {
		what := c.protocol + " " + c.from.Sec + " to " + c.to.Sec
		s, dir, lines := open(t)
		must(t, s.Set(screen(c.protocol), "alice"))
		must(t, acceptNow(s, 104, c.from, "alice"))
		must(t, passwordNow(s, 104, ptr("pa55")))
		*lines = nil
		must(t, acceptNow(s, 104, c.to, "bob"))
		passwordAt(t, what, s, dir, c.want)
		end := "; its saved password goes on being used"
		if c.want == "none" {
			end = "; its saved password is removed: con-ng saves none for this login"
		}
		if len(*lines) != 1 || !strings.HasPrefix((*lines)[0], "bob: ") || !strings.HasSuffix((*lines)[0], end) {
			t.Errorf("%s: recorded %q", what, *lines)
		}
	}
}

// TestScreenPasswordThereAndBack: a password that was removed does not come back.
func TestScreenPasswordThereAndBack(t *testing.T) {
	s, dir, _ := open(t)
	must(t, s.Set(screen(VNC), "alice"))
	first := accepted("x509-plain", "new", certA)
	must(t, acceptNow(s, 104, first, "alice"))
	must(t, passwordNow(s, 104, ptr("pa55")))
	must(t, acceptNow(s, 104, accepted("tls-plain", "new", ""), "bob"))
	must(t, acceptNow(s, 104, first, "bob"))
	passwordAt(t, "x509-plain to tls-plain and back", s, dir, "none")
}

// TestScreenPasswordUpdate: Windows' update of 2018 takes the saved password along.
func TestScreenPasswordUpdate(t *testing.T) {
	for _, cert := range []string{certA, certB} {
		s, dir, _ := saved(t)
		must(t, acceptNow(s, 104, accepted("nla-old", "new", certA), "bob"))
		must(t, passwordNow(s, 104, ptr("pa55")))
		must(t, acceptNow(s, 104, accepted("nla", "new", cert), "bob"))
		passwordAt(t, "the update, "+cert[:4], s, dir, "usable")
	}
}

// TestScreenMaySave: a login is saved only for what was accepted, and where it cannot get to
// somebody in between.
func TestScreenMaySave(t *testing.T) {
	for _, c := range []struct {
		protocol string
		a        Accepted
		ok       bool
	}{
		{VNC, accepted("x509-plain", "new", certA), true}, {VNC, accepted("x509-vnc", "new", certA), true},
		{VNC, accepted("tls-vnc", "new", ""), true}, {VNC, accepted("vnc", "", ""), true},
		{VNC, accepted("tls-plain", "new", ""), false}, {VNC, accepted("x509-none", "new", certA), false},
		{VNC, accepted("tls-none", "new", ""), false}, {VNC, accepted("none", "", ""), false},
		{RDP, accepted("nla", "new", certA), true}, {RDP, accepted("nla-old", "new", certA), true},
		{RDP, accepted("tls", "new", certA), false},
		{ILO4, accepted("login", "old", certA), true},
	} {
		s, _, _ := open(t)
		must(t, s.Set(screen(c.protocol), "alice"))
		if passwordNow(s, 104, ptr("x")) == nil {
			t.Errorf("%s: saved before First connection", c.protocol)
		}
		must(t, acceptNow(s, 104, c.a, "alice"))
		if err := passwordNow(s, 104, ptr("x")); (err == nil) != c.ok {
			t.Errorf("%s %s: %v", c.protocol, c.a.Sec, err)
		}
		must(t, passwordNow(s, 104, ptr("")))
		if s.PinKey(104, testHostKey) == nil {
			t.Errorf("%s: has a host key", c.protocol)
		}
	}
}

// TestScreenAfterOlder: what versions of con-ng from before the screens leave of one when they
// write the file. testdata/older-*.json were written by the code of those two versions
// itself, from testdata/screens.json, by a change of another system.
func TestScreenAfterOlder(t *testing.T) {
	was, err := os.ReadFile("testdata/screens.json")
	must(t, err)
	dir := t.TempDir()
	putFile(t, dir, File, string(was))
	now, err := Load(dir)
	must(t, err)
	if len(now.Defs()) != 4 {
		t.Fatalf("%d systems", len(now.Defs()))
	}
	for _, name := range []string{"older-telnet.json", "older-ssh.json"} {
		text, err := os.ReadFile(filepath.Join("testdata", name))
		must(t, err)
		if strings.Contains(string(text), "sha384") {
			t.Fatalf("%s: it has a certificate; is it by an older version?", name)
		}
		dir := t.TempDir()
		putFile(t, dir, File, string(text))
		putFile(t, dir, SecretsFile, `{"systems":{"102":{"password":"pa55","host":"desk.example","tcp_port":3389,"username":"operator1","domain":"EXAMPLE","protocol":"rdp/nla/new","host_key_fingerprint":"`+certA+`"}}}`)
		s, err := Load(dir)
		must(t, err)
		if len(s.Defs()) != 4 {
			t.Fatalf("%s: %d systems", name, len(s.Defs()))
		}
		for _, d := range s.Defs() {
			if d.N == 101 {
				continue
			}
			if want := defOf(t, now, d.N); d.Protocol != want.Protocol || d.Host != want.Host || d.Screen == nil || d.Username != "" {
				t.Errorf("%s: %+v, want %+v", name, d, want)
				continue
			}
			if d.ScreenReady() == nil || d.Cert != nil || d.Screen.Sec != "" {
				t.Errorf("%s: %s opens without First connection: %+v", name, d.Name, d.Screen)
			}
			if !d.SSHOff {
				t.Errorf("%s: %s has a port on the unit", name, d.Name)
			}
		}
		if pw, _ := s.HasSecret(102); pw {
			t.Errorf("%s: the password is still there", name)
		}
	}
}

// TestScreenUnknownLogin: a login that a newer version accepted is not one here: First
// connection again, and the other systems are there.
func TestScreenUnknownLogin(t *testing.T) {
	for _, sc := range []string{`{"user":"a","sec":"ra2","tls":"new"}`, `{"user":"a","sec":"x509-vnc","tls":"newer"}`, `{"user":"a","sec":"tls-vnc","tls":"new"}`, `null`} {
		dir := t.TempDir()
		putFile(t, dir, File, `{"systems":[{"n":101,"name":"a","host":"h","tcp_port":22,"username":"u","ssh_off":true},
{"n":104,"name":"d","host":"h","tcp_port":5900,"username":"vnc(no-login)","ssh_off":false,"ssh_port":3999,"idle_min":2,"alerts":["x"],"protocol":"vnc","cert":{"sha384":"`+certA+`","tls":"1.2","at":"2026-12-25"},"screen":`+sc+`}]}`)
		s, err := Load(dir)
		if err != nil {
			t.Errorf("%s: %v", sc, err)
			continue
		}
		d := defOf(t, s, 104)
		if d.ScreenReady() == nil || d.Cert != nil || !d.SSHOff || d.SSHPort != 0 || d.Alerts != nil {
			t.Errorf("%s: %+v %+v", sc, d, d.Screen)
		}
		if err := d.Validate(); err != nil {
			t.Errorf("%s: it cannot be saved again: %v", sc, err)
		}
	}
}

// TestScreenNothingElse: SSH's and Telnet's definitions and secrets have no member of this.
func TestScreenNothingElse(t *testing.T) {
	s, dir, _ := open(t)
	must(t, s.Set(good(), "alice"))
	must(t, s.Set(telnet(), "alice"))
	must(t, s.SetPassword(101, ptr("pa55"), nil))
	sec, err := os.ReadFile(filepath.Join(dir, SecretsFile))
	must(t, err)
	b, _ := json.Marshal(s.Views())
	for _, text := range []string{onDisk(t, dir), string(sec), string(b)} {
		for _, word := range []string{`"screen"`, `"cert"`, `"domain"`} {
			if strings.Contains(text, word) {
				t.Errorf("%s in:\n%s", word, text)
			}
		}
	}
	if strings.Contains(string(sec), "protocol") {
		t.Errorf("a protocol in SSH's record:\n%s", sec)
	}
}

func TestPropose(t *testing.T) {
	for _, c := range []struct {
		offered []string
		want    string
	}{
		{[]string{"none", "vnc"}, "vnc"}, {[]string{"x509-none", "vnc"}, "vnc"}, {[]string{"vnc", "tls-vnc", "x509-vnc"}, "x509-vnc"},
		{[]string{"x509-plain", "x509-vnc"}, "x509-plain"}, {[]string{"tls-plain", "x509-none"}, ""}, {[]string{"tls-plain", "tls-none", "none"}, "tls-plain"},
		{[]string{"tls-plain", "x509-none", "vnc"}, "vnc"}, {[]string{"tls-none", "none"}, "tls-none"}, {nil, ""},
	} {
		if got := Propose(VNC, c.offered); got != c.want {
			t.Errorf("of %v: %q, want %q", c.offered, got, c.want)
		}
	}
	if len(vncOrder) != len(ways[VNC]) {
		t.Error("a login is missing in the order")
	}
}

// acceptNow and passwordNow are for somebody who sees the system as it is.
func acceptNow(s *Store, n int, a Accepted, by string) error {
	d, _ := s.Def(n)
	return s.AcceptScreen(n, d.Place(), a, by)
}

func passwordNow(s *Store, n int, pw *string) error {
	d, _ := s.Def(n)
	shown := d.Shown()
	return s.SetPassword(n, pw, &shown)
}

// TestDecisionIsForWhatWasShown: a decision that somebody made before the system was changed
// says nothing of the system as it is now.
func TestDecisionIsForWhatWasShown(t *testing.T) {
	changes := map[string]func(s *Store){
		"certificate": func(s *Store) { must(t, acceptNow(s, 104, accepted("x509-plain", "new", certC), "manager")) },
		"strength":    func(s *Store) { must(t, acceptNow(s, 104, accepted("x509-plain", "old", certB), "alice")) },
		"login":       func(s *Store) { must(t, acceptNow(s, 104, accepted("x509-vnc", "new", certB), "alice")) },
		"host":        func(s *Store) { d := defOf(t, s, 104); d.Host = "other.example"; must(t, s.Set(d, "alice")) },
		"port":        func(s *Store) { d := defOf(t, s, 104); d.TCPPort++; must(t, s.Set(d, "alice")) },
		"user":        func(s *Store) { d := defOf(t, s, 104); d.Screen.User = "other"; must(t, s.Set(d, "alice")) },
	}
	for what, change := range changes {
		s, dir, lines := open(t)
		must(t, s.Set(screen(VNC), "alice"))
		must(t, acceptNow(s, 104, accepted("x509-plain", "new", certA), "alice"))
		must(t, passwordNow(s, 104, ptr("pa55")))
		must(t, acceptNow(s, 104, accepted("x509-plain", "new", certB), "manager"))
		passwordAt(t, what+", before", s, dir, "usable")
		shown, place := defOf(t, s, 104).Shown(), defOf(t, s, 104).Place()
		change(s)
		had, _ := s.HasSecret(104)
		*lines = nil
		if err := s.SetPassword(104, ptr("n3w"), &shown); !errors.Is(err, ErrChanged) && !errors.Is(err, ErrNotAccepted) {
			t.Errorf("another %s: a password for the old one is kept: %v", what, err)
		}
		moved := what == "host" || what == "port"
		if moved {
			if err := s.AcceptScreen(104, place, accepted("none", "", ""), "alice"); !errors.Is(err, ErrChanged) {
				t.Errorf("another %s: accepted what the old one showed: %v", what, err)
			}
		}
		if now, _ := s.HasSecret(104); now != had || len(*lines) != 0 {
			t.Errorf("another %s: something was changed: %v, %q", what, now, *lines)
		}
		must(t, s.SetPassword(104, ptr(""), nil)) // to clear it, nothing need be shown
	}
	s, _, _ := open(t)
	must(t, s.Set(screen(VNC), "alice"))
	other := defOf(t, s, 104).Place()
	other.Protocol = RDP
	if err := s.AcceptScreen(104, other, accepted("none", "", ""), "alice"); !errors.Is(err, ErrChanged) {
		t.Errorf("accepted for another protocol: %v", err)
	}
	must(t, acceptNow(s, 104, accepted("x509-plain", "new", certA), "alice"))
	if s.SetPassword(104, ptr("x"), nil) == nil {
		t.Error("a screen's password is kept without a word on what it is for")
	}
	// By SSH: the key and the login, if it was said what they were.
	must(t, s.Set(good(), "alice"))
	shown := defOf(t, s, 101).Shown()
	must(t, s.PinKey(101, testHostKey))
	if err := s.SetPassword(101, ptr("x"), &shown); !errors.Is(err, ErrChanged) {
		t.Errorf("SSH, another key: %v", err)
	}
	shown = defOf(t, s, 101).Shown()
	if !strings.HasPrefix(shown.Pin, "SHA256:") || shown.Protocol != SSH {
		t.Errorf("SSH shows %+v", shown)
	}
	must(t, s.SetPassword(101, ptr("x"), &shown))
}

// TestStrengthIsAWord: the two strengths together are not one.
// The server got the update of 2018: only the better login is used from then on, the password
// stays, and only for what was accepted when the session began.
func TestBetterLogin(t *testing.T) {
	var lines []string
	s, err := OpenMarked(t.TempDir(), func(by, text string, m audit.Mark) { lines = append(lines, by+" "+text) })
	if err != nil {
		t.Fatal(err)
	}
	def := Def{N: 101, Name: "Desk", Host: "192.0.2.31", TCPPort: 3389, Protocol: RDP, SSHOff: true, Screen: &Screen{User: "op", Domain: "EXAMPLE"}}
	if err := s.Set(def, "admin"); err != nil {
		t.Fatal(err)
	}
	accept := func(sec, sha string) Def {
		t.Helper()
		d, _ := s.Def(101)
		if err := s.AcceptScreen(101, d.Place(), Accepted{Sec: sec, TLS: "new", Cert: &Cert{SHA384: strings.Repeat(sha, 48), TLS: "1.2", At: "2026-12-25", Until: "2027-03-01"}}, "admin"); err != nil {
			t.Fatal(err)
		}
		d, _ = s.Def(101)
		return d
	}
	was := accept("nla-old", "ab")
	pw, shown := "Rdp-Pass-1", was.Shown()
	if err := s.SetPassword(101, &pw, &shown); err != nil {
		t.Fatal(err)
	}
	if err := s.BetterLogin(was); err != nil {
		t.Fatal(err)
	}
	d, _ := s.Def(101)
	if d.Screen.Sec != "nla" || d.Screen.TLS != "new" || *d.Cert != *was.Cert {
		t.Errorf("%+v %+v", d.Screen, d.Cert)
	}
	if sec, ok, err := s.Credentials(101); !ok || err != nil || sec.Password != pw {
		t.Errorf("the password: %v %v", ok, err)
	}
	if last := lines[len(lines)-1]; !strings.HasPrefix(last, "con-ng system NET-A: the server has been updated") {
		t.Error(last)
	}
	if err := s.BetterLogin(was); err != ErrChanged {
		t.Errorf("twice: %v", err)
	}
	if err := s.BetterLogin(d); err == nil {
		t.Error("nla has no better login")
	}
	// An administrator accepted another certificate meanwhile: that decision stays.
	was = accept("nla-old", "ab")
	accept("nla-old", "cd")
	if err := s.BetterLogin(was); err != ErrChanged {
		t.Errorf("another certificate: %v", err)
	}
	if d, _ := s.Def(101); d.Screen.Sec != "nla-old" || d.Cert.SHA384 != strings.Repeat("cd", 48) {
		t.Errorf("%+v %+v", d.Screen, d.Cert)
	}
	if got := Propose(RDP, []string{"nla-old"}); got != "nla-old" {
		t.Error("proposed: ", got)
	}
}

func TestStrengthIsAWord(t *testing.T) {
	s, _, _ := open(t)
	must(t, s.Set(screen(VNC), "alice"))
	for _, tls := range []string{"new old", "ew", " new", "old ", ""} {
		if acceptNow(s, 104, accepted("x509-plain", tls, certA), "alice") == nil {
			t.Errorf("accepted with the strength %q", tls)
		}
	}
}

// TestNeverSavedIsNeverUsed: a record that somebody wrote into the file for a login that con-ng
// does not save is not handed out.
func TestNeverSavedIsNeverUsed(t *testing.T) {
	s, _, _ := open(t)
	must(t, s.Set(screen(VNC), "alice"))
	must(t, acceptNow(s, 104, accepted("tls-plain", "new", ""), "alice"))
	s.secrets[104] = recordOf(Secret{Password: "pa55"}, s.defs[104])
	if sec, ok, err := s.Credentials(104); err != nil || ok || sec.Password != "" {
		t.Errorf("handed out: %v %v", ok, err)
	}
}
