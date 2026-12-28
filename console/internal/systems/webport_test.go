// SPDX-License-Identifier: GPL-2.0-only

package systems

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"testing/iotest"

	"con-ng/console/internal/audit"
)

var proxied = []string{WebTLS, WebOldTLS, WebTCP, TLS, OldTLS, TCP}

func web(protocol string) Def {
	return Def{N: 103, Name: "ilo", Host: "192.0.2.31", TCPPort: 443, SSHOff: true, SSHPort: 3099, Protocol: protocol}
}

var testCert = Cert{SHA384: strings.Repeat("ab", 48), TLS: "1.2", At: "2026-12-24"}

// TestProxiedFile: each protocol's round trip, with its mark; read again after an older version
// wrote the file it has the careful defaults.
func TestProxiedFile(t *testing.T) {
	for _, p := range proxied {
		s, dir, _ := open(t)
		d := web(p)
		if strings.HasPrefix(p, "web-") {
			d.Present = "both"
		}
		d.OpenMin = 120
		if err := s.Set(d, "alice"); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if d.DeviceTLS() != "none" {
			c := testCert
			if err := s.AcceptCert(103, d.Place(), &c, "alice"); err != nil {
				t.Fatalf("%s: %v", p, err)
			}
		}
		got := onDisk(t, dir)
		for _, want := range []string{`"protocol": "` + p + `"`, `"username": "` + p + `(no-login)"`, `"ssh_port": 3099`, `"ssh_off": true`, `"open_min": 120`} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: the file has no %s:\n%s", p, want, got)
			}
		}
		s, err := Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		r, _ := s.Def(103)
		if r.Protocol != p || r.Username != "" || r.Present != d.Present || r.OpenMin != 120 || r.SSHAt() != 0 || r.PortAt() != 3099 {
			t.Errorf("%s: %+v", p, r)
		}
		if has := r.Cert != nil; has != (d.DeviceTLS() != "none") || has && *r.Cert != testCert {
			t.Errorf("%s: certificate %+v", p, r.Cert)
		}
		if v := s.Views()[0]; v.NeedsCredentials {
			t.Errorf("%s: needs credentials", p)
		}
		putFile(t, dir, File, `{"systems":[{"n":103,"name":"ilo","host":"192.0.2.31","tcp_port":443,"username":"`+p+`(no-login)","ssh_off":true,"ssh_port":3099,"algorithms":{},"host_key":"`+testHostKey+`"}]}`)
		if s, err = Load(dir); err != nil {
			t.Fatal(err)
		}
		r, _ = s.Def(103)
		if r.Protocol != p || r.Cert != nil || r.Present != "" || r.Shows() != map[bool]string{true: "link", false: "port"}[strings.HasPrefix(p, "web-")] ||
			r.OpenFor() != 60 || r.HostKey != "" || r.PortAt() != 3099 {
			t.Errorf("%s, written by an older version: %+v", p, r)
		}
	}
}

func TestProxiedRefuses(t *testing.T) {
	for what, change := range map[string]func(*Def){
		"a user name":      func(d *Def) { d.Username = "admin" },
		"a key":            func(d *Def) { d.Key = "k1" },
		"an algorithm":     func(d *Def) { d.Algorithms.Kex = []string{"diffie-hellman-group1-sha1"} },
		"a port below":     func(d *Def) { d.SSHPort = 1023 },
		"no port":          func(d *Def) { d.SSHPort = 0 },
		"tcp, a link":      func(d *Def) { d.Protocol, d.Present = TCP, "link" },
		"tls, both":        func(d *Def) { d.Protocol, d.Present = TLS, "both" },
		"a presentation":   func(d *Def) { d.Present = "tab" },
		"4 minutes":        func(d *Def) { d.OpenMin = 4 },
		"1441 minutes":     func(d *Def) { d.OpenMin = 1441 },
		"an idle time":     func(d *Def) { d.IdleMin = 5 },
		"a text to alert":  func(d *Def) { d.Alerts = []string{"panic"} },
		"no log":           func(d *Def) { d.LogOff = true },
		"no port for tcp":  func(d *Def) { d.Protocol, d.TCPPort = TCP, 0 },
		"a mark as a name": func(d *Def) { d.Protocol, d.Username = "", "web-tls(no-login)" },
	} {
		d := web(WebTLS)
		d.Present = "port"
		change(&d)
		if err := d.Validate(); err == nil {
			t.Errorf("%s: taken", what)
		}
	}
	for _, d := range []Def{good(), telnet()} {
		for what, change := range map[string]func(*Def){"present": func(d *Def) { d.Present = "link" }, "open_min": func(d *Def) { d.OpenMin = 60 },
			"cert": func(d *Def) { d.Cert = &testCert }} {
			c := d
			change(&c)
			if c.Validate() == nil {
				t.Errorf("%s with %s", c.Proto(), what)
			}
		}
	}
	s, _, _ := open(t)
	if err := s.Set(web(WebTLS), "alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPassword(103, ptr("x"), nil); err != ErrProxied {
		t.Errorf("a password: %v", err)
	}
	if err := s.PinKey(103, testHostKey); err != ErrProxied {
		t.Errorf("a host key: %v", err)
	}
}

// TestAcceptCert: a yes is for what was shown.
func TestAcceptCert(t *testing.T) {
	s, dir, lines := open(t)
	d := web(WebOldTLS)
	if err := s.Set(d, "alice"); err != nil {
		t.Fatal(err)
	}
	*lines = nil
	c := Cert{SHA384: testCert.SHA384, TLS: "1.0", At: "2026-12-24"}
	for what, at := range map[string]Place{"another host": {WebOldTLS, "192.0.2.32", 443}, "another port": {WebOldTLS, d.Host, 444}, "another strength": {WebTLS, d.Host, 443}} {
		if err := s.AcceptCert(103, at, &c, "alice"); !errors.Is(err, ErrChanged) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if err := s.AcceptCert(103, d.Place(), &c, "alice"); err != nil {
		t.Fatal(err)
	}
	if want := "alice: system NET-C: certificate accepted for old SSL/TLS (insecure), version 1.0: SHA-384 " + c.SHA384; len(*lines) != 1 || (*lines)[0] != want {
		t.Errorf("recorded %q, want %q", *lines, want)
	}
	cert := func() *Cert { d, _ := s.Def(103); return d.Cert }
	d.Name = "ilo2"
	d.Protocol = OldTLS // the same way to the same device
	if err := s.Set(d, "alice"); err != nil || cert() == nil || *cert() != c {
		t.Errorf("another name: %v, %+v", err, cert())
	}
	for what, change := range map[string]func(*Def){"host": func(d *Def) { d.Host = "192.0.2.9" }, "port": func(d *Def) { d.TCPPort = 8443 }, "strength": func(d *Def) { d.Protocol = TLS }} {
		if err := s.Set(d, "alice"); err != nil {
			t.Fatal(err)
		}
		if err := s.AcceptCert(103, d.Place(), &c, "alice"); err != nil {
			t.Fatal(err)
		}
		o := d
		change(&o)
		if err := s.Set(o, "alice"); err != nil || cert() != nil {
			t.Errorf("another %s: %v, the certificate stays: %+v", what, err, cert())
		}
	}
	if err := s.Set(web(WebTLS), "alice"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Cert{{SHA384: "AB", TLS: "1.2", At: "2026-12-24"}, {SHA384: c.SHA384, TLS: "2", At: "2026-12-24"}, {SHA384: c.SHA384, TLS: "1.0", At: "2026-12-24"}} {
		if err := s.AcceptCert(103, web(WebTLS).Place(), &bad, "alice"); err == nil {
			t.Errorf("%+v: accepted for new TLS", bad)
		}
	}
	if err := s.Set(web(WebTCP), "alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.AcceptCert(103, web(WebTCP).Place(), &c, "alice"); err == nil {
		t.Error("a certificate for plain TCP")
	}
	// one in the file that is not one of this protocol is none
	putFile(t, dir, File, `{"systems":[{"n":103,"name":"ilo","host":"h.example","tcp_port":443,"username":"web-tls(no-login)","ssh_off":true,"ssh_port":3099,"algorithms":{},"protocol":"web-tls","cert":{"sha384":"`+c.SHA384+`","tls":"1.0","at":"2026-12-24"}}]}`)
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := s.Def(103); d.Cert != nil {
		t.Errorf("%+v", d.Cert)
	}
}

func TestPickPort(t *testing.T) {
	seen := map[int]bool{}
	for range 200 {
		p, err := PickPort(func(p int) bool { return p%2 == 0 }, nil)
		if err != nil || p < 3300 || p > 3999 || p%2 == 0 {
			t.Fatal(p, err)
		}
		seen[p] = true
	}
	if len(seen) < 50 {
		t.Errorf("only %d different ones: not at random", len(seen))
	}
	if p, err := PickPort(func(p int) bool { return p != 3777 }, nil); p != 3777 || err != nil {
		t.Error(p, err)
	}
	if p, err := PickPort(func(p int) bool { return p >= 3300 && p <= 3999 || p < 1030 }, nil); p != 1030 || err != nil {
		t.Error("all 700 taken:", p, err)
	}
	if _, err := PickPort(func(int) bool { return true }, nil); err == nil {
		t.Error("none free, and one picked")
	}
	if _, err := PickPort(func(int) bool { return false }, iotest.ErrReader(errors.New("x"))); err == nil {
		t.Error("no random numbers, and one picked")
	}
}

// TestPorts: a link's is picked and kept, the administrator's is checked.
func TestPorts(t *testing.T) {
	s, dir, _ := open(t)
	s.Taken = func(n, port int) string {
		if port == 3005 {
			return "port 5"
		}
		return ""
	}
	g := good()
	g.SSHOff = false
	if err := s.Set(g, "alice"); err != nil { // NET-A: 3101
		t.Fatal(err)
	}
	d := web(WebTLS)
	d.SSHPort = 0
	if err := s.Set(d, "alice"); err != nil {
		t.Fatal(err)
	}
	d, _ = s.Def(103)
	picked := d.PortAt()
	if picked < 3300 || picked > 3999 {
		t.Fatal(picked)
	}
	d.Name, d.SSHPort = "other", 0
	if err := s.Set(d, "alice"); err != nil {
		t.Fatal(err)
	}
	if s, err := Load(dir); err != nil {
		t.Fatal(err)
	} else if d, _ := s.Def(103); d.PortAt() != picked {
		t.Errorf("%d, was %d", d.PortAt(), picked)
	}
	d.SSHPort = 5000 // a link's port is con-ng's to choose
	if err := s.Set(d, "alice"); err != nil {
		t.Fatal(err)
	}
	if d, _ = s.Def(103); d.PortAt() != picked {
		t.Errorf("a link's port chosen from outside: %d", d.PortAt())
	}
	d.Present, d.SSHPort = "both", picked
	if err := s.Set(d, "alice"); err != nil {
		t.Errorf("from link to both: %v", err)
	}
	if d, _ = s.Def(103); d.PortAt() != picked {
		t.Errorf("from link to both: %d, was %d", d.PortAt(), picked)
	}
	for port, want := range map[int]string{3005: "TCP port 3005 is used by port 5", 3101: "TCP port 3101 is used by NET-A", 443: "TCP port 443 is the web UI"} {
		d.SSHPort = port
		if err := s.Set(d, "alice"); err == nil || err.Error() != want {
			t.Errorf("%d: %v, want %s", port, err, want)
		}
	}
	g.SSHPort = picked
	if err := s.Set(g, "alice"); err == nil || !strings.Contains(err.Error(), "is used by NET-C") {
		t.Errorf("SSH on a system's port: %v", err)
	}
	if err := SSHClash(s.Defs(), 5, picked); err == nil {
		t.Error("a serial port on a system's port")
	}
}

// TestClashAfterRestore: a link picks anew, the others stay as they are and closed.
func TestClashAfterRestore(t *testing.T) {
	s, dir, _ := open(t)
	link, port := web(WebTLS), web(TCP)
	port.N, port.Name, port.SSHPort = 104, "x", 3005
	for _, d := range []Def{link, port} {
		if err := s.Set(d, "alice"); err != nil {
			t.Fatal(err)
		}
	}
	d, _ := s.Def(103)
	was := d.PortAt()
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	s.AuditMarked = func(by, text string, _ audit.Mark) { lines = append(lines, by+": "+text) }
	s.Taken = func(n, p int) string {
		if p == was || p == 3005 {
			return "port 5"
		}
		return ""
	}
	if err := s.MendPorts(); err != nil {
		t.Fatal(err)
	}
	d, _ = s.Def(103)
	if d.PortAt() == was || d.PortAt() == 0 {
		t.Errorf("the link has %d", d.PortAt())
	}
	if p, _ := s.Def(104); p.PortAt() != 3005 || s.TakenBy(104, 3005) != "port 5" {
		t.Errorf("%+v, %q", p, s.TakenBy(104, 3005))
	}
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "-: system NET-C: TCP port ") || !strings.Contains(lines[0], "is used by port 5: it has TCP port ") {
		t.Errorf("%q", lines)
	}
}

// TestVectors writes nothing: testdata/web-systems.json is what the C service is held to.
func TestVectors(t *testing.T) {
	want, err := os.ReadFile("testdata/web-systems.json")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	putFile(t, dir, File, string(want))
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(s.Defs()); n != 6 {
		t.Errorf("%d systems", n)
	}
	if err := s.writeDefs(s.defs); err != nil {
		t.Fatal(err)
	}
	if got := onDisk(t, dir); !bytes.Equal([]byte(got), want) {
		t.Errorf("written again:\n%s", got)
	}
	b, _ := json.Marshal(s.Views()[1])
	if !strings.Contains(string(b), `"via":"mothership"`) {
		t.Errorf("%s", b)
	}
}

// A system is of one kind: neither a port nor a screen has what belongs to the other, and nothing that
// was accepted or saved for the one is used for the other.
func TestOneKind(t *testing.T) {
	a := web(WebTLS)
	a.Screen = &Screen{}
	b := Def{N: 103, Name: "desk", Host: "192.0.2.31", TCPPort: 5900, Protocol: VNC, SSHOff: true, Screen: &Screen{}}
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	c, d := b, b
	c.Present, d.OpenMin = "link", 30
	for _, x := range []Def{a, c, d} {
		if x.Validate() == nil {
			t.Errorf("taken: %+v", x)
		}
	}
	a.Screen, c.OpenMin, c.Cert = &Screen{Sec: "vnc"}, 30, &testCert
	if l := loaded(a); l.Screen != nil {
		t.Errorf("loaded: %+v", l)
	}
	if l := loaded(c); l.Present != "" || l.OpenMin != 0 || l.Cert != nil {
		t.Errorf("loaded: %+v", l)
	}
	s, _, _ := open(t)
	if err := s.Set(b, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.AcceptScreen(103, b.Place(), Accepted{Sec: "x509-plain", TLS: "new", Cert: &testCert}, "alice"); err != nil {
		t.Fatal(err)
	}
	now, _ := s.Def(103)
	shown := now.Shown()
	if err := s.SetPassword(103, ptr("secret"), &shown); err != nil {
		t.Fatal(err)
	}
	p := web(WebTLS)
	p.Host, p.TCPPort = b.Host, b.TCPPort
	if err := s.Set(p, "alice"); err != nil {
		t.Fatal(err)
	}
	if now, _ = s.Def(103); now.Cert != nil || now.Screen != nil {
		t.Errorf("a port of a screen: %+v", now)
	}
	if _, had := s.secrets[103]; had {
		t.Error("the screen's password is still saved")
	}
	if err := s.AcceptCert(103, now.Place(), &testCert, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(b, "alice"); err != nil {
		t.Fatal(err)
	}
	if now, _ = s.Def(103); now.Cert != nil || now.SSHPort != 0 {
		t.Errorf("a screen of a port: %+v", now)
	}
}
