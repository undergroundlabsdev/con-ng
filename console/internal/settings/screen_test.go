// SPDX-License-Identifier: GPL-2.0-only

package settings

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/systems"
)

// TestScreenDevice: a screen is another device by another protocol, login at the device or
// certificate; one without a certificate is known by its address and login alone.
func TestScreenDevice(t *testing.T) {
	cert := func(c string) *systems.Cert { return &systems.Cert{SHA384: strings.Repeat(c, 48)} }
	base := func() systems.Def {
		return systems.Def{N: 101, Host: "pc.example", TCPPort: 3389, Protocol: systems.RDP, Cert: cert("aa"),
			Screen: &systems.Screen{User: "a", Domain: "b", Sec: "nla"}}
	}
	_, was := systemAt(base())
	for what, c := range map[string]struct {
		change func(*systems.Def)
		same   bool
	}{
		"nothing":        {func(d *systems.Def) {}, true},
		"view only":      {func(d *systems.Def) { d.Screen.ViewOnly = true }, true},
		"no certificate": {func(d *systems.Def) { d.Cert = nil }, true},
		"certificate":    {func(d *systems.Def) { d.Cert = cert("bb") }, false},
		"protocol":       {func(d *systems.Def) { d.Protocol = systems.VNC }, false},
		"user":           {func(d *systems.Def) { d.Screen.User = "c" }, false},
		"domain":         {func(d *systems.Def) { d.Screen.Domain = "" }, false},
		"user, joined":   {func(d *systems.Def) { d.Screen.User, d.Screen.Domain = "a b", "" }, false},
		"port":           {func(d *systems.Def) { d.TCPPort = 3390 }, false},
	} {
		d := base()
		c.change(&d)
		if _, now := systemAt(d); now.is(was) != c.same {
			t.Errorf("%s: the same is %v: %+v and %+v", what, !c.same, now, was)
		}
	}
}

// TestScreensChosen: the boxes of a restore with screens in the backup and on the unit: one
// that is the same, one with another certificate, one at another address.
func TestScreensChosen(t *testing.T) {
	file := func(cert, host string) []byte {
		var defs []systems.Def
		for i, c := range []string{"aa", cert, "cc"} {
			d := systems.Def{N: 101 + i, Name: fmt.Sprintf("s%d", i), Host: "h", TCPPort: 5900, Username: "vnc(no-login)", SSHOff: true, Protocol: systems.VNC,
				Cert:   &systems.Cert{SHA384: strings.Repeat(c, 48), TLS: "1.2", At: "2026-12-25"},
				Screen: &systems.Screen{User: "op", Sec: "x509-plain", TLS: "new"}}
			if i == 2 {
				d.Host = host
			}
			defs = append(defs, d)
		}
		b, _ := json.Marshal(map[string]any{"systems": defs})
		return b
	}
	unit, backup := file("bb", "h"), file("dd", "elsewhere")
	has := grants{"101": "watch", "102": "watch", "103": "watch"}
	gave := grants{"101": "use", "102": "use", "103": "use"}
	for _, c := range []struct {
		pick Pick
		file []byte
		bob  grants
	}{
		{picks[0], unit, has},
		{picks[1], backup, grants{"101": "watch"}},
		{picks[2], unit, grants{"101": "use", "102": "watch", "103": "watch"}},
		{picks[3], backup, gave},
	} {
		for _, usb := range picks {
			files := func(f []byte, g grants) map[string][]byte {
				return map[string][]byte{"users.json": usersText(auth.User{Name: "bob", UID: 2001, Systems: g}), systems.File: f}
			}
			dir := folderOf(t, files(unit, has))
			os.WriteFile(filepath.Join(dir, UnitFile), []byte(thisUnit+"\n"), 0o600)
			from := files(backup, gave)
			from[Manifest] = manifestOf(thisUnit)
			restoreInto(t, dir, from, Choices{Systems: c.pick, USB: usb}, nil)
			what := fmt.Sprintf("systems %+v, USB %+v", c.pick, usb)
			if got := grantsIn(t, dir, "bob"); fmt.Sprint(got) != fmt.Sprint(c.bob) {
				t.Errorf("%s: bob has %v, want %v", what, got, c.bob)
			}
			dirWant := folderOf(t, map[string][]byte{systems.File: c.file})
			got, err := systems.LoadDefs(dir)
			if err != nil {
				t.Fatal(err)
			}
			want, _ := systems.LoadDefs(dirWant)
			g, _ := json.Marshal(got)
			w, _ := json.Marshal(want)
			if string(g) != string(w) || len(got) != 3 || got[0].ScreenReady() != nil {
				t.Errorf("%s: systems\n%s\nwant\n%s", what, g, w)
			}
		}
	}
}

// TestScreenRestoredWithAnotherLogin: only an administrator's yes takes a saved password to
// another login or certificate. A definition from a backup does not.
func TestScreenRestoredWithAnotherLogin(t *testing.T) {
	cert := &systems.Cert{SHA384: strings.Repeat("aa", 48), TLS: "1.2", At: "2026-12-25"}
	defs := func(sec, tls string, c *systems.Cert) []byte {
		b, _ := json.Marshal(map[string]any{"systems": []systems.Def{{N: 101, Name: "desk", Host: "h", TCPPort: 5900, Username: "vnc(no-login)", SSHOff: true,
			Protocol: systems.VNC, Cert: c, Screen: &systems.Screen{User: "op", Sec: sec, TLS: tls}}}})
		return b
	}
	other := *cert
	other.SHA384 = strings.Repeat("bb", 48)
	for _, c := range []struct {
		what   string
		backup []byte
		usable bool
	}{
		{"the same", defs("x509-plain", "new", cert), true},
		{"a weaker login", defs("vnc", "", nil), false},
		{"another login with that certificate", defs("x509-vnc", "new", cert), false},
		{"another certificate", defs("x509-plain", "new", &other), false},
	} {
		dir := folderOf(t, map[string][]byte{"users.json": usersText(auth.User{Name: "bob", UID: 2001}), systems.File: defs("x509-plain", "new", cert)})
		os.WriteFile(filepath.Join(dir, UnitFile), []byte(thisUnit+"\n"), 0o600)
		s, err := systems.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		d, _ := s.Def(101)
		pw, shown := "pa55", d.Shown()
		if err := s.SetPassword(101, &pw, &shown); err != nil {
			t.Fatal(err)
		}
		from := map[string][]byte{"users.json": usersText(auth.User{Name: "bob", UID: 2001}), systems.File: c.backup, Manifest: manifestOf(thisUnit)}
		restoreInto(t, dir, from, Choices{Systems: picks[3]}, nil)
		if s, err = systems.Load(dir); err != nil {
			t.Fatal(err)
		}
		want, _ := json.Marshal(func() string { d, _ := s.Def(101); return d.Screen.Sec }())
		if !strings.Contains(string(c.backup), `"sec":`+string(want)) {
			t.Fatalf("%s: not restored: %s", c.what, want)
		}
		if sec, ok, err := s.Credentials(101); err != nil || (ok && sec.Password == pw) != c.usable {
			t.Errorf("%s: usable %v, %v, want %v", c.what, ok, err, c.usable)
		}
	}
}
