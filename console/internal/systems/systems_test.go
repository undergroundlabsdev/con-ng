// SPDX-License-Identifier: GPL-2.0-only

package systems

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/portset"
)

// good is a system that can be defined.
func good() Def {
	return Def{N: 101, Name: "core-sw", Host: "core-sw.example", TCPPort: 22, Username: "netops", SSHOff: true}
}

// The numbers of the systems are the same in the registry, the users' grants and here.
func TestRange(t *testing.T) {
	got := [][2]int{{First, Last}, {portset.FirstSystem, portset.LastSystem}, {auth.FirstSystem, auth.LastSystem}}
	for _, r := range got[1:] {
		if r != got[0] {
			t.Fatalf("systems, portset, auth: %v", got)
		}
	}
}

// TestDefValidate: each refusal with its own text.
func TestDefValidate(t *testing.T) {
	if err := good().Validate(); err != nil {
		t.Fatalf("a good system: %v", err)
	}
	for _, h := range []string{"10.0.0.5", "fe80::1", "2001:db8::22", "sw1", "core-sw.example.", "a-b.c-d.example"} {
		d := good()
		d.Host = h
		if err := d.Validate(); err != nil {
			t.Errorf("host %q: %v", h, err)
		}
	}
	cases := []struct {
		change func(*Def)
		want   string
	}{
		{func(d *Def) { d.Name = "" }, "the system's name: "},
		{func(d *Def) { d.Name = "core sw" }, "the system's name: "},
		{func(d *Def) { d.Name = strings.Repeat("a", 33) }, "the system's name: "},
		{func(d *Def) { d.Host = "" }, `the host "" is not an address or a host name`},
		{func(d *Def) { d.Host = "-oProxyCommand=x" }, `the host "-oProxyCommand=x" is not an address or a host name`},
		{func(d *Def) { d.Host = "a b" }, `the host "a b" is not an address or a host name`},
		{func(d *Def) { d.Host = "sw_1.example" }, `the host "sw_1.example" is not an address or a host name`},
		{func(d *Def) { d.Host = "sw-.example" }, `the host "sw-.example" is not an address or a host name`},
		{func(d *Def) { d.Host = strings.Repeat("a", 64) + ".example" }, "is not an address or a host name"},
		{func(d *Def) { d.TCPPort = 0 }, "TCP port 0: 1 to 65535"},
		{func(d *Def) { d.TCPPort = 65536 }, "TCP port 65536: 1 to 65535"},
		{func(d *Def) { d.Username = "" }, "the user name is needed"},
		{func(d *Def) { d.Username = "-oProxyCommand=x" }, `the user name may not start with "-" or hold spaces, "%" or ":"`},
		{func(d *Def) { d.Username = "a b" }, `the user name may not start with "-" or hold spaces, "%" or ":"`},
		{func(d *Def) { d.Username = "a%h" }, `the user name may not start with "-" or hold spaces, "%" or ":"`},
		{func(d *Def) { d.Username = "a:b" }, `the user name may not start with "-" or hold spaces, "%" or ":"`},
		{func(d *Def) { d.Username = "a\tb" }, `the user name may not start with "-" or hold spaces, "%" or ":"`},
		{func(d *Def) { d.Algorithms.Kex = []string{"diffie-hellman-group1-sha2"} }, `"diffie-hellman-group1-sha2" is not an algorithm the client offers`},
		{func(d *Def) { d.Algorithms.Ciphers = []string{"ssh-rsa"} }, `"ssh-rsa" is not an algorithm the client offers`},
		{func(d *Def) { d.Algorithms.MACs = []string{"none"} }, `"none" is not an algorithm the client offers`},
		{func(d *Def) { d.Algorithms.HostKeys = []string{"ssh-dss"} }, `"ssh-dss" is not an algorithm the client offers`},
		{func(d *Def) { d.Algorithms.Ciphers = []string{"chacha20-poly1305@openssh.com"} }, "ChaCha20 is not offered"},
		{func(d *Def) { d.Algorithms.Ciphers = []string{"ChaCha20-Poly1305@openssh.com"} }, "ChaCha20 is not offered"},
		{func(d *Def) { d.N = 100 }, "there is no system 100"},
		{func(d *Def) { d.N = 117 }, "there is no system 117"},
		{func(d *Def) { d.IdleMin = -1 }, "idle time -1 minutes"},
		{func(d *Def) { d.SSHPort = 22 }, "TCP port 22 is the unit's own SSH"},
		{func(d *Def) { d.SSHPort = 70000 }, "TCP port 70000: 1 to 65535"},
		{func(d *Def) { d.Alerts = []string{""} }, "alert"},
		{func(d *Def) { d.HostKey = "ssh-ed25519 notbase64!" }, "the host key"},
	}
	for _, c := range cases {
		d := good()
		c.change(&d)
		err := d.Validate()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v, want %q", d, err, c.want)
		}
	}
	for _, u := range []string{"admin", "user@realm", "ops-1", `DOMAIN\user`} {
		d := good()
		d.Username = u
		if err := d.Validate(); err != nil {
			t.Errorf("user name %q: %v", u, err)
		}
	}
	// The name's rules are the ports' (portcfg): letters, digits, '.', '-' and '_'.
	d := good()
	d.Name = "core_sw-1.dc"
	if err := d.Validate(); err != nil {
		t.Errorf("name %q: %v", d.Name, err)
	}
	// A legacy device's algorithms, each from the catalogue.
	d = good()
	d.Algorithms = Algos{Kex: []string{"diffie-hellman-group1-sha1"}, Ciphers: []string{"aes128-cbc", "3des-cbc"},
		MACs: []string{"hmac-md5"}, HostKeys: []string{"ssh-rsa"}}
	if err := d.Validate(); err != nil {
		t.Errorf("legacy algorithms: %v", err)
	}
	d.Algorithms.Ciphers = []string{"aes128-cbc", "aes128-cbc"}
	if err := d.Validate(); err == nil {
		t.Error("an algorithm chosen twice")
	}
}

// open is a store in a new directory, with what it records kept.
func open(t *testing.T) (*Store, string, *[]string) {
	t.Helper()
	dir := t.TempDir()
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	fakeKeygen(t, s)
	var lines []string
	s.AuditMarked = func(by, text string, _ audit.Mark) { lines = append(lines, by+": "+text) }
	return s, dir, &lines
}

func ptr(s string) *string { return &s }

// TestSecretsNeverInDefs: the definitions, as kept and as shown, hold no password or key,
// and neither does any audit line.
func TestSecretsNeverInDefs(t *testing.T) {
	s, dir, lines := open(t)
	if err := s.Set(good(), "alice"); err != nil {
		t.Fatal(err)
	}
	const pw = "pa55-word-of-netops"
	key := testKey(t, "ecdsa-p384-pkcs8.pem")
	if err := s.SetPassword(101, ptr(pw), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportKey("lab", key, "alice"); err != nil {
		t.Fatal(err)
	}
	d := good()
	d.Host = "10.0.0.9"
	d.Key = "lab"
	if err := s.Set(d, "alice"); err != nil {
		t.Fatal(err)
	}
	defs, _ := json.Marshal(s.Defs())
	views, _ := json.Marshal(s.Views())
	file, _ := os.ReadFile(filepath.Join(dir, File))
	for what, b := range map[string]string{"Defs": string(defs), "Views": string(views), File: string(file),
		"audit": strings.Join(*lines, "\n")} {
		if strings.Contains(b, pw) || strings.Contains(b, privateBody(key)) || strings.Contains(b, "PRIVATE KEY") {
			t.Errorf("%s holds a secret: %s", what, b)
		}
	}
	if !strings.Contains(string(views), `"password_set":true`) || !strings.Contains(string(views), `"key":"lab"`) ||
		!strings.Contains(string(views), `"key_missing":false`) ||
		!strings.Contains(string(views), `"needs_credentials":false`) {
		t.Errorf("views: %s", views)
	}
	want := []string{"alice: system NET-A defined: core-sw, core-sw.example, netops",
		"alice: key lab added (imported, " + testFingerprint(t, "ecdsa-p384-pkcs8.pem") + ")",
		"alice: system NET-A changed: core-sw, 10.0.0.9, netops, key lab"}
	if strings.Join(*lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("audit:\n%s\nwant\n%s", strings.Join(*lines, "\n"), strings.Join(want, "\n"))
	}
	// The secrets are in their own file, and come back from it.
	s2, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if sec, ok, err := s2.Credentials(101); !ok || err != nil || sec.Password != pw || sec.Key != key {
		t.Errorf("secret after load: %+v %v", sec, ok)
	}
}

// TestSecretFilePerm: the secrets are written 0600; a secrets file others may read, a link,
// or a file with other names is refused.
func TestSecretFilePerm(t *testing.T) {
	s, dir, _ := open(t)
	if err := s.Set(good(), "alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPassword(101, ptr("a password"), nil); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{File, SecretsFile} {
		fi, err := os.Lstat(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode() != 0o600 {
			t.Errorf("%s: mode %v, want 0600", f, fi.Mode())
		}
	}
	sec := filepath.Join(dir, SecretsFile)
	data, _ := os.ReadFile(sec)

	os.Chmod(sec, 0o640)
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Errorf("mode 0640: %v", err)
	}
	os.Chmod(sec, 0o600)

	// A link to a file elsewhere (another account's, say) is never read through.
	other := filepath.Join(t.TempDir(), "elsewhere.json")
	os.WriteFile(other, data, 0o600)
	os.Remove(sec)
	if err := os.Symlink(other, sec); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("a link was read")
	}
	os.Remove(sec)
	if err := os.Link(other, sec); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("a file with another name was read")
	}
	os.Remove(sec)
	os.WriteFile(sec, data, 0o600)
	if _, err := Load(dir); err != nil {
		t.Errorf("the file put back: %v", err)
	}
	// A save replaces a link put in the secrets' place, never writes through it.
	os.Remove(sec)
	os.Symlink(other, sec)
	before, _ := os.ReadFile(other)
	s.SetPassword(101, ptr("another password"), nil)
	if after, _ := os.ReadFile(other); string(after) != string(before) {
		t.Error("the save wrote through a link")
	}
	if fi, err := os.Lstat(sec); err != nil || fi.Mode() != 0o600 {
		t.Errorf("after the save: %v %v", fi, err)
	}
	// The definitions refuse a file others may read too.
	os.Chmod(filepath.Join(dir, File), 0o644)
	if _, err := Load(dir); err == nil {
		t.Error("systems.json mode 0644 accepted")
	}
}

func TestSecretsSetKeepClear(t *testing.T) {
	s, _, _ := open(t)
	if err := s.SetPassword(101, ptr("x"), nil); err == nil {
		t.Error("a secret for a system not defined")
	}
	s.Set(good(), "alice")
	if v := s.Views(); len(v) != 1 || !v[0].NeedsCredentials {
		t.Errorf("no secret yet: %+v", v)
	}
	s.SetPassword(101, ptr("pw one"), nil)
	if pw, key := s.HasSecret(101); !pw || key {
		t.Errorf("after the password: %v %v", pw, key)
	}
	if _, err := s.ImportKey("k1", testKey(t, "ecdsa-p384-pkcs8.pem"), "alice"); err != nil {
		t.Fatal(err)
	}
	d := good()
	d.Key = "k1"
	s.Set(d, "alice")
	s.SetPassword(101, nil, nil) // nil: the password is kept
	if pw, k := s.HasSecret(101); !pw || !k {
		t.Errorf("after the key: %v %v", pw, k)
	}
	s.SetPassword(101, ptr(""), nil) // "": cleared
	if pw, k := s.HasSecret(101); pw || !k {
		t.Errorf("after clearing the password: %v %v", pw, k)
	}
	if v := s.Views(); v[0].NeedsCredentials {
		t.Error("a key alone is a credential")
	}
	for _, bad := range []string{"two\nlines", "nul\x00"} {
		if err := s.SetPassword(101, ptr(bad), nil); err == nil {
			t.Errorf("password %q accepted", bad)
		}
	}
	// Removing the system removes its secret; a system defined again later at the same
	// number starts without one.
	if err := s.Remove(101, "alice"); err != nil {
		t.Fatal(err)
	}
	if pw, k := s.HasSecret(101); pw || k {
		t.Error("the secret outlived its system")
	}
	if err := s.Remove(101, "alice"); err == nil {
		t.Error("removing a system not defined")
	}
}

// A secret left in the file for a number with no definition (a restore that took the
// system away) is never given to a system defined later at that number.
func TestStaleSecretNotInherited(t *testing.T) {
	s, dir, _ := open(t)
	s.Set(good(), "alice")
	s.SetPassword(101, ptr("old device's password"), nil)
	os.Remove(filepath.Join(dir, File)) // as a restore of a backup without the system would leave it
	s2, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if pw, _ := s2.HasSecret(101); pw {
		t.Error("a secret without a system")
	}
	d := good()
	d.Host = "new-device.example"
	if err := s2.Set(d, "alice"); err != nil {
		t.Fatal(err)
	}
	if pw, _ := s2.HasSecret(101); pw {
		t.Error("the new system has the old one's password")
	}
	data, _ := os.ReadFile(filepath.Join(dir, SecretsFile))
	if strings.Contains(string(data), "old device's password") {
		t.Error("the old password is still in the file")
	}
}

func TestUniqueAndKept(t *testing.T) {
	s, dir, _ := open(t)
	a := good()
	a.SSHOff, a.SSHPort = false, 4101
	if err := s.Set(a, "alice"); err != nil {
		t.Fatal(err)
	}
	b := good()
	b.N = 102
	if err := s.Set(b, "alice"); err == nil || !strings.Contains(err.Error(), "core-sw") {
		t.Errorf("two systems with one name: %v", err)
	}
	b.Name, b.SSHOff, b.SSHPort = "edge", false, 4101
	if err := s.Set(b, "alice"); err == nil || !strings.Contains(err.Error(), "4101") {
		t.Errorf("two systems on one SSH port: %v", err)
	}
	b.SSHPort = 4102
	if err := s.Set(b, "alice"); err != nil {
		t.Fatal(err)
	}
	// A change of the same system keeps its number's place; the order is by number.
	a.Name = "core-sw2"
	if err := s.Set(a, "alice"); err != nil {
		t.Fatal(err)
	}
	s2, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	defs := s2.Defs()
	if len(defs) != 2 || defs[0].N != 101 || defs[0].Name != "core-sw2" || defs[1].N != 102 || defs[1].SSHPort != 4102 {
		t.Errorf("after reload: %+v", defs)
	}
	if _, ok := s2.Def(102); !ok {
		t.Error("Def(102)")
	}
	if _, ok := s2.Def(103); ok {
		t.Error("Def(103)")
	}
}

// The pinned host key is set only by PinKey: a change of the definition keeps it, a new
// definition starts without one.
func TestPinKey(t *testing.T) {
	s, dir, _ := open(t)
	d := good()
	d.HostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
	s.Set(d, "alice")
	if got, _ := s.Def(101); got.HostKey != "" {
		t.Errorf("a new definition came with a key: %q", got.HostKey)
	}
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
	if err := s.PinKey(101, "core-sw.example "+key); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Def(101); got.HostKey != key {
		t.Errorf("pinned %q", got.HostKey)
	}
	d.HostKey = ""
	d.Username = "other"
	s.Set(d, "alice")
	if got, _ := s.Def(101); got.HostKey != key {
		t.Errorf("a change lost the key: %q", got.HostKey)
	}
	for _, bad := range []string{"ssh-ed25519", "ssh-rsa " + key[12:], "ssh-ed25519 AAAA\nssh-rsa AAAA", "x y z w"} {
		if err := s.PinKey(101, bad); err == nil {
			t.Errorf("key %q pinned", bad)
		}
	}
	if err := s.PinKey(102, key); err == nil {
		t.Error("a key for a system not defined")
	}
	s2, _ := Load(dir)
	if got, _ := s2.Def(101); got.HostKey != key {
		t.Errorf("after reload: %q", got.HostKey)
	}
	if err := s.PinKey(101, ""); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Def(101); got.HostKey != "" {
		t.Error("the key was not cleared")
	}
}

// A file that cannot be understood is an error, never reset to nothing.
func TestLoadRefusesBadFile(t *testing.T) {
	for _, body := range []string{
		`{"systems":[{"n":101,"name":"a","host":"h","tcp_port":22,"username":"u"},{"n":101,"name":"b","host":"h","tcp_port":22,"username":"u"}]}`,
		`{"systems":[{"n":118,"name":"a","host":"h","tcp_port":22,"username":"u"}]}`,
		`{"systems":[{"n":101,"name":"a","host":"h","tcp_port":22,"username":""}]}`,
		`not json`,
	} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, File), []byte(body), 0o600)
		if _, err := Load(dir); err == nil {
			t.Errorf("%s: loaded", body)
		}
	}
}

// A secret is kept only for the host, TCP port and user name it was saved for: a definition
// that points elsewhere (a restore of another unit's systems.json, or a file changed by
// hand) never gets it, and a secret without that record is not used. A change made here by
// an administrator keeps it, and the pinned key still guards the new host.
func TestSecretFollowsDefinition(t *testing.T) {
	s, dir, _ := open(t)
	if err := s.Set(good(), "alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPassword(101, ptr("core-sw's password"), nil); err != nil {
		t.Fatal(err)
	}
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
	if err := s.PinKey(101, key); err != nil {
		t.Fatal(err)
	}
	defsPath := filepath.Join(dir, File)
	kept, _ := os.ReadFile(defsPath)
	data, _ := os.ReadFile(filepath.Join(dir, SecretsFile))
	if !strings.Contains(string(data), `"host": "core-sw.example"`) || !strings.Contains(string(data), `"username": "netops"`) {
		t.Errorf("the secret's record:\n%s", data)
	}
	// The same definition: kept.
	if s2, err := Load(dir); err != nil {
		t.Fatal(err)
	} else if pw, _ := s2.HasSecret(101); !pw {
		t.Error("an unchanged definition lost its secret")
	}
	// A restored systems.json whose 101 is another host, port or user: not given the secret.
	for what, change := range map[string]func(*Def){
		"host":      func(d *Def) { d.Host = "elsewhere.example" },
		"TCP port":  func(d *Def) { d.TCPPort = 2222 },
		"user name": func(d *Def) { d.Username = "root" },
	} {
		d := good()
		d.HostKey = key
		change(&d)
		b, _ := json.Marshal(defsFile{Systems: []Def{d}})
		os.WriteFile(defsPath, b, 0o600)
		s2, err := Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		if pw, _ := s2.HasSecret(101); pw {
			t.Errorf("another %s: the secret was kept", what)
		}
		if v := s2.Views(); !v[0].NeedsCredentials {
			t.Errorf("another %s: not marked as needing credentials", what)
		}
	}
	os.WriteFile(defsPath, kept, 0o600)
	// A secret without its record (written by hand, or by a build before the record): not used.
	os.WriteFile(filepath.Join(dir, SecretsFile), []byte(`{"systems":{"101":{"password":"no record"}}}`), 0o600)
	if s2, _ := Load(dir); s2 != nil {
		if pw, _ := s2.HasSecret(101); pw {
			t.Error("a secret without its record was kept")
		}
	}
	// An administrator changes the host here: the secret goes with it, the pin stays (and
	// refuses the new host until its key is accepted).
	os.WriteFile(filepath.Join(dir, SecretsFile), data, 0o600)
	s, _ = Load(dir)
	d := good()
	d.Host = "10.0.0.9"
	if err := s.Set(d, "alice"); err != nil {
		t.Fatal(err)
	}
	if pw, _ := s.HasSecret(101); !pw {
		t.Error("a change of host lost the secret")
	}
	if got, _ := s.Def(101); got.HostKey != key {
		t.Errorf("a change of host lost the pin: %q", got.HostKey)
	}
	s2, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if sec, ok, _ := s2.Credentials(101); !ok || sec.Password != "core-sw's password" {
		t.Errorf("after the change and a reload: %v", ok)
	}
}

// OnChange: every function given is called after each change that succeeded (Set, Remove,
// SetSecret, PinKey), never after a refused one, and may use the store (it is called
// without the store's lock).
func TestOnChange(t *testing.T) {
	s, _, _ := open(t)
	var calls, calls2 int
	s.OnChange(func() {
		calls++
		s.Defs() // would deadlock if called with the lock held
	})
	s.OnChange(func() { calls2++ })
	step := func(what string, err error, want int) {
		t.Helper()
		if calls != want || calls2 != want {
			t.Errorf("%s (%v): %d and %d calls, want %d", what, err, calls, calls2, want)
		}
	}
	step("Set", s.Set(good(), "alice"), 1)
	bad := good()
	bad.Host = ""
	step("a refused Set", s.Set(bad, "alice"), 1)
	pw := "secret"
	step("SetSecret", s.SetPassword(101, &pw, nil), 2)
	step("a refused SetSecret", s.SetPassword(102, &pw, nil), 2)
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
	step("PinKey", s.PinKey(101, key), 3)
	step("a refused PinKey", s.PinKey(101, "x"), 3)
	step("Remove", s.Remove(101, "alice"), 4)
	step("a refused Remove", s.Remove(101, "alice"), 4)
}

// Broken is the store of systems that could not be loaded: none, and every change refused
// with the reason, so that nothing writes over the files that could not be read.
func TestBroken(t *testing.T) {
	why := errors.New("systems.json: unexpected end of JSON input")
	s := Broken(why)
	if s.Err() != why || len(s.Defs()) != 0 || len(s.Views()) != 0 {
		t.Fatalf("Err %v, %d defs", s.Err(), len(s.Defs()))
	}
	called := false
	s.OnChange(func() { called = true })
	pw := "x"
	for what, err := range map[string]error{"Set": s.Set(good(), "alice"), "Remove": s.Remove(101, "alice"),
		"SetSecret": s.SetPassword(101, &pw, nil), "PinKey": s.PinKey(101, "")} {
		if err == nil || !strings.Contains(err.Error(), why.Error()) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if called {
		t.Error("OnChange was called")
	}
	if ok, _ := Load(t.TempDir()); ok.Err() != nil {
		t.Errorf("a loaded store: %v", ok.Err())
	}
}

// SetUnpinned changes the definition and takes the pinned key away in one write; the password stays, also
// after a restart. Set keeps the key.
func TestSetUnpinned(t *testing.T) {
	s, dir, _ := open(t)
	s.Set(good(), "alice")
	s.PinKey(101, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh")
	s.SetPassword(101, ptr("pw"), nil)
	d := good()
	d.Name = "renamed"
	if err := s.Set(d, "alice"); err != nil {
		t.Fatal(err)
	}
	if now, _ := s.Def(101); now.HostKey == "" {
		t.Error("Set took the key away")
	}
	changes := 0
	s.OnChange(func() { changes++ })
	d.Name = "again"
	if err := s.SetUnpinned(d, "alice"); err != nil {
		t.Fatal(err)
	}
	if now, _ := s.Def(101); now.HostKey != "" || now.Name != "again" || changes != 1 {
		t.Errorf("%+v after %d changes", now, changes)
	}
	again, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if pw, _ := again.HasSecret(101); !pw {
		t.Error("the password is gone")
	}
	// it cannot be written: nothing has changed
	d.Name = "third"
	os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	if err := s.SetUnpinned(d, "alice"); err == nil && os.Geteuid() != 0 {
		t.Error("saved in a folder that cannot be written")
	}
}

// A definition written whose password could not be is in force: whoever follows the store hears of it.
func TestSetWithoutThePassword(t *testing.T) {
	s, dir, _ := open(t)
	s.Set(good(), "alice")
	s.SetPassword(101, ptr("pw"), nil)
	os.Remove(filepath.Join(dir, SecretsFile))
	os.Mkdir(filepath.Join(dir, SecretsFile), 0o700)
	changes := 0
	s.OnChange(func() { changes++ })
	d := good()
	d.Name = "renamed"
	if err := s.SetUnpinned(d, "alice"); err == nil || !strings.Contains(err.Error(), "its password could not be kept") {
		t.Errorf("said %v", err)
	}
	if now, _ := s.Def(101); now.Name != "renamed" || changes != 1 {
		t.Errorf("%+v after %d changes", now, changes)
	}
}
