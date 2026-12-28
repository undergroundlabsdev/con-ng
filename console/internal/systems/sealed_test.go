// SPDX-License-Identifier: GPL-2.0-only

package systems

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/masterkey/masterkeytest"
)

const sealedPW = "pass-WORD-1"

// sealedStore is a store with one system, its password and its key.
func sealedStore(t *testing.T) (*Store, string) {
	t.Helper()
	s, dir, _ := open(t)
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	if _, err := s.ImportKey("LAB", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "a"); err != nil {
		t.Fatal(err)
	}
	d := good()
	d.Key = "LAB"
	if err := s.Set(d, "a"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPassword(d.N, ptr(sealedPW), nil); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func isThere(dir, name string) bool {
	_, err := os.Lstat(filepath.Join(dir, name))
	return err == nil
}

func reload(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSealed(t *testing.T) {
	u := masterkeytest.New(t, 1, "clear")
	s, dir := sealedStore(t)
	n := good().N
	want, _, err := s.Credentials(n)
	if err != nil || want.Password != sealedPW || want.Key == "" {
		t.Fatal(err)
	}
	same := func(at string) {
		t.Helper()
		if got, ok, err := reload(t, dir).Credentials(n); err != nil || !ok || got != want {
			t.Fatalf("%s: %v", at, err)
		}
	}
	for range 2 {
		u.Form("sealed")
		same("before")
		if err := Reform(dir); err != nil {
			t.Fatal(err)
		}
		masterkeytest.Nowhere(t, dir, sealedPW)
		masterkeytest.Nowhere(t, dir, "PRIVATE KEY")
		same("sealed")
		if isThere(dir, SecretsFile) {
			t.Fatal("the clear file is still there")
		}
		u.Form("clear")
		if err := Reform(dir); err != nil {
			t.Fatal(err)
		}
		same("clear")
		if isThere(dir, SealedFile) {
			t.Fatal("the sealed file is still there")
		}
	}
	// A service that runs meanwhile writes what is wanted at that moment.
	u.Form("sealed")
	if err := s.SetPassword(n, ptr("second-PW"), nil); err != nil {
		t.Fatal(err)
	}
	masterkeytest.Nowhere(t, dir, "second-PW")
	masterkeytest.Nowhere(t, dir, "PRIVATE KEY")
	// Moved by an administrator: sealed again for the new place.
	d, _ := s.Def(n)
	d.Host = "192.0.2.77"
	if err := s.Set(d, "a"); err != nil {
		t.Fatal(err)
	}
	if got, _, err := reload(t, dir).Credentials(n); err != nil || got.Password != "second-PW" {
		t.Fatal(err)
	}
	// What an older image wrote in clear is the later value; the key it does not know of stays.
	old := `{"systems":{"` + "101" + `":{"password":"third-PW","host":"192.0.2.77","tcp_port":` + "22" + `,"username":"` + d.Username + `","host_key_fingerprint":"none"}}}`
	if err := os.WriteFile(filepath.Join(dir, SecretsFile), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _, err := reload(t, dir).Credentials(n); err != nil || got.Password != "third-PW" || got.Key != want.Key {
		t.Fatalf("%v", err)
	}
	if err := s.Remove(n, "a"); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveKey("LAB", "a"); err != nil {
		t.Fatal(err)
	}
	if isThere(dir, SealedFile) || isThere(dir, SecretsFile) {
		t.Fatal("something is left")
	}
}

// TestSealedLost: with another key, or none, the logins are said to be unreadable, are not
// taken for "none", stay in the file through every other change, and can be entered again.
func TestSealedLost(t *testing.T) {
	n := good().N
	for _, other := range []byte{2, 0} {
		masterkeytest.New(t, 1, "sealed")
		_, dir := sealedStore(t)
		masterkeytest.New(t, other, "clear")
		if err := Reform(dir); err != nil {
			t.Fatal(err)
		}
		s := reload(t, dir)
		v := s.Views()[0]
		if v.PasswordSet || !v.KeyMissing || !v.NeedsCredentials || v.LoginLost == "" {
			t.Fatalf("%+v", v)
		}
		if _, _, err := s.Credentials(n); !errors.Is(err, ErrLoginLost) {
			t.Fatal(err)
		}
		d := good()
		d.N, d.Name, d.SSHPort = n+1, "other", 0
		if err := s.Set(d, "a"); err != nil {
			t.Fatal(err)
		}
		if err := s.SetPassword(d.N, ptr("x"), nil); err != nil {
			t.Fatal(err)
		}
		again := reload(t, dir)
		masterkeytest.New(t, 1, "sealed")
		if got, _, err := reload(t, dir).Credentials(n); err != nil || got.Password != sealedPW || got.Key == "" {
			t.Fatalf("lost by the changes on the other unit: %v", err)
		}
		masterkeytest.New(t, other, "clear")
		if err := again.SetPassword(n, ptr("again"), nil); err != nil {
			t.Fatal(err)
		}
		if v := reload(t, dir).Views()[0]; !v.PasswordSet || v.LoginLost == "" {
			t.Fatalf("%+v", v) // the key is still not read
		}
	}
}

// TestSealedMoved: a sealed password in another system's record opens nothing.
func TestSealedMoved(t *testing.T) {
	masterkeytest.New(t, 1, "sealed")
	_, dir := sealedStore(t)
	p := filepath.Join(dir, SealedFile)
	b, _ := os.ReadFile(p)
	for _, f := range []string{File, SealedFile} {
		q := filepath.Join(dir, f)
		c, _ := os.ReadFile(q)
		os.WriteFile(q, []byte(strings.ReplaceAll(string(c), good().Host, "192.0.2.66")), 0o600)
	}
	st := reload(t, dir)
	if got, _, _ := st.Credentials(good().N); got.Password != "" || st.Views()[0].LoginLost == "" {
		t.Fatal("the password would be sent to another host")
	}
	os.WriteFile(p, b[:len(b)/2], 0o600)
	if _, err := Load(dir); err == nil {
		t.Fatal("half a file is taken")
	}
}

// TestSealedProtocol: a saved password belongs to the protocol too. A record made for another
// one is never sent by SSH, whether the record or only its text was moved.
func TestSealedProtocol(t *testing.T) {
	u := masterkeytest.New(t, 1, "sealed")
	_, dir := sealedStore(t)
	d := good()
	sec := recordOf(Secret{}, d)
	if b := sec.bind(d.N); b[len(b)-1] != "ssh" {
		t.Fatalf("bound to %q", b)
	}
	sec.Protocol = "vnc"
	text, err := masterkey.SealText(sealedPassword, sec.bind(d.N), sealedPW)
	if err != nil {
		t.Fatal(err)
	}
	record := func(protocol string) string {
		return `{"systems":{"101":{"password":` + strconv.Quote(text) + `,` + protocol + `"host":"` + d.Host + `","tcp_port":` + strconv.Itoa(d.TCPPort) +
			`,"username":"` + d.Username + `","host_key_fingerprint":"none"}}}`
	}
	for _, protocol := range []string{`"protocol":"vnc",`, ``} {
		if err := os.WriteFile(filepath.Join(dir, SealedFile), []byte(record(protocol)), 0o600); err != nil {
			t.Fatal(err)
		}
		s := reload(t, dir)
		if s.secrets[d.N].Password != "" {
			t.Fatalf("%q: a password of another protocol is used", protocol)
		}
	}
	// In clear, the record alone says it.
	u.Form("clear")
	os.Remove(filepath.Join(dir, SealedFile))
	text = sealedPW
	if err := os.WriteFile(filepath.Join(dir, SecretsFile), []byte(record(`"protocol":"vnc",`)), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := reload(t, dir); s.secrets[d.N].Password != "" {
		t.Fatal("a password of another protocol is used")
	}
}

// TestReformAdopts: a record from before the host key's fingerprint, put into the form wanted
// before the service has loaded it, keeps its password.
func TestReformAdopts(t *testing.T) {
	u := masterkeytest.New(t, 1, "clear")
	_, dir := sealedStore(t)
	p := filepath.Join(dir, SecretsFile)
	b, _ := os.ReadFile(p)
	old := strings.Replace(string(b), `"host_key_fingerprint": "none"`, `"host_key_fingerprint": ""`, 1)
	if old == string(b) {
		t.Fatal("no fingerprint in it")
	}
	os.WriteFile(p, []byte(old), 0o600)
	u.Form("sealed")
	if err := Reform(dir); err != nil {
		t.Fatal(err)
	}
	if got, _, err := reload(t, dir).Credentials(good().N); err != nil || got.Password != sealedPW {
		t.Fatalf("lost: %v", err)
	}
}

// TestLostDropped: a password that cannot be read and belongs to the system as it was is
// removed when the system changes, at once, and that is said.
func TestLostDropped(t *testing.T) {
	n := good().N
	for _, change := range []string{"host", "user", "key"} {
		masterkeytest.New(t, 1, "sealed")
		_, dir := sealedStore(t)
		masterkeytest.New(t, 2, "sealed")
		var said []string
		s, err := OpenMarked(dir, func(_, text string, _ audit.Mark) { said = append(said, text) })
		if err != nil {
			t.Fatal(err)
		}
		d, _ := s.Def(n)
		switch change {
		case "host":
			d.Host = "192.0.2.88"
			err = s.Set(d, "a")
		case "user":
			d.Username = "other"
			err = s.Set(d, "a")
		case "key":
			err = s.PinKey(n, pinA)
		}
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(said, "\n"), "its saved password, which could not be read, is removed") {
			t.Errorf("%s: %q", change, said)
		}
		if len(s.lost) != 0 {
			t.Errorf("%s: still kept", change)
		}
		if sealed, _, err := readSecrets(filepath.Join(dir, SealedFile)); err != nil || len(sealed) != 0 {
			t.Errorf("%s: still in the file (%v)", change, err)
		}
	}
}

// TestReformUnread: a key that cannot be read just now: nothing is said to be lost, and nothing
// is changed.
func TestReformUnread(t *testing.T) {
	u := masterkeytest.New(t, 1, "sealed")
	_, dir := sealedStore(t)
	was, _ := os.ReadFile(filepath.Join(dir, SealedFile))
	u.Form("clear")
	u.Unreadable(true)
	if err := Reform(dir); err == nil {
		t.Fatal("no error")
	}
	if now, _ := os.ReadFile(filepath.Join(dir, SealedFile)); string(now) != string(was) {
		t.Fatal("changed")
	}
}

// overTelnet is the system of good, reached by Telnet.
func overTelnet() Def {
	d := good()
	d.Username, d.Protocol, d.TCPPort = "", Telnet, 23
	return d
}

// TestSealedTelnet: a system people log in to by hand has nothing sealed, nothing lost and
// nothing to enter again, and back at SSH it does not have its old password, whether that could
// be read (key 1), not (key 2, no key) or not just then.
func TestSealedTelnet(t *testing.T) {
	for _, c := range []struct {
		key    byte
		unread bool
	}{{1, false}, {2, false}, {0, false}, {1, true}} {
		masterkeytest.New(t, 1, "sealed")
		_, dir := sealedStore(t)
		sealed := filepath.Join(dir, SealedFile)
		old, _ := os.ReadFile(sealed)
		u := masterkeytest.New(t, c.key, "sealed")
		if c.unread {
			u.Unreadable(true)
		}
		var said []string
		s, err := OpenMarked(dir, func(_, text string, _ audit.Mark) { said = append(said, text) })
		if err != nil {
			t.Fatal(err)
		}
		clean := func(at string, s *Store, needs bool) {
			t.Helper()
			if v := s.Views()[0]; v.PasswordSet || v.LoginLost != "" || v.NeedsCredentials != needs {
				t.Errorf("%+v, %s: %+v", c, at, v)
			}
			if len(s.lost) != 0 || len(s.secrets) != 0 {
				t.Errorf("%+v, %s: still kept", c, at)
			}
		}
		if err := s.Set(overTelnet(), "a"); err != nil {
			t.Fatal(err)
		}
		clean("Telnet", s, false)
		if len(said) != 1 || !strings.HasSuffix(said[0], "; its saved password is removed") {
			t.Errorf("%+v: %q", c, said)
		}
		if secs, _, err := readSecrets(sealed); err != nil || len(secs) != 0 {
			t.Errorf("%+v: still in the file (%v)", c, err)
		}
		// A file from before is of no use for it, nor is a record made for Telnet.
		now, _ := os.ReadFile(sealed)
		for _, b := range [][]byte{old, []byte(`{"systems":{"101":{"password":"con-ng:1:0009000000000000:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",` +
			`"protocol":"telnet","host":"` + good().Host + `","tcp_port":23,"username":"","host_key_fingerprint":"none"}}}`)} {
			if err := os.WriteFile(sealed, b, 0o600); err != nil {
				t.Fatal(err)
			}
			clean("an older file", reload(t, dir), false)
		}
		os.WriteFile(sealed, now, 0o600)
		if err := s.Set(good(), "a"); err != nil {
			t.Fatal(err)
		}
		clean("SSH again", s, true)
		masterkeytest.New(t, 1, "sealed")
		clean("SSH again, loaded", reload(t, dir), true)
	}
}

// TestTelnetNotRemoved: the password could not be removed when the system became a Telnet one;
// back at SSH it is not there again.
func TestTelnetNotRemoved(t *testing.T) {
	masterkeytest.New(t, 1, "sealed")
	s, dir := sealedStore(t)
	sealed := filepath.Join(dir, SealedFile)
	os.Rename(sealed, sealed+".away")
	os.Mkdir(sealed, 0o700)
	if err := s.Set(overTelnet(), "a"); err == nil {
		t.Fatal("the file cannot be written, and nothing is said")
	}
	os.Remove(sealed)
	os.Rename(sealed+".away", sealed)
	if err := s.Set(good(), "a"); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := reload(t, dir).Credentials(good().N); got.Password != "" {
		t.Fatal("the old password is back")
	}
}

// TestSealedDomain: the domain of a login (screens) is a text of its own in what the password is
// bound to, only if there is one, so that SSH's bindings are as they were; an SSH system has none,
// and never uses a record that names one.
func TestSealedDomain(t *testing.T) {
	masterkeytest.New(t, 1, "sealed")
	_, dir := sealedStore(t)
	d := good()
	plain := recordOf(Secret{}, d)
	with := plain
	with.Domain = "LAB"
	joined := plain
	joined.Username = `LAB\` + plain.Username
	if len(plain.bind(d.N)) != 6 || !slices.Equal(with.bind(d.N), append(plain.bind(d.N), "LAB")) {
		t.Fatalf("bound to %q", with.bind(d.N))
	}
	text, err := masterkey.SealText(sealedPassword, with.bind(d.N), sealedPW)
	if err != nil {
		t.Fatal(err)
	}
	for _, other := range []Secret{plain, joined} {
		if _, err := masterkey.OpenText(sealedPassword, other.bind(d.N), text); !errors.Is(err, masterkey.ErrDamaged) {
			t.Fatalf("opens for %q: %v", other.bind(d.N), err)
		}
	}
	for _, domain := range []string{`"domain":"LAB",`, ``} {
		if err := os.WriteFile(filepath.Join(dir, SealedFile), []byte(`{"systems":{"101":{"password":`+strconv.Quote(text)+`,`+domain+`"host":"`+d.Host+
			`","tcp_port":`+strconv.Itoa(d.TCPPort)+`,"username":"`+d.Username+`","host_key_fingerprint":"none"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if s := reload(t, dir); s.secrets[d.N].Password != "" {
			t.Fatalf("%q: a password of a login with a domain is used", domain)
		}
	}
}

// TestSealedScreen: a screen's password is sealed for its way, its domain and its certificate; it
// is sealed anew when another certificate or login is accepted, and stays lost as it was.
func TestSealedScreen(t *testing.T) {
	is := func(at, dir, want string) {
		t.Helper()
		sec, usable, err := reload(t, dir).Credentials(104)
		got := "none"
		switch {
		case errors.Is(err, ErrLoginLost):
			got = "lost"
		case err != nil:
			got = err.Error()
		case sec.Password == "pa55" && usable:
			got = "usable"
		}
		if got != want {
			t.Errorf("%s: %s, want %s", at, got, want)
		}
	}
	u := masterkeytest.New(t, 1, "sealed")
	s, dir, _ := saved(t)
	masterkeytest.Nowhere(t, dir, "pa55")
	is("sealed", dir, "usable")
	sec := s.secrets[104]
	if want := []string{"104", "desk.example", "3389", "operator1", certA, "rdp/nla/new", "EXAMPLE"}; !slices.Equal(sec.bind(104), want) {
		t.Errorf("bound to %q", sec.bind(104))
	}
	// Another certificate: sealed anew for it, and usable in both forms.
	must(t, acceptNow(s, 104, accepted("nla", "new", certB), "mo"))
	is("another certificate", dir, "usable")
	masterkeytest.Nowhere(t, dir, "pa55")
	must(t, acceptNow(s, 104, accepted("nla-old", "new", certB), "mo"))
	is("another login", dir, "usable")
	masterkeytest.Nowhere(t, dir, "pa55")
	for _, form := range []string{"clear", "sealed"} {
		u.Form(form)
		must(t, Reform(dir))
		is("written anew "+form, dir, "usable")
	}
	s = reload(t, dir)
	must(t, s.Set(defOf(t, s, 104), "a")) // nothing changed; the file is written again
	is("written again", dir, "usable")

	// On another unit it is lost; what else is done there does not take it away...
	masterkeytest.New(t, 2, "sealed")
	is("another unit", dir, "lost")
	s = reload(t, dir)
	d := defOf(t, s, 104)
	d.Name = "desk2"
	must(t, s.Set(d, "a"))
	is("another name there", dir, "lost")
	masterkeytest.New(t, 1, "sealed")
	is("back again", dir, "usable")
	// ... but for another login or certificate, for which it cannot be sealed there, it goes, and
	// says so. As SSH's does with another host key.
	for what, change := range map[string]func(s *Store) error{
		"another way":         func(s *Store) error { return acceptNow(s, 104, accepted("tls", "new", certA), "mo") },
		"another certificate": func(s *Store) error { return acceptNow(s, 104, accepted("nla", "new", certB), "mo") },
		"another domain": func(s *Store) error {
			d := defOf(t, s, 104)
			d.Screen.Domain = "OTHER"
			return s.Set(d, "a")
		},
		"SSH": func(s *Store) error {
			d := good()
			d.N, d.SSHPort = 104, 0
			return s.Set(d, "a")
		},
	} {
		masterkeytest.New(t, 1, "sealed")
		_, dir, _ := saved(t)
		masterkeytest.New(t, 2, "sealed")
		s, err := Load(dir)
		must(t, err)
		var lines []string
		s.AuditMarked = func(by, text string, _ audit.Mark) { lines = append(lines, text) }
		must(t, change(s))
		if !strings.Contains(strings.Join(lines, "\n"), "saved password") {
			t.Errorf("%s: recorded %q", what, lines)
		}
		masterkeytest.New(t, 1, "sealed")
		is(what, dir, "none")
	}
}
