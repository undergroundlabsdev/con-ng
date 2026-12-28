// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/masterkey/masterkeytest"
)

// con-ldap gone: root alone may say it, and nobody is a user without a name.
func TestLDAPGoneAsRoot(t *testing.T) {
	u := newUnit(t, "ann", "bob", "eve", "dan")
	u.pass(3 * time.Minute)
	for _, p := range u.who {
		u.word[p.Name] = wordNotFound
	}
	u.pass(16 * time.Minute)
	dir := t.TempDir()
	users, _ := auth.OpenStore(filepath.Join(dir, "users.json"))
	path := filepath.Join(dir, "pam.sock")
	l, err := ListenPAM(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	uid := make(chan uint32, 1)
	var said []string
	p := &PAMServer{Checker: &Checker{Users: users, Path: filepath.Join(dir, File), LDAP: u.LDAP}, Limiter: auth.NewLimiter(),
		Note: func(_, m string) { said = append(said, m) }, peerUID: func(net.Conn) (uint32, error) { return <-uid, nil }}
	go p.Serve(l)
	uid <- 1000
	if got := askPAM(t, path, "", ldapGone, ""); strings.HasPrefix(got, "OK") || u.published() == "" {
		t.Errorf("not root: %q", got)
	}
	for _, want := range []string{"OK ann bob dan eve\n", "OK \n"} {
		uid <- 0
		if got := askPAM(t, path, "", ldapGone, ""); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	is(t, "believed", u.published(), "")
	if len(said) != 1 || !strings.Contains(said[0], "really gone: ann") {
		t.Errorf("recorded %q", said)
	}
	p.Checker.LDAP = nil
	uid <- 0
	if got := askPAM(t, path, "", ldapGone, ""); got != "NO\n" {
		t.Errorf("without LDAP: %q", got)
	}
}

// What the page shows: servers, rounds, doubt, and each person by fingerprints alone.
func TestLDAPStateForThePage(t *testing.T) {
	u := newUnit(t, "ann", "bob", "eve", "dan")
	if s := u.State(); s.RoundAgo != -1 || s.Servers == nil || s.People == nil || s.InDoubt == nil || s.LeftOut == nil {
		t.Errorf("before the first: %+v", s)
	}
	u.pass(3 * time.Minute)
	s := u.State()
	if !s.On || len(s.Servers) != 2 || s.Servers[0].Down || s.RoundAgo < 0 || s.RoundIn <= 0 || len(s.People) != 4 || len(s.People[0].Keys) != 1 ||
		!strings.HasPrefix(s.People[0].Keys[0], "ssh-ed25519 SHA256:") || s.People[0].Why != "" {
		t.Errorf("%+v", s)
	}
	for _, p := range u.who {
		u.word[p.Name] = wordNotFound
	}
	u.pass(16 * time.Minute)
	if s = u.State(); len(s.InDoubt) != 4 || !s.People[0].Doubt || s.People[0].Why == "" {
		t.Errorf("in doubt: %+v", s)
	}
	u.cfg = Config{Mode: "off"}
	u.pass(time.Minute)
	if s = u.State(); s.On || len(s.People) != 0 {
		t.Errorf("off: %+v", s)
	}
}

// Forget: what was known of one person goes, and the directory is asked again.
func TestLDAPForgetForThePage(t *testing.T) {
	u := newUnit(t, "ann", "bob")
	u.pass(3 * time.Minute)
	if err := u.Forget("nobody"); err == nil {
		t.Error("a stranger was forgotten")
	}
	if err := u.Forget("ann"); err != nil {
		t.Fatal(err)
	}
	is(t, "forgotten", u.published(), "bob")
	u.pass(3 * time.Minute)
	is(t, "asked again", u.published(), "ann bob")
}

// The CA and the setting change together, or neither does.
func TestCAWithTheSetting(t *testing.T) {
	ldapOn(t, true)
	dir := t.TempDir()
	users, _ := auth.OpenStore(filepath.Join(dir, "users.json"))
	ch := &Checker{Users: users, Path: filepath.Join(dir, File)}
	one, two := string(newPKI(t).caPEM), string(newPKI(t).caPEM)
	l := ldapFor(KindAD)
	c := Config{Mode: "ldap", Servers: []string{"a:636"}, TimeoutS: 3, LDAP: l}
	ca := func() string { b, _ := os.ReadFile(filepath.Join(dir, CAFile)); return string(b) }
	refused := c
	refused.Servers = nil // (Save refuses it)
	if err := ch.ChangeCA(users, refused, []byte(one)); err == nil || ca() != "" {
		t.Errorf("the first setting was refused: %v; its CA stayed: %v", err, ca() != "")
	}
	if err := ch.ChangeCA(users, c, []byte(one)); err != nil || ca() != one {
		t.Fatal(err)
	}
	if err := ch.ChangeCA(users, c, []byte("no certificate")); err == nil || ca() != one {
		t.Errorf("a CA that is none: %v", err)
	}
	if err := ch.ChangeCA(users, refused, []byte(two)); err == nil || ca() != one {
		t.Errorf("the setting was refused: %v; the CA was changed: %v", err, ca() != one)
	}
}

// The search account's password belongs to a CA: with another file beside the setting (a restore, a
// power cut between the two) it is not used, whether it is kept sealed or in clear, nor the one read
// before. With its own CA again, a sealed one is as it was.
func TestBindBelongsToItsCA(t *testing.T) {
	ldapOn(t, true)
	for _, form := range []string{"sealed", "clear"} {
		masterkeytest.New(t, 1, form)
		dir := t.TempDir()
		users, _ := auth.OpenStore(filepath.Join(dir, "users.json"))
		ch := &Checker{Users: users, Path: filepath.Join(dir, File)}
		one, two := newPKI(t).caPEM, newPKI(t).caPEM
		c := Config{Mode: "ldap", Servers: []string{"a:636"}, TimeoutS: 3, LDAP: ldapFor(KindAD)}
		if err := ch.ChangeCA(users, c, one); err != nil {
			t.Fatal(err)
		}
		got, _, err := ch.LDAPSetting()
		if err != nil || got.LDAP.Password != c.LDAP.Password {
			t.Fatalf("%s: its own CA: %v %v", form, got.Lost(), err)
		}
		if err := os.WriteFile(filepath.Join(dir, CAFile), two, 0o600); err != nil {
			t.Fatal(err)
		}
		got, ca, err := ch.LDAPSetting()
		if err != nil || got.Lost() == nil || got.LDAP.Password != "" || string(ca) != string(two) {
			t.Errorf("%s: another CA: password %q, %v %v", form, got.LDAP.Password, got.Lost(), err)
		}
		if _, err := Load(ch.Path); err == nil && got.Mode != "ldap" {
			t.Errorf("%s: LDAP was switched off by it", form)
		}
		if l := Unread(dir); len(l) != 1 || !strings.Contains(l[0], "another CA") {
			t.Errorf("%s: said %q", form, l)
		}
		next := c
		own := *c.LDAP
		own.Password, own.CA = "", CASum(two)
		next.LDAP = &own
		if err := next.KeepBind(got); err == nil {
			t.Errorf("%s: kept for another CA", form)
		}
		os.WriteFile(filepath.Join(dir, CAFile), one, 0o600)
		if got, _, err = ch.LDAPSetting(); err != nil || got.LDAP.Password != c.LDAP.Password {
			t.Errorf("%s: its own CA again: %v %v", form, got.Lost(), err)
		}
	}
}

// A CA file that changes while the setting is read: the password is never handed on with another CA,
// nor sent with one, whoever puts the question.
func TestBindWhileCAChanges(t *testing.T) {
	ldapOn(t, true)
	masterkeytest.New(t, 1, "sealed")
	dir := t.TempDir()
	users, _ := auth.OpenStore(filepath.Join(dir, "users.json"))
	ch := &Checker{Users: users, Path: filepath.Join(dir, File)}
	one, two := newPKI(t).caPEM, newPKI(t).caPEM
	c := Config{Mode: "ldap", Servers: []string{"a:636"}, TimeoutS: 3, LDAP: ldapFor(KindAD)}
	if err := ch.ChangeCA(users, c, one); err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan bool), make(chan bool)
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			next := filepath.Join(dir, "next")
			os.WriteFile(next, [][]byte{two, one}[i%2], 0o600)
			os.Rename(next, filepath.Join(dir, CAFile))
		}
	}()
	pair := func(how string, c Config, ca []byte) bool {
		if c.LDAP != nil && c.LDAP.Password != "" && c.LDAP.CA != CASum(ca) {
			t.Errorf("%s: the password with another CA", how)
			return false
		}
		return true
	}
	with := 0
	for i := 0; i < 3000; i++ {
		got, ca, err := ch.LDAPSetting()
		if err != nil {
			t.Fatal(err)
		}
		if got.LDAP.Password != "" {
			with++
		}
		loaded, _ := Load(ch.Path)
		if !pair("LDAPSetting", got, ca) || !pair("Load", loaded, loaded.ca) {
			break
		}
	}
	close(stop)
	<-done
	if with == 0 {
		t.Error("the password was never there: nothing was tried")
	}
	os.WriteFile(filepath.Join(dir, CAFile), one, 0o600)
	got, _, err := ch.LDAPSetting()
	if err != nil {
		t.Fatal(err)
	}
	for _, ca := range [][]byte{one, two} {
		_, login := got.ldapLogin("bob", "p", true, true, ca)
		_, round := got.ldapRound([]string{"bob"}, func(string) bool { return false }, false, ca)
		_, tls := got.ldapRound(nil, nil, true, ca)
		if good := string(ca) == string(one); (login == nil) != good || (round == nil) != good || tls != nil {
			t.Errorf("its own CA %v: login %v, round %v, TLS alone %v", good, login, round, tls)
		}
	}
}

// "They are really gone" means those who were shown, and nobody who came since.
func TestReallyGoneThoseShown(t *testing.T) {
	u := newUnit(t, "ann", "bob", "eve", "dan")
	u.pass(3 * time.Minute)
	for _, p := range u.who {
		u.word[p.Name] = wordNotFound
	}
	u.pass(16 * time.Minute)
	if got := strings.Join(u.ReallyGone([]string{"ann", "eve", "nobody"}), " "); got != "ann eve" {
		t.Errorf("gone: %s", got)
	}
	is(t, "the others stay", u.published(), "bob dan")
}

// A server's words are one line, read from left to right.
func TestCleanWords(t *testing.T) {
	if got := clean("a\u0085b\u202ec\u2028d\x07e\u00e9 \u65e5"); got != "a b c d e\u00e9 \u65e5" {
		t.Errorf("%q", got)
	}
}

// "No SSH key seen" is said of him who got in: whoever is shut out or unknown was not asked about keys.
func TestLDAPTestSaysNoKeyOnlyWhenItLooked(t *testing.T) {
	u := newUnit(t, "ann", "dan")
	u.word["dan"] = "disabled"
	for _, c := range []struct {
		name string
		keys []string
		want bool
	}{{"ann", nil, true}, {"ann", []string{keyOf(1)}, false}, {"dan", []string{keyOf(2)}, false}} {
		u.keys[c.name] = c.keys
		got, err := u.Test(context.Background(), forCA(u.cfg, []byte("ca")), []byte("ca"), c.name, "right", true)
		if err != nil {
			t.Fatal(err)
		}
		if said := strings.Contains(fmt.Sprint(got.Steps), "no SSH key seen in the field"); said != c.want || !got.Reached {
			t.Errorf("%s with %d keys: %+v", c.name, len(c.keys), got)
		}
	}
}
