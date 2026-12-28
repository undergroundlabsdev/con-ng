// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/masterkey/masterkeytest"
)

const ownPW, bindPW = "own password 1", "reader's own"

// service is a checker over real files, with the false directory and clock of unit.
type service struct {
	*unit
	ch    *Checker
	dir   string
	users *auth.Store
	log   []string
}

func newService(t *testing.T, names ...string) *service {
	t.Helper()
	ldapOn(t, true)
	s := &service{unit: newUnit(t, names...), dir: t.TempDir()}
	s.users = people(t, s.dir, names...)
	s.ch = &Checker{Users: s.users, Path: filepath.Join(s.dir, File), Log: func(l string) { s.log = append(s.log, l) },
		ask: func(context.Context, Config, string, string, string) Result {
			t.Error("asked as RADIUS is")
			return Result{Cut: true}
		}}
	s.LDAP.Config, s.LDAP.People, s.LDAP.Publish = s.ch.LDAPSetting, s.ch.LDAPPeople, func(k []PersonKeys) error {
		s.out, s.outN = k, s.outN+1
		return WriteLDAPKeys(s.keysFile(), k)
	}
	s.ch.LDAP = s.LDAP
	if err := os.WriteFile(filepath.Join(s.dir, CAFile), newPKI(t).caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *service) keysFile() string { return filepath.Join(s.dir, LDAPKeysFile) }

func (s *service) setting() Config {
	l := *ldapFor(KindAD)
	l.Password, l.Keys, l.KeepHours = bindPW, true, 24
	return Config{Mode: "ldap", Servers: []string{"a:636"}, LDAP: &l}
}

func (s *service) save(c Config) {
	s.t.Helper()
	if err := s.ch.Change(s.users, c); err != nil {
		s.t.Fatal(err)
	}
}

func (s *service) login(name, pw string, want bool, how string) {
	s.t.Helper()
	if _, ok, got := s.ch.Login(context.Background(), name, pw, ""); ok != want || !strings.Contains(got, how) {
		s.t.Errorf("%s with %q: %v, %s; want %v, %s", name, pw, ok, got, want, how)
	}
}

func TestLDAPCheckerLogin(t *testing.T) {
	s := newService(t, "ann", "bob", "eve", "new")
	s.save(s.setting())
	s.word["new"] = wordNotFound
	s.pass(3 * time.Minute)
	s.login("ann", "right", true, "LDAP server a:636")
	if u, _, _ := s.ch.Login(context.Background(), "ann", "right", ""); !u.Outside {
		t.Error("not marked as decided outside")
	}
	s.login("ann", ownPW, false, "the password was refused")
	s.login("new", ownPW, false, "not found in the directory")
	s.forget()
	s.login("joe", "right", false, "no such user")
	if len(s.asks) != 1 || s.asks[0].known {
		t.Errorf("a stranger's name: %+v", s.asks)
	}
	s.forget()
	s.login("recovery", "right", false, "no such user")
	if len(s.asks) != 0 {
		t.Error("the recovery account was asked about")
	}

	// the unit's own shortage is no silence
	s.raw = func(asked) ([]byte, error) { return nil, syscall.EMFILE }
	s.login("ann", ownPW, false, "refused: the LDAP servers could not be asked")
	s.raw = nil

	// silence: the own password, but not for who was last seen shut out; who was never seen is not
	s.word["eve"] = stateDisabled
	s.pass(16 * time.Minute)
	s.down["a:636"] = "silent"
	s.login("ann", ownPW, true, "the unit's own password (no LDAP server answered)")
	s.login("ann", "right", false, "the unit's own password")
	s.login("eve", ownPW, false, "the account is disabled")
	s.login("new", ownPW, true, "the unit's own password")

	// without the background's part nobody gets in by silence
	s.ch.LDAP, s.ch.ask = nil, nil
	s.login("ann", ownPW, false, "could not be asked")
}

func TestLDAPCheckerOwn(t *testing.T) {
	s := newService(t, "ann", "bob")
	s.save(s.setting())
	s.pass(3 * time.Minute)
	is(t, "keys", s.published(), "ann bob")
	c := s.setting()
	c.Own = &Own{"ann", uidOf(t, s.users, "ann")}
	s.save(c)
	s.pass(time.Second)
	is(t, "keys once she is chosen", s.published(), "bob")
	s.forget()
	s.login("ann", ownPW, true, "always, by the setting")
	s.login("ann", "right", false, "always, by the setting")
	s.pass(time.Hour)
	for _, a := range s.asks {
		if a.user == "ann" || slices.Contains(a.names, "ann") {
			t.Fatalf("asked about her: %+v", a)
		}
	}
	// a file that has a key for her all the same
	id := LocalID(uidOf(t, s.users, "ann"))
	if err := WriteLDAPKeys(s.keysFile(), []PersonKeys{{Name: "ann", ID: id, Keys: []string{keyOf(1)}}}); err != nil {
		t.Fatal(err)
	}
	if us, err := WithLDAPKeys(s.users.AccountUsers(), s.users, s.dir, s.keysFile()); err != nil || len(us[0].Keys) != 0 {
		t.Errorf("%+v %v", us, err)
	}
}

func TestWithLDAPKeys(t *testing.T) {
	s := newService(t, "ann", "bob", "eve")
	if err := s.users.SetKeys("ann", []string{keyOf(1) + " ann at home", keyOf(7)}); err != nil {
		t.Fatal(err)
	}
	s.keys["ann"] = []string{keyOf(1), keyOf(2)}
	s.save(s.setting())
	s.pass(3 * time.Minute)
	keys := func(want string) {
		t.Helper()
		us, err := WithLDAPKeys(s.users.AccountUsers(), s.users, s.dir, s.keysFile())
		var got []string
		for _, u := range us {
			got = append(got, u.Name)
			for _, k := range u.Keys {
				for i := range 10 {
					if strings.HasPrefix(k, keyOf(i)) {
						got = append(got, string(rune('0'+i)))
					}
				}
			}
		}
		if err != nil {
			got = append(got, "error")
		}
		is(t, "keys", strings.Join(got, " "), want)
	}
	keys("ann 1 7 2 bob 2 eve 3")
	if u, _ := s.users.Stored("ann"); len(u.Keys) != 2 {
		t.Error("the users themselves were changed")
	}
	good, _ := os.ReadFile(s.keysFile())

	// made again: another uid
	s.users.Delete("bob")
	s.users.Create("bob", ownPW, auth.RoleUser, nil, nil, false)
	keys("ann 1 7 2 bob eve 3")

	for what, make := range map[string]func(p string) error{
		"damaged": func(p string) error { return os.WriteFile(p, good[:len(good)/2], 0o600) },
		"options": func(p string) error {
			return os.WriteFile(p, bytes.Replace(good, []byte("ssh-ed25519"), []byte(`command=\"x\" ssh-ed25519`), 1), 0o600)
		},
		"a comment": func(p string) error {
			return os.WriteFile(p, bytes.Replace(good, []byte(`"]`), []byte(` hello"]`), 1), 0o600)
		},
		"a link": func(p string) error {
			os.WriteFile(p+".x", good, 0o600)
			return os.Symlink(p+".x", p)
		},
		"a pipe":    func(p string) error { return syscall.Mkfifo(p, 0o600) },
		"too large": func(p string) error { return os.WriteFile(p, append(good, make([]byte, ldapKeysMax)...), 0o600) },
	} {
		os.Remove(s.keysFile())
		if err := make(s.keysFile()); err != nil {
			t.Fatal(err)
		}
		t.Log(what)
		keys("ann 1 7 bob eve error")
	}
	os.Remove(s.keysFile())
	keys("ann 1 7 bob eve")
	os.WriteFile(s.keysFile(), good, 0o600)

	c := s.setting()
	c.LDAP.Keys = false
	s.save(c)
	keys("ann 1 7 bob eve")
	s.save(Config{Mode: "off"})
	keys("ann 1 7 bob eve")
	s.save(s.setting())
	ldapOn(t, false)
	keys("ann 1 7 bob eve")
}

// TestLDAPKeysStay: a setting that cannot be used takes nobody's keys when the accounts are written, as the
// service holds them too; the error is said.
func TestLDAPKeysStay(t *testing.T) {
	for what, spoil := range map[string]func(path string){
		"damaged":    func(p string) { os.WriteFile(p, []byte("{"), 0o600) },
		"unreadable": func(p string) { os.Rename(p, p+".x"); os.Symlink(p+".x", p) },
	} {
		s := newService(t, "ann", "bob")
		s.save(s.setting())
		s.pass(3 * time.Minute)
		spoil(s.ch.Path)
		s.pass(time.Hour)
		us, err := WithLDAPKeys(s.users.AccountUsers(), s.users, s.dir, s.keysFile())
		n := 0
		for _, u := range us {
			n += len(u.Keys)
		}
		if n != 2 || err == nil || strings.Contains(err.Error(), "none could be read") {
			t.Errorf("%s: %d keys, %v", what, n, err)
		}
	}
}

// restart is the service begun anew over what is there.
func (s *service) restart() {
	s.start(filepath.Join(s.dir, KeptFile), func() float64 { return 0 })
	s.LDAP.Config, s.LDAP.People = s.ch.LDAPSetting, s.ch.LDAPPeople
	s.ch.LDAP, s.ch.last = s.LDAP, nil
}

// TestLDAPUnitsKeyUnsure: while the chip with the unit's key cannot be read, nobody knows whether the
// search account's password is lost. At a start no password is taken, but the chosen administrator's;
// a running service goes on with the one it read. One that is lost is another matter.
func TestLDAPUnitsKeyUnsure(t *testing.T) {
	const choice = "always, by the setting"
	begin := func() (*masterkeytest.Unit, *service) {
		u := masterkeytest.New(t, 1, "sealed")
		s := newService(t, "ann", "bob")
		c := s.setting()
		c.Own = &Own{"ann", uidOf(t, s.users, "ann")}
		s.save(c)
		s.pass(3 * time.Minute)
		return u, s
	}
	for what, spoil := range map[string]func(*masterkeytest.Unit){
		"the chip":     func(u *masterkeytest.Unit) { u.NoKey(masterkey.Unusable) },
		"the key file": func(u *masterkeytest.Unit) { u.Unreadable(true) },
	} {
		t.Log(what)
		u, s := begin()
		spoil(u)
		s.login("bob", "right", true, "LDAP server")
		s.login("bob", ownPW, false, "refused")
		s.login("ann", ownPW, true, choice)
		s.restart()
		s.login("bob", "right", false, "cannot be read")
		s.login("bob", ownPW, false, "cannot be read")
		s.login("ann", "wrong", false, choice)
		s.login("ann", ownPW, true, choice)
	}
	u, s := begin()
	u.NoKey(masterkey.Lost)
	s.login("bob", "right", true, "LDAP server")
	s.restart()
	s.login("bob", ownPW, true, "the unit's own password")
}

// TestChosenWithoutTheSecret: the chosen administrator, with RADIUS and its secret not to be read.
func TestChosenWithoutTheSecret(t *testing.T) {
	ldapOn(t, true)
	u := masterkeytest.New(t, 1, "sealed")
	dir := t.TempDir()
	users := people(t, dir, "ann", "bob")
	c := classic()
	c.Own = &Own{"ann", uidOf(t, users, "ann")}
	ch := &Checker{Users: users, Path: filepath.Join(dir, File)}
	if err := Save(ch.Path, c); err != nil {
		t.Fatal(err)
	}
	u.Unreadable(true)
	if _, ok, how := ch.Login(t.Context(), "ann", ownPW, ""); !ok {
		t.Error("ann:", how)
	}
	if _, ok, how := ch.Login(t.Context(), "bob", ownPW, ""); ok {
		t.Error("bob:", how)
	}
}

// TestLDAPKeysEmptied: the file has nobody as soon as the setting does not give him keys.
func TestLDAPKeysEmptied(t *testing.T) {
	for what, change := range map[string]func(*Config){
		"off":          func(c *Config) { *c = Config{Mode: "off"} },
		"no keys":      func(c *Config) { c.LDAP.Keys = false },
		"another base": func(c *Config) { c.LDAP.Base = "dc=other" },
	} {
		s := newService(t, "ann", "bob")
		s.save(s.setting())
		s.pass(3 * time.Minute)
		is(t, what, s.published(), "ann bob")
		c := s.setting()
		change(&c)
		s.down["a:636"] = "silent"
		s.save(c)
		s.pass(time.Second)
		is(t, what, s.published(), "")
	}
	// at the start, over what an earlier service left
	s := newService(t, "ann")
	WriteLDAPKeys(s.keysFile(), []PersonKeys{{Name: "ann", ID: LocalID(uidOf(t, s.users, "ann")), Keys: []string{keyOf(1)}}})
	os.WriteFile(s.ch.Path, []byte("{"), 0o600)
	s.pass(time.Second)
	if k, err := ReadLDAPKeys(s.keysFile()); err != nil || len(k.by) != 0 {
		t.Errorf("a damaged setting: %+v %v", k, err)
	}
	s.login("ann", ownPW, true, "the unit's own password")
	said := map[string]string{}
	s.ch.Look(func(n, x string) { said[n] = x })
	if said[alertSetting] == "" {
		t.Error("no alert about the setting")
	}
}

// TestLDAPSettingHolds: a setting damaged while the service runs is the last one read, for the logins
// and for the keys alike.
func TestLDAPSettingHolds(t *testing.T) {
	s := newService(t, "ann")
	s.save(s.setting())
	s.pass(3 * time.Minute)
	for _, spoil := range []func(){
		func() { os.WriteFile(s.ch.Path, []byte("{"), 0o600) },
		func() { s.save(s.setting()); os.Remove(filepath.Join(s.dir, CAFile)) },
	} {
		spoil()
		s.pass(time.Hour)
		is(t, "keys", s.published(), "ann")
		s.login("ann", "right", true, "LDAP server")
		s.login("ann", ownPW, false, "LDAP server")
		said := map[string]string{}
		s.ch.said = nil
		s.ch.Look(func(n, x string) { said[n] = x })
		if said[alertSetting] == "" {
			t.Error("no alert about the setting")
		}
	}
	if err := s.ch.Change(s.users, s.setting()); err == nil {
		t.Error("saved without a CA")
	}
}

// TestSealedBind: the search account's password in the form wanted, and bound to where it is sent.
func TestSealedBind(t *testing.T) {
	ldapOn(t, true)
	u := masterkeytest.New(t, 1, "clear")
	s := newService(t, "ann", "eve")
	p := s.ch.Path
	if err := Save(p, s.setting()); err != nil {
		t.Fatal(err)
	}
	clear := contents(t, p)
	for range 2 {
		u.Form("sealed")
		if err := Reform(s.dir); err != nil {
			t.Fatal(err)
		}
		masterkeytest.Nowhere(t, s.dir, bindPW)
		once := contents(t, p)
		if Reform(s.dir); !bytes.Equal(once, contents(t, p)) {
			t.Error("sealed again")
		}
		if c, err := Load(p); err != nil || c.LDAP.Password != bindPW || c.LDAP.PasswordSealed != "" {
			t.Fatalf("%+v %v", c.LDAP, err)
		}
		u.Form("clear")
		if err := Reform(s.dir); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(contents(t, p), clear) {
			t.Fatal("not as it was")
		}
	}
	u.Form("sealed")
	c := s.setting()
	c.ServerName = "ldap.example.com"
	if err := Save(p, c); err != nil {
		t.Fatal(err)
	}
	if c.LDAP.Password != bindPW {
		t.Error("the caller's setting was changed")
	}
	was := contents(t, p)
	for from, to := range map[string]string{"a:636": "b:636", "ldap.example.com": "x.example.com", "cn=reader": "cn=other", `"ldaps"`: `"starttls"`} {
		os.WriteFile(p, bytes.Replace(was, []byte(from), []byte(to), 1), 0o600)
		if c, err := LoadKept(p); err != nil || !IsLost(c.Lost()) || c.LDAP.Password != "" {
			t.Errorf("%s: the password would go elsewhere: %v", from, err)
		}
	}
	// a base is no such place
	os.WriteFile(p, bytes.Replace(was, []byte(`"base": "`), []byte(`"base": "ou=x,`), 1), 0o600)
	if c, err := Load(p); err != nil || c.LDAP.Password != bindPW {
		t.Error(err)
	}
	os.WriteFile(p, was, 0o600)

	// on another unit: nothing is sent, the unit's own passwords count, and it cannot be saved so
	s.pass(3 * time.Minute)
	masterkeytest.New(t, 2, "sealed")
	s.start(filepath.Join(s.dir, KeptFile), func() float64 { return 0 })
	s.LDAP.Config, s.LDAP.People = s.ch.LDAPSetting, s.ch.LDAPPeople
	s.ch.LDAP, s.ch.last = s.LDAP, nil
	s.forget()
	s.login("ann", ownPW, true, "the unit's own password (no LDAP server answered)")
	s.pass(time.Hour)
	for _, a := range s.asks {
		if a.account != "" {
			t.Fatalf("asked with an account: %+v", a)
		}
	}
	kept, err := LoadKept(p)
	if err != nil || kept.Lost() == nil || kept.Mode != "ldap" {
		t.Fatalf("%+v %v", kept, err)
	}
	if l := LostIn(was, contents(t, filepath.Join(s.dir, CAFile)), nil); len(l) != 1 || !strings.Contains(l[0], "search account") {
		t.Error(l)
	}
	next := s.setting()
	next.LDAP.Password = ""
	next.KeepSecret(kept)
	if err := Save(p, next); !IsLost(err) || !bytes.Equal(contents(t, p), was) {
		t.Errorf("saved without its password: %v", err)
	}
	if err := Save(p, s.setting()); err != nil {
		t.Error("not entered again", err)
	}
}

// TestSealedBindUnread: the unit's key cannot be read just now. Nobody knows that the password is
// lost: logins are refused after a start, and the kept keys stay.
func TestSealedBindUnread(t *testing.T) {
	u := masterkeytest.New(t, 1, "sealed")
	s := newService(t, "ann")
	s.save(s.setting())
	s.pass(3 * time.Minute)
	if _, err := os.Stat(filepath.Join(masterkey.Dir, "settings")); err != nil {
		t.Fatal(err)
	}
	u.Unreadable(true)
	s.login("ann", "right", true, "LDAP server") // the last one read holds
	s.ch.last = nil
	s.login("ann", ownPW, false, "cannot be read")
	s.pass(time.Hour)
	is(t, "the kept keys", s.published(), "ann")
	u.Unreadable(false)
	s.login("ann", "right", true, "LDAP server")
}

// TestKeepSecretOfMode: a secret stays with its own kind of server.
func TestKeepSecretOfMode(t *testing.T) {
	r, l := classic(), Config{Mode: "ldap", LDAP: ldapFor(KindAD)}
	a := Config{Mode: "radius"}
	a.KeepSecret(l)
	b := Config{Mode: "ldap", LDAP: &LDAPConfig{}}
	b.KeepSecret(r)
	if a.Secret != "" || b.Secret != "" || b.LDAP.Password != "" {
		t.Errorf("%+v %+v", a, b)
	}
	b.KeepSecret(l)
	if b.LDAP.Password != "secret" {
		t.Error("not kept")
	}
}

// TestLDAPRefusalWithoutThePassword: a refusal of the search account outlasts a start at which its
// password cannot be read. Once it can be, in the same run or the next, it is not sent before its time.
func TestLDAPRefusalWithoutThePassword(t *testing.T) {
	for _, again := range []bool{false, true} {
		u := masterkeytest.New(t, 1, "sealed")
		s := newService(t, "ann", "bob")
		s.save(s.setting())
		s.restart() // (from here on its file is beside the setting)
		s.pass(3 * time.Minute)
		s.down["a:636"] = "refused-wrong"
		s.login("bob", "right", false, "")
		s.pass(time.Minute)
		if s.Kept.refused == nil {
			t.Fatal("no refusal was kept")
		}
		u.Unreadable(true)
		s.restart()
		s.pass(5 * time.Minute)
		u.Unreadable(false)
		if again {
			s.restart()
		}
		s.forget()
		s.pass(time.Hour)
		for _, a := range s.asks {
			if !a.tlsAlone() {
				t.Fatalf("started again %v: the refused password was sent after %v", again, a.at)
			}
		}
		if s.Kept.refused == nil {
			t.Errorf("started again %v: the refusal was forgotten", again)
		}
		s.pass(8 * time.Hour)
		if !slices.ContainsFunc(s.asks, func(a asked) bool { return !a.tlsAlone() }) {
			t.Error("never tried again")
		}
	}
}
