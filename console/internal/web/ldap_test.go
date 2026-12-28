// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/auth"
)

// ldapFixture is a unit with LDAP in its image and a directory that is asked by answers of the test's.
type ldapFixture struct {
	*fixture
	ca    string
	asked [][]byte // the questions
	say   []byte
}

// ldapSays is the program's answer to a login (aaa's ldapwire.go): kind, then fields with their length.
func ldapSays(kind byte, f ...string) []byte {
	b := []byte{kind}
	for _, s := range f {
		b = append(binary.BigEndian.AppendUint16(b, uint16(len(s))), s...)
	}
	return b
}

func ldapSetup(t *testing.T) *ldapFixture {
	f := &ldapFixture{fixture: setup(t)}
	f.login(t)
	f.ca = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.ts.Certificate().Raw}))
	f.say = ldapSays('Y', "a:636", "", "120", "1", "a:636", "ok", "", "ok", "cn=admin,dc=a", "0", "1", "a comment only", "1", "+", "admin: found once")
	f.directory(t, func(_ context.Context, round bool, q []byte) ([]byte, error) {
		f.asked = append(f.asked, q)
		return f.say, nil
	})
	return f
}

// directory gives the unit LDAP, whose helper is ask.
func (f *fixture) directory(t *testing.T, ask func(context.Context, bool, []byte) ([]byte, error)) {
	was := aaa.LDAPOn
	t.Cleanup(func() { aaa.LDAPOn = was })
	aaa.LDAPOn = true
	ch := &aaa.Checker{Users: f.srv.Users, Path: filepath.Join(f.srv.NetDir, aaa.File)}
	start := time.Now()
	run := func() time.Duration { return time.Since(start) }
	kept, err := aaa.OpenKept(filepath.Join(f.srv.NetDir, aaa.KeptFile), aaa.KeptLimits{}, time.Now, run)
	if err != nil {
		t.Fatal(err)
	}
	ch.LDAP = &aaa.LDAP{Kept: kept, Config: ch.LDAPSetting, People: ch.LDAPPeople, Now: time.Now, Run: run, Chance: func() float64 { return 0 }, Ask: ask,
		Room: func() bool { return true }, Note: func(string) {}, Alert: func(string, string) {}, Publish: func([]aaa.PersonKeys) error { return nil }}
	f.srv.Checker = ch
}

// body is a setting as the page sends it, with changes by field; nil takes one away. A name with a
// point is the directory's.
func (f *ldapFixture) body(change map[string]any) map[string]any {
	l := map[string]any{"kind": "openldap", "encryption": "ldaps", "account": "cn=s", "password": "the search password", "base": "dc=a", "filter": "(uid={user})",
		"group": "", "keys": true, "key_field": "sshPublicKey", "keep_hours": 24}
	b := map[string]any{"mode": "ldap", "servers": []string{"a:636"}, "timeout_s": 3, "ca": f.ca, "own": map[string]any{"name": ""}, "ldap": l}
	for k, v := range change {
		to := b
		if n, ok := strings.CutPrefix(k, "ldap."); ok {
			k, to = n, l
		}
		if to[k] = v; v == nil {
			delete(to, k)
		}
	}
	return b
}

func (f *ldapFixture) do(t *testing.T, method, path string, body any) (int, string) {
	t.Helper()
	b, _ := json.Marshal(body)
	resp, text := f.send(t, method, path, string(b))
	return resp.StatusCode, text
}

func (f *ldapFixture) test(t *testing.T, user string, config map[string]any) (int, string) {
	t.Helper()
	f.srv.Limiter = auth.NewLimiter()
	return f.do(t, "POST", "/api/aaa/test", map[string]any{"user": user, "password": "pw", "config": config})
}

func (f *ldapFixture) saved(t *testing.T) aaa.Config {
	t.Helper()
	c, err := aaa.Load(f.srv.Checker.Path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Saving needs a test of these very values that went well, for an administrator and not long ago, or
// the word that it is saved all the same. What does not decide about logins needs none.
func TestLDAPSavingNeedsATest(t *testing.T) {
	f := ldapSetup(t)
	f.srv.Users.Create("bob", "bob's password", "user", nil, nil, false)
	untested := func(what string, b map[string]any) {
		t.Helper()
		if code, text := f.do(t, "PUT", "/api/aaa", b); code != http.StatusConflict || !strings.Contains(text, `"untested":true`) {
			t.Fatalf("%s: %d %s", what, code, text)
		}
	}
	save := func(what string, b map[string]any) string {
		t.Helper()
		code, text := f.do(t, "PUT", "/api/aaa", b)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %s", what, code, text)
		}
		return text
	}
	untested("no test", f.body(nil))
	if f.saved(t).Mode != "off" || f.srv.savedCA() != nil {
		t.Fatal("something was written")
	}
	if _, text := f.test(t, "bob", f.body(nil)); !strings.Contains(text, `"ok":true`) || !strings.Contains(text, `"counts":false`) {
		t.Fatalf("bob: %s", text)
	}
	untested("a user's test", f.body(nil))
	yes := f.say
	f.say = ldapSays('N', "a:636", "wrong", "0", "1", "a:636", "ok", "", "password", "cn=admin", "0", "0", "0")
	f.test(t, "admin", f.body(nil))
	untested("a test that was refused", f.body(nil))
	f.say = yes
	code, text := f.test(t, "admin", f.body(nil))
	if code != http.StatusOK || !strings.Contains(text, `{"mark":"+","text":"admin: found once"}`) || !strings.Contains(text, "a comment only") || !strings.Contains(text, `"counts":true`) {
		t.Fatalf("test: %d %s", code, text)
	}
	if f.saved(t).Mode != "off" || f.srv.savedCA() != nil {
		t.Fatal("a test wrote something")
	}
	for what, change := range map[string]map[string]any{"another filter": {"ldap.filter": "(cn={user})"}, "another base": {"ldap.base": "dc=b"},
		"another server": {"servers": []string{"b:636"}}, "a group": {"ldap.group": "cn=g"}, "another password": {"ldap.password": "other"}, "another CA": {"ca": f.ca + f.ca}} {
		untested(what, f.body(change))
	}
	was := ldapTestHolds
	ldapTestHolds = 0
	untested("too long ago", f.body(nil))
	ldapTestHolds = was
	if text := save("tested", f.body(nil)); strings.Contains(text, "warning") || strings.Contains(text, "the search password") {
		t.Fatalf("saved: %s", text)
	}
	c := f.saved(t)
	if c.Mode != "ldap" || c.LDAP.Password != "the search password" || !bytes.Equal(f.srv.savedCA(), []byte(f.ca)) {
		t.Fatalf("saved: %+v", c)
	}
	f.srv.tested.set("", "")
	save("the keys' hours alone", f.body(map[string]any{"ldap.keep_hours": 48, "ldap.password": nil, "ca": nil, "timeout_s": 5}))
	if text := save("all the same", f.body(map[string]any{"ldap.base": "dc=b", "untested": true})); !strings.Contains(text, "your own password was not tested") {
		t.Fatalf("no warning: %s", text)
	}
	if _, log := f.get(t, "/api/audit"); strings.Count(log, "saved without a test that went well") != 1 || strings.Contains(log, "the search password") {
		t.Fatalf("record: %.900s", log)
	}
	save("off", map[string]any{"mode": "off"})
}

// The search account's password goes to nobody but whom it was entered for.
func TestLDAPPasswordStaysWithItsServers(t *testing.T) {
	f := ldapSetup(t)
	if code, text := f.do(t, "PUT", "/api/aaa", f.body(map[string]any{"untested": true})); code != http.StatusOK {
		t.Fatal(text)
	}
	for what, change := range map[string]map[string]any{"server": {"servers": []string{"evil:636"}}, "name": {"server_name": "evil"}, "account": {"ldap.account": "cn=other"},
		"encryption": {"ldap.encryption": "starttls"}, "CA": {"ca": f.ca + f.ca}} {
		change["ldap.password"], change["untested"] = nil, true
		b := f.body(change)
		f.asked = nil
		if code, text := f.do(t, "PUT", "/api/aaa", b); code != http.StatusBadRequest || !strings.Contains(text, "password again") {
			t.Errorf("another %s, saved: %d %s", what, code, text)
		}
		if code, text := f.test(t, "admin", b); code != http.StatusBadRequest || !strings.Contains(text, "password again") || len(f.asked) != 0 {
			t.Errorf("another %s, tested: %d %s", what, code, text)
		}
	}
	if resp, text := f.send(t, "PUT", "/api/aaa/ca", `{"ca":"x"}`); resp.StatusCode != http.StatusConflict {
		t.Errorf("the CA alone: %s", text)
	}
	if _, text := f.get(t, "/api/aaa"); strings.Contains(text, "the search password") || !strings.Contains(text, `"password_set":true`) {
		t.Error(text)
	}
	f.asked = nil
	if code, text := f.test(t, "admin", f.body(map[string]any{"ldap.password": nil, "ca": nil})); code != http.StatusOK || len(f.asked) != 1 || !bytes.Contains(f.asked[0], []byte("the search password")) {
		t.Errorf("the same servers: %d %s", code, text)
	}
}

// The administrator who always has the unit's own password: asked for when LDAP is switched on, kept by
// a request that does not speak of him.
func TestLDAPAsksForTheChosenOne(t *testing.T) {
	f := ldapSetup(t)
	f.srv.Users.Create("eve", "eve's password", "admin", nil, nil, false)
	f.srv.Users.Create("bob", "bob's password", "user", nil, nil, false)
	put := func(change map[string]any, want int, own string) {
		t.Helper()
		if _, ok := change["mode"]; !ok {
			change["untested"] = true
		}
		b := f.body(change)
		if b["mode"] != "ldap" {
			delete(b, "ldap")
			delete(b, "ca")
			b["secret"] = "s"
		}
		if code, text := f.do(t, "PUT", "/api/aaa", b); code != want {
			t.Fatalf("%v: %d %s", change, code, text)
		}
		got := ""
		if c := f.saved(t); c.Own != nil {
			if u, _ := f.srv.Users.Stored(c.Own.Name); u.UID == c.Own.UID {
				got = c.Own.Name
			}
		}
		if got != own {
			t.Fatalf("%v: chosen %q, want %q", change, got, own)
		}
	}
	name := func(n string) map[string]any { return map[string]any{"name": n} }
	put(map[string]any{"own": nil}, http.StatusBadRequest, "")
	put(map[string]any{"own": name("bob")}, http.StatusBadRequest, "")
	put(map[string]any{"own": name("nobody-here")}, http.StatusBadRequest, "")
	put(map[string]any{"own": map[string]any{"name": "eve", "uid": 1}}, http.StatusOK, "eve")
	put(map[string]any{"own": nil}, http.StatusOK, "eve")
	put(map[string]any{"mode": "radius", "own": nil}, http.StatusOK, "eve")
	if _, text := f.get(t, "/api/aaa"); !strings.Contains(text, `"own":"eve"`) {
		t.Error(text)
	}
	put(map[string]any{"mode": "radius", "own": name("")}, http.StatusOK, "")
}

// The state, and what can be asked for; nothing of it on a unit without LDAP.
func TestLDAPStateAPI(t *testing.T) {
	f := ldapSetup(t)
	f.srv.Users.Create("bob", "bob's password", "user", nil, nil, false)
	offers := func() string { return " " + strings.Join(f.srv.offers(), " ") + " " }
	if !strings.Contains(offers(), " ldap ") {
		t.Error("not offered:", offers())
	}
	if _, text := f.get(t, "/api/aaa/ldap"); !strings.Contains(text, `"on":false`) || !strings.Contains(text, `"people":[]`) {
		t.Error(text)
	}
	f.do(t, "PUT", "/api/aaa", f.body(map[string]any{"untested": true}))
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
	f.say = ldapSays('Y', "a:636", "", "0", "1", "a:636", "ok", "", "ok", "cn=bob", "1", key, "1", "not a key", "0")
	if _, ok, how := f.srv.Checker.Login(t.Context(), "bob", "x", ""); !ok {
		t.Fatal(how)
	}
	_, text := f.get(t, "/api/aaa/ldap")
	if !strings.Contains(text, `{"name":"bob","keys":["ssh-ed25519 SHA256:`) || !strings.Contains(text, `"refused":1`) || strings.Contains(text, "AAAA") {
		t.Error(text)
	}
	if code, text := f.do(t, "POST", "/api/aaa/ldap", map[string]any{"do": "forget", "user": "bob"}); code != http.StatusOK || !strings.Contains(text, `{"name":"bob","keys":[]`) {
		t.Error("forget:", code, text)
	}
	if code, _ := f.do(t, "POST", "/api/aaa/ldap", map[string]any{"do": "forget", "user": "nobody-here"}); code != http.StatusConflict {
		t.Error("forget a stranger:", code)
	}
	if code, text := f.do(t, "POST", "/api/aaa/ldap", map[string]any{"do": "fetch"}); code != http.StatusOK || !strings.Contains(text, `"fetching":true`) {
		t.Error("fetch:", code, text)
	}
	if code, _ := f.do(t, "POST", "/api/aaa/ldap", map[string]any{"do": "gone", "names": []string{"bob"}}); code != http.StatusOK {
		t.Error("gone:", code)
	}
	if code, _ := f.do(t, "POST", "/api/aaa/ldap", map[string]any{"do": "gone"}); code != http.StatusBadRequest {
		t.Error("gone, and not who:", code)
	}
	if code, _ := f.do(t, "POST", "/api/aaa/ldap", map[string]any{"do": "x"}); code != http.StatusBadRequest {
		t.Error("x:", code)
	}
	aaa.LDAPOn = false
	if strings.Contains(offers(), " ldap ") {
		t.Error("offered without LDAP in the image")
	}
	if resp, _ := f.get(t, "/api/aaa/ldap"); resp.StatusCode != http.StatusNotFound {
		t.Error("the state without LDAP:", resp.StatusCode)
	}
	os.Remove(f.srv.Checker.Path)
	if _, text := f.get(t, "/api/aaa"); strings.Contains(text, "own") || strings.Contains(text, "ldap") {
		t.Error("spoken of without LDAP:", text)
	}
}

// A test's password counts as a login's try, so that the page is no way around the limit.
func TestLDAPTestIsLimited(t *testing.T) {
	f := ldapSetup(t)
	f.say = ldapSays('N', "a:636", "wrong", "0", "1", "a:636", "ok", "", "password", "cn=admin", "0", "0", "0")
	for i := range 50 {
		if code, _ := f.do(t, "POST", "/api/aaa/test", map[string]any{"user": "admin", "password": strconv.Itoa(i), "config": f.body(nil)}); code == http.StatusTooManyRequests {
			return
		}
	}
	t.Error("50 passwords were tried")
}

// The page's ready-made settings are the service's.
func TestLDAPPresetsOfThePage(t *testing.T) {
	js, err := os.ReadFile("../webterm/term/logic.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{aaa.KindAD, aaa.KindIPA, aaa.KindOpenLDAP} {
		p := aaa.LDAPPreset(k)
		if want := k + `: { filter: "` + p.Filter + `", key_field: "` + p.KeyField + `"`; !strings.Contains(string(js), want) {
			t.Error("not in logic.js:", want)
		}
	}
}

// The record names the way to the directory, what is taken from there, and the one administrator whom
// no server is asked about; never the search account's password.
func TestLDAPSettingIsRecorded(t *testing.T) {
	f := ldapSetup(t)
	set := func(change map[string]any) {
		t.Helper()
		change["untested"], change["servers"] = true, []string{"ldap.example.org:636"}
		if code, text := f.do(t, "PUT", "/api/aaa", f.body(change)); code != http.StatusOK {
			t.Fatal(code, text)
		}
	}
	set(map[string]any{"own": map[string]any{"name": "admin"}})
	_, audit := f.get(t, "/api/audit")
	if !strings.Contains(audit, "outside password check: LDAP (ldaps) ldap.example.org:636; the users' SSH keys too, kept for 24 hours without a server; admin always with the unit's own password; the servers' CA ") {
		t.Errorf("audit: %.600s", audit)
	}
	set(map[string]any{"ldap.keys": false, "ca": nil})
	if _, audit = f.get(t, "/api/audit"); strings.Contains(audit, "the search password") || strings.Count(audit, "SSH keys too") != 1 || strings.Count(audit, "always with") != 1 || strings.Count(audit, "servers' CA") != 1 {
		t.Errorf("audit: %.900s", audit)
	}
}

// Only the directory in force proves a password: a test against another, which may be the tester's
// own, does not clear the count of wrong ones.
func TestLDAPTestClearsNoLimit(t *testing.T) {
	f := ldapSetup(t)
	f.srv.Users.Create("eve", "eve's password", "user", nil, nil, false)
	if code, text := f.do(t, "PUT", "/api/aaa", f.body(map[string]any{"untested": true})); code != http.StatusOK {
		t.Fatal(text)
	}
	yes, no := f.say, ldapSays('N', "a:636", "wrong", "0", "1", "a:636", "ok", "", "password", "cn=eve", "0", "0", "0")
	tries := func(config map[string]any) int {
		f.srv.Limiter = auth.NewLimiter()
		for i := range 40 {
			f.say = no
			if code, _ := f.do(t, "POST", "/api/aaa/test", map[string]any{"user": "eve", "password": strconv.Itoa(i)}); code == http.StatusTooManyRequests {
				return i
			}
			f.say = yes
			f.do(t, "POST", "/api/aaa/test", map[string]any{"user": "eve", "password": "right", "config": config})
		}
		return 40
	}
	if n := tries(f.body(map[string]any{"servers": []string{"mine:636"}})); n > 10 {
		t.Errorf("%d wrong passwords, with a server of the tester's between them", n)
	}
	if n := tries(f.body(nil)); n != 40 {
		t.Errorf("held off after %d, though the directory in force took the right one each time", n)
	}
}

// A directory that could not be asked is no wrong password: the unit is busy, and says the same of a name
// that it does not have.
func TestLoginWhileTheDirectoryCannotBeAsked(t *testing.T) {
	f := ldapSetup(t)
	if code, text := f.do(t, "PUT", "/api/aaa", f.body(map[string]any{"untested": true})); code != http.StatusOK {
		t.Fatal(code, text)
	}
	if err := f.srv.Users.Create("bob", "bob's password", auth.RoleUser, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	asked := 0
	ch := f.srv.Checker
	ch.LDAP.Ask = func(context.Context, bool, []byte) ([]byte, error) {
		asked++
		return nil, errors.New("the program is gone")
	}
	try := func(name, password string) (int, string) {
		t.Helper()
		f.srv.Limiter = auth.NewLimiter()
		resp, text := f.post(t, "/login", url.Values{"name": {name}, "password": {password}}, f.ts.URL)
		return resp.StatusCode, text
	}
	code, known := try("bob", "bob's password")
	if code != http.StatusTooManyRequests || !strings.Contains(known, "The unit is busy. Try again in a moment.") {
		t.Errorf("bob: %d", code)
	}
	code, unknown := try("nobody-here", "bob's password")
	if code != http.StatusTooManyRequests || unknown != known {
		t.Errorf("somebody unknown: %d, the same page: %v", code, unknown == known)
	}
	if asked != 2 {
		t.Errorf("asked %d times", asked)
	}
	ch.LDAP.Ask = func(context.Context, bool, []byte) ([]byte, error) {
		return ldapSays('N', "a:636", "", "120", "1", "a:636", "ok", "", "password", "cn=bob,dc=a", "0", "0", "0"), nil
	}
	if code, text := try("bob", "x"); code != http.StatusUnauthorized || !strings.Contains(text, "Wrong user name or password.") {
		t.Errorf("a wrong password: %d", code)
	}
}
