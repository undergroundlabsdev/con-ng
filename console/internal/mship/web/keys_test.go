// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/mship/store"
)

// testKey is an SSH public key as it is kept: another for each n.
func testKey(n byte) string {
	blob := append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), make([]byte, 32)...)
	blob[len(blob)-1] = n
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
}

func (f *fixture) changeLog() string {
	b, err := os.ReadFile(filepath.Join(filepath.Dir(f.state), "db", "changes.log"))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(b)
}

func (l *logs) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// One's own keys: with the password, all in one form; a comment goes neither into the database nor
// into a log.
func TestOwnKeys(t *testing.T) {
	f := newFixture(t)
	l := f.logs()
	id, _ := f.addUser("amy", "amy's password", nil, false)
	b := f.browser("192.0.2.5")
	b.login("amy", "amy's password", "")
	w := b.get("/keys")
	wantStatus(t, w, http.StatusOK)
	if !strings.Contains(w.Body.String(), "You have no key here.") || !strings.Contains(b.get("/").Body.String(), `href="/keys"`) {
		t.Fatal("the page or the link to it")
	}
	send := func(password, keys string) int {
		t.Helper()
		w := b.post("/keys", url.Values{"password": {password}, "keys": {keys}})
		return w.Code
	}
	two := testKey(1) + " amy@secret-host\r\n\r\n  " + testKey(2) + "  \r\n" + testKey(1) + "\n"
	if c := send("wrong", two); c != http.StatusUnauthorized {
		t.Fatalf("a wrong password: %d", c)
	}
	many := ""
	for n := byte(1); n <= 9; n++ {
		many += testKey(n) + "\n"
	}
	for what, keys := range map[string]string{"nine": many, "a long one": testKey(1) + " " + strings.Repeat("x", 1024),
		"no key": "ssh-ed25519 AAAA", "another kind": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQ==", "options": `command="x" ` + testKey(1),
		"two in a line": testKey(1) + "\r" + testKey(2)} {
		if c := send("amy's password", keys); c != http.StatusBadRequest {
			t.Errorf("%s: %d", what, c)
		}
	}
	if u, _ := f.user(id); len(u.Keys) != 0 {
		t.Fatalf("a refused change changed the user: %v", u.Keys)
	}
	if c := send("amy's password", two); c != http.StatusSeeOther {
		t.Fatalf("two keys: %d", c)
	}
	u, _ := f.user(id)
	if !slices.Equal(u.Keys, []string{testKey(1), testKey(2)}) {
		t.Fatalf("the keys: %q", u.Keys)
	}
	page := b.get("/keys?saved").Body.String()
	if strings.Count(page, "ssh-ed25519 SHA256:") != 2 || !strings.Contains(page, "Saved.") {
		t.Fatalf("the page after it:\n%s", page)
	}
	if all := l.all() + f.changeLog(); strings.Contains(all, "secret-host") || !strings.Contains(all, "amy set their SSH keys: ssh-ed25519 SHA256:") {
		t.Fatalf("the logs:\n%s", all)
	}
	if c := send("amy's password", many[:strings.LastIndex(many[:len(many)-1], "\n")]); c != http.StatusSeeOther {
		t.Fatalf("eight keys: %d", c)
	}
	if c := send("amy's password", ""); c != http.StatusSeeOther {
		t.Fatalf("no keys: %d", c)
	}
	if u, _ := f.user(id); len(u.Keys) != 0 {
		t.Fatalf("still %d keys", len(u.Keys))
	}
}

// The password on the keys page counts as a login's: a stolen session cannot guess it there.
func TestKeysPasswordIsCounted(t *testing.T) {
	f := newFixture(t)
	f.addUser("amy", "amy's password", nil, false)
	b := f.browser("192.0.2.5")
	b.login("amy", "amy's password", "")
	last := 0
	for i := 0; i < 20 && last != http.StatusTooManyRequests; i++ {
		last = b.post("/keys", url.Values{"password": {"guess"}, "keys": {testKey(1)}}).Code
	}
	wantStatus(t, b.post("/keys", url.Values{"password": {"amy's password"}, "keys": {testKey(1)}}), http.StatusTooManyRequests)
}

// One who must change the password does nothing else, and only an administrator sets another's keys.
func TestKeysOfOthers(t *testing.T) {
	f := newFixture(t)
	l := f.logs()
	root, me := f.admin("root1")
	id, _ := f.addUser("bob", "bob's password", nil, false)
	b := f.browser("192.0.2.6")
	b.login("bob", "bob's password", "")
	other, _ := f.addUser("cid", "cid's password", nil, false)
	wantStatus(t, b.post("/users/"+other+"/keys", url.Values{"keys": {testKey(1)}}), http.StatusForbidden)
	wantRedirect(t, root.post("/users/"+id+"/keys", url.Values{"keys": {testKey(3) + " at-home"}}), "/users")
	wantStatus(t, root.post("/users/"+id+"/keys", url.Values{"keys": {"nonsense"}}), http.StatusBadRequest)
	// one's own only on one's own page, with the password
	wantStatus(t, root.post("/users/"+me+"/keys", url.Values{"keys": {testKey(3)}}), http.StatusBadRequest)
	if u, _ := f.user(me); len(u.Keys) != 0 {
		t.Errorf("an open browser set its administrator's own keys: %q", u.Keys)
	}
	if page := root.get("/users").Body.String(); strings.Contains(page, "/users/"+me+"/keys") || !strings.Contains(page, "/users/"+id+"/keys") {
		t.Error("the Users page offers one's own keys, or not another's")
	}
	wantStatus(t, root.post("/users/nobody/keys", url.Values{"keys": {testKey(3)}}), http.StatusNotFound)
	if u, _ := f.user(id); !slices.Equal(u.Keys, []string{testKey(3)}) {
		t.Fatalf("the keys: %q", u.Keys)
	}
	if !strings.Contains(l.all(), "SSH keys of bob set: ssh-ed25519 SHA256:") || strings.Contains(l.all()+f.changeLog(), "at-home") {
		t.Fatalf("the logs:\n%s", l.all())
	}
	f.mustChange(id)
	b = f.browser("192.0.2.7")
	b.login("bob", "bob's password", "")
	wantRedirect(t, b.get("/keys"), "/password")
	wantStatus(t, b.post("/keys", url.Values{"password": {"bob's password"}, "keys": {testKey(1)}}), http.StatusForbidden)
}

// A new password has 14 characters, however it is set; an older shorter one still logs in.
func TestPasswordLength(t *testing.T) {
	f := newFixture(t)
	root, me := f.admin("root1") // "admin pass"
	id, _ := f.addUser("old", "old pass", nil, false)
	wantRedirect(t, f.browser("192.0.2.8").login("old", "old pass", ""), "/")
	if u, _ := f.user(id); u.LongPassword {
		t.Fatal("a short password was noted as long")
	}
	thirteen, fourteen := strings.Repeat("\u00e4", 13), strings.Repeat("\u00e4", 14) // 26 and 28 bytes
	wantStatus(t, root.post("/users", url.Values{"name": {"new"}, "password": {thirteen}, "again": {thirteen}}), http.StatusBadRequest)
	wantStatus(t, root.post("/users/"+id+"/password", url.Values{"password": {thirteen}, "again": {thirteen}}), http.StatusBadRequest)
	wantStatus(t, root.post("/password", url.Values{"current": {"admin pass"}, "new": {thirteen}, "again": {thirteen}}), http.StatusBadRequest)
	if _, err := CreateUser(f.db, "cli", "new", thirteen, nil); err == nil {
		t.Error("the command line makes a user with a short password")
	}
	if err := SetPassword(f.db, "cli", id, thirteen); err == nil {
		t.Error("the command line sets a short password")
	}
	wantRedirect(t, root.post("/users", url.Values{"name": {"new"}, "password": {fourteen}, "again": {fourteen}}), "/users")
	wantRedirect(t, root.post("/users/"+id+"/password", url.Values{"password": {fourteen}, "again": {fourteen}}), "/users")
	wantRedirect(t, root.post("/password", url.Values{"current": {"admin pass"}, "new": {fourteen}, "again": {fourteen}}), "/")
	u, _ := f.userByName("new")
	if !u.LongPassword || u.Number == 0 {
		t.Errorf("a new user: %+v", u)
	}
	for _, id := range []string{id, me} {
		if u, _ := f.user(id); !u.LongPassword {
			t.Errorf("%s's new password is not noted as long", u.Name)
		}
	}
}

// A long password from before it was noted is noted at a login, and only by the right one.
func TestLongPasswordNotedAtLogin(t *testing.T) {
	f := newFixture(t)
	id, _ := f.addUser("amy", "amy's password", nil, false)
	f.browser("192.0.2.9").login("amy", "not amy's password", "")
	if u, _ := f.user(id); u.LongPassword {
		t.Fatal("noted at a refused login")
	}
	wantRedirect(t, f.browser("192.0.2.9").login("amy", "amy's password", ""), "/")
	u, _ := f.user(id)
	if !u.LongPassword {
		t.Fatal("not noted at the login")
	}
	at := f.db.Seq()
	f.browser("192.0.2.9").login("amy", "amy's password", "")
	if f.db.Seq() != at {
		t.Error("noted again at the next login")
	}
}

// The Users page says who cannot log in on units, and why.
func TestUsersPageOnUnits(t *testing.T) {
	f := newFixture(t)
	root, _ := f.admin("root1")
	f.addUser("bare", "bare's password", []string{f.admins}, false)
	for _, u := range []store.User{
		{Name: "both", LongPassword: true, Keys: []string{testKey(1)}},
		{Name: "pwonly", LongPassword: true},
		{Name: "daemon", LongPassword: true, Keys: []string{testKey(1)}},
		{Name: "mustone", LongPassword: true, MustChange: true, Keys: []string{testKey(1)}},
	} {
		u.ID, u.Hash = store.NewID(), "$6$x$y"
		if err := f.db.Update("test", func(tx *store.Tx) error { return tx.Put(u) }); err != nil {
			t.Fatal(err)
		}
	}
	if !auth.ReservedName("daemon") {
		t.Fatal("daemon is no reserved name")
	}
	page := root.get("/users").Body.String()
	row := func(name string) string {
		_, rest, _ := strings.Cut(page, `<td class="name">`+name)
		cells := strings.SplitN(rest, "<td>", 5)
		if len(cells) < 5 {
			t.Fatalf("no row of %s:\n%s", name, page)
		}
		return strings.TrimSpace(cells[3])
	}
	for name, want := range map[string]string{
		"both":    `<span class="dim">password and key</span></td>`,
		"pwonly":  `no SSH key</td>`,
		"daemon":  `not on units: daemon is one of a unit&#39;s own accounts</td>`,
		"mustone": `password not on units: it must be changed here first</td>`,
		"bare":    `password not on units: shorter than 14 characters, or not used here since units take it<br>no SSH key</td>`,
	} {
		if got := row(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if !strings.Contains(page, "Units never ask for the TOTP code") {
		t.Error("the page is silent about TOTP on units")
	}
	// root1 (short), bare and daemon
	if !strings.Contains(page, "3 of 6 can log in on units neither") || !strings.Contains(page, "Administrators without TOTP: bare.") {
		t.Errorf("the lines above:\n%s", page[:strings.Index(page, "<table")])
	}
}
