// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
)

// group puts a group straight into the database.
func (f *fixture) group(name string) string {
	f.t.Helper()
	g := store.Group{ID: store.NewID(), Name: name}
	if err := f.db.Update("test", func(tx *store.Tx) error { return tx.Put(g) }); err != nil {
		f.t.Fatal(err)
	}
	return g.ID
}

// branch puts a branch under parent straight into the database.
func (f *fixture) branch(name, parent string, admins, operators, viewers []string) string {
	f.t.Helper()
	b := store.Branch{ID: store.NewID(), Name: name, Color: "#336699", Parent: parent,
		Admins: admins, Operators: operators, Viewers: viewers}
	if err := f.db.Update("test", func(tx *store.Tx) error { return tx.Put(b) }); err != nil {
		f.t.Fatal(err)
	}
	return b.ID
}

func (f *fixture) setRoot(fn func(b *store.Branch)) {
	f.t.Helper()
	err := f.db.Update("test", func(tx *store.Tx) error {
		b, _ := tx.Branch(f.root)
		fn(&b)
		return tx.Put(b)
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) userByName(name string) (store.User, bool) {
	var u store.User
	var ok bool
	f.db.View(func(v *store.View) { u, ok = v.UserByName(name) })
	return u, ok
}

func (f *fixture) groupExists(id string) bool {
	var ok bool
	f.db.View(func(v *store.View) { _, ok = v.Group(id) })
	return ok
}

// admin logs a new Root admin in.
func (f *fixture) admin(name string) (*browser, string) {
	f.t.Helper()
	id, secret := f.addUser(name, "admin pass", []string{f.admins}, true)
	b := f.browser("192.0.2.100")
	b.loggedIn(name, "admin pass", secret)
	return b, id
}

func TestUsersAdminOnly(t *testing.T) {
	f := newFixture(t)
	ops := f.group("operators")
	views := f.group("viewers")
	f.setRoot(func(b *store.Branch) { b.Operators = []string{ops} })
	lab := f.branch("Lab", f.root, []string{views}, nil, nil) // admin of a sub-branch only
	_ = lab

	_, so := f.addUser("oscar", "op pass", []string{ops}, true)
	_, sv := f.addUser("vera", "view pass", []string{views}, true)
	for _, who := range []struct {
		name, pass string
		secret     []byte
	}{{"oscar", "op pass", so}, {"vera", "view pass", sv}} {
		b := f.browser("192.0.2.20")
		b.loggedIn(who.name, who.pass, who.secret)
		for _, p := range []string{"/users", "/groups"} {
			wantStatus(t, b.get(p), http.StatusForbidden)
		}
		wantStatus(t, b.post("/users", url.Values{"name": {"x" + who.name}, "password": {"p"}, "again": {"p"}}), http.StatusForbidden)
		wantStatus(t, b.post("/groups", url.Values{"name": {"g" + who.name}}), http.StatusForbidden)
	}
	if _, ok := f.userByName("xoscar"); ok {
		t.Fatal("an operator created a user")
	}

	b, _ := f.admin("root1")
	w := b.get("/users")
	wantStatus(t, w, http.StatusOK)
	for _, want := range []string{"oscar", "vera", "root1"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Fatalf("users page lacks %s", want)
		}
	}
	w = b.get("/groups")
	wantStatus(t, w, http.StatusOK)
	for _, want := range []string{"administrators", "operators", "viewers"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Fatalf("groups page lacks %s", want)
		}
	}
}

func TestCreateUser(t *testing.T) {
	f := newFixture(t)
	b, _ := f.admin("root1")
	ops := f.group("operators")

	for _, bad := range []url.Values{
		{"name": {"sam"}, "password": {""}, "again": {""}},                                  // empty
		{"name": {"sam"}, "password": {"one"}, "again": {"two"}},                            // not the same twice
		{"name": {"Bad Name"}, "password": {"a new password"}, "again": {"a new password"}}, // not a user name
		{"name": {"root1"}, "password": {"a new password"}, "again": {"a new password"}},    // taken
		{"name": {"sam"}, "password": {"a new password"}, "again": {"a new password"}, "groups": {"nosuchgroup"}},
	} {
		wantStatus(t, b.post("/users", bad), http.StatusBadRequest)
	}
	if _, ok := f.userByName("sam"); ok {
		t.Fatal("a refused form created a user")
	}

	wantRedirect(t, b.post("/users", url.Values{"name": {"sam"}, "password": {"sam has this pass"}, "again": {"sam has this pass"},
		"groups": {ops}}), "/users")
	u, ok := f.userByName("sam")
	if !ok || !auth.VerifyPassword(u.Hash, "sam has this pass") || len(u.Groups) != 1 || u.Groups[0] != ops ||
		u.TOTPEnabled || len(u.TOTPSecret) != 0 {
		t.Fatalf("created user %+v", u)
	}
	// The new user logs in with the password alone (TOTP is the user's choice).
	wantRedirect(t, f.browser("192.0.2.21").login("sam", "sam has this pass", ""), "/")
}

func TestResetPassword(t *testing.T) {
	f := newFixture(t)
	b, _ := f.admin("root1")
	id, secret := f.addUser("tina", "old pass", nil, true)
	tb := f.browser("192.0.2.22")
	tb.loggedIn("tina", "old pass", secret)

	wantStatus(t, b.post("/users/"+id+"/password", url.Values{"password": {"a"}, "again": {"b"}}), http.StatusBadRequest)
	wantStatus(t, b.post("/users/"+id+"/password", url.Values{"password": {""}, "again": {""}}), http.StatusBadRequest)
	wantStatus(t, b.post("/users/nosuchuser/password", url.Values{"password": {"a new password"}, "again": {"a new password"}}), http.StatusNotFound)
	wantRedirect(t, b.post("/users/"+id+"/password", url.Values{"password": {"a new password"}, "again": {"a new password"}}), "/users")

	// The session ended; the new password works, the old not.
	wantRedirect(t, tb.get("/"), "/login")
	f.clk.Add(30 * time.Second)
	wantStatus(t, tb.login("tina", "old pass", f.code(secret)), http.StatusUnauthorized)
	tb.loggedIn("tina", "a new password", secret)
}

func TestPasswordResetClearsLockout(t *testing.T) {
	f := newFixture(t)
	b, _ := f.admin("root2")
	id, secret := f.addUser("amy", "old pass", nil, true)
	tb := f.browser("192.0.2.23")
	for i := 0; i < 3; i++ {
		wantStatus(t, tb.login("amy", "bad pass", ""), http.StatusUnauthorized)
	}
	wantStatus(t, tb.login("amy", "old pass", f.code(secret)), http.StatusTooManyRequests)
	wantRedirect(t, b.post("/users/"+id+"/password", url.Values{"password": {"a new password"}, "again": {"a new password"}}), "/users")
	tb.loggedIn("amy", "a new password", secret)
}

func TestResetTOTP(t *testing.T) {
	f := newFixture(t)
	b, _ := f.admin("root1")
	id, secret := f.addUser("uma", "her pass", []string{f.admins}, true)
	ub := f.browser("192.0.2.23")
	ub.loggedIn("uma", "her pass", secret)
	wantStatus(t, ub.get("/users"), http.StatusOK)

	wantRedirect(t, b.post("/users/"+id+"/totp-reset", nil), "/users")
	u, _ := f.user(id)
	if u.TOTPEnabled || len(u.TOTPSecret) != 0 {
		t.Fatalf("after a reset: %+v", u)
	}
	// The session ended; the next login takes the password alone, and setting TOTP up
	// again offers a new secret.
	wantRedirect(t, ub.get("/users"), "/login")
	wantRedirect(t, ub.login("uma", "her pass", ""), "/")
	w := ub.get("/totp")
	wantStatus(t, w, http.StatusOK)
	if string(pageSecret(t, w.Body.String())) == string(secret) {
		t.Fatal("no new secret after the reset")
	}
}

// An administrator turns their own TOTP off on their TOTP page (password and code), not
// from the users page.
func TestResetOwnTOTPRefused(t *testing.T) {
	f := newFixture(t)
	b, id := f.admin("root1")
	wantStatus(t, b.post("/users/"+id+"/totp-reset", nil), http.StatusBadRequest)
	if u, _ := f.user(id); !u.TOTPEnabled {
		t.Fatal("an administrator turned their own TOTP off from the users page")
	}
}

func TestDeleteUser(t *testing.T) {
	f := newFixture(t)
	b, _ := f.admin("root1")
	id, secret := f.addUser("walt", "his pass", nil, true)
	wb := f.browser("192.0.2.24")
	wb.loggedIn("walt", "his pass", secret)

	// Not without the confirmation.
	wantStatus(t, b.post("/users/"+id+"/delete", nil), http.StatusBadRequest)
	if _, ok := f.user(id); !ok {
		t.Fatal("deleted without confirmation")
	}
	wantRedirect(t, b.post("/users/"+id+"/delete", url.Values{"confirm": {"yes"}}), "/users")
	if _, ok := f.user(id); ok {
		t.Fatal("not deleted")
	}
	wantRedirect(t, wb.get("/"), "/login")
}

func TestLastAdminKept(t *testing.T) {
	f := newFixture(t)
	b, me := f.admin("root1")
	other := f.group("others")
	sure := url.Values{"confirm": {"yes"}}

	// The only Root admin can be neither deleted nor taken out of administrators.
	wantStatus(t, b.post("/users/"+me+"/delete", sure), http.StatusConflict)
	wantStatus(t, b.post("/users/"+me+"/groups", url.Values{"groups": {other}}), http.StatusConflict)
	wantStatus(t, b.post("/users/"+me+"/groups", url.Values{}), http.StatusConflict)
	if u, ok := f.user(me); !ok || len(u.Groups) != 1 || u.Groups[0] != f.admins {
		t.Fatalf("the last admin changed: %+v %v", u, ok)
	}

	// A second admin through another of Root's admin groups: now either may go.
	f.setRoot(func(r *store.Branch) { r.Admins = append(r.Admins, other) })
	id2, _ := f.addUser("root2", "pass two", []string{other}, false)
	wantRedirect(t, b.post("/users/"+me+"/groups", url.Values{"groups": {other}}), "/users")
	// root1 is still an admin (through "others"); root2 is the other way in. Take root2 out
	// of "others": root1 remains.
	wantRedirect(t, b.post("/users/"+id2+"/groups", url.Values{}), "/users")
	// root1 is now the only one again: both ways out are refused.
	wantStatus(t, b.post("/users/"+me+"/groups", url.Values{}), http.StatusConflict)
	wantStatus(t, b.post("/users/"+me+"/delete", sure), http.StatusConflict)

	// A user with a level below Root's admin does not count as a way in.
	ops := f.group("ops")
	f.setRoot(func(r *store.Branch) { r.Operators = []string{ops} })
	f.addUser("opal", "her pass", []string{ops}, true)
	wantStatus(t, b.post("/users/"+me+"/delete", sure), http.StatusConflict)

	// With another admin, root1 may delete itself.
	f.addUser("root3", "pass three", []string{f.admins}, true)
	wantRedirect(t, b.post("/users/"+me+"/delete", sure), "/users")
	if _, ok := f.user(me); ok {
		t.Fatal("not deleted")
	}
	var n int
	f.db.View(func(v *store.View) {
		for _, u := range v.Users() {
			if rights.LevelOn(v, u.ID, f.root) == rights.Admin {
				n++
			}
		}
	})
	if n != 1 {
		t.Fatalf("%d Root admins left", n)
	}
}

func TestUserGroups(t *testing.T) {
	f := newFixture(t)
	b, _ := f.admin("root1")
	g1, g2 := f.group("one"), f.group("two")
	id, _ := f.addUser("xena", "her pass", []string{g1}, true)
	wantRedirect(t, b.post("/users/"+id+"/groups", url.Values{"groups": {g2, g1, g2}}), "/users")
	u, _ := f.user(id)
	if len(u.Groups) != 2 {
		t.Fatalf("groups %v", u.Groups)
	}
	wantStatus(t, b.post("/users/"+id+"/groups", url.Values{"groups": {"nosuch"}}), http.StatusBadRequest)
	wantStatus(t, b.post("/users/nosuch/groups", url.Values{"groups": {g1}}), http.StatusNotFound)
}

func TestGroups(t *testing.T) {
	f := newFixture(t)
	b, _ := f.admin("root1")
	wantRedirect(t, b.post("/groups", url.Values{"name": {"Night shift"}}), "/groups")
	var id string
	f.db.View(func(v *store.View) {
		for _, g := range v.Groups() {
			if g.Name == "Night shift" {
				id = g.ID
			}
		}
	})
	if id == "" {
		t.Fatal("group not created")
	}
	for _, bad := range []string{"", "   ", "night SHIFT", "administrators", "bad\x01name", strings.Repeat("n", 101)} {
		wantStatus(t, b.post("/groups", url.Values{"name": {bad}}), http.StatusBadRequest)
	}
	wantRedirect(t, b.post("/groups/"+id+"/rename", url.Values{"name": {"Day shift"}}), "/groups")
	f.db.View(func(v *store.View) {
		if g, _ := v.Group(id); g.Name != "Day shift" {
			t.Fatalf("renamed to %q", g.Name)
		}
	})
	wantStatus(t, b.post("/groups/"+id+"/rename", url.Values{"name": {"administrators"}}), http.StatusBadRequest)
	wantStatus(t, b.post("/groups/nosuch/rename", url.Values{"name": {"x"}}), http.StatusNotFound)
}

func TestDeleteGroupInUseRefused(t *testing.T) {
	f := newFixture(t)
	b, _ := f.admin("root1")
	used := f.group("lab admins")
	f.branch("Lab", f.root, nil, nil, []string{used})
	uid, _ := f.addUser("yuri", "his pass", []string{used}, true)

	w := b.post("/groups/"+used+"/delete", nil)
	wantStatus(t, w, http.StatusConflict)
	if !strings.Contains(w.Body.String(), "Lab") {
		t.Fatalf("the refusal does not name the branch:\n%s", w.Body.String())
	}
	if !f.groupExists(used) {
		t.Fatal("a group in use was deleted")
	}
	// Root's own administrators group is in use too.
	wantStatus(t, b.post("/groups/"+f.admins+"/delete", nil), http.StatusConflict)

	// Unused: deleted, and taken out of its members' lists.
	free := f.group("spare")
	if err := f.db.Update("test", func(tx *store.Tx) error {
		u, _ := tx.User(uid)
		u.Groups = append(u.Groups, free)
		return tx.Put(u)
	}); err != nil {
		t.Fatal(err)
	}
	wantRedirect(t, b.post("/groups/"+free+"/delete", nil), "/groups")
	if f.groupExists(free) {
		t.Fatal("not deleted")
	}
	if u, _ := f.user(uid); len(u.Groups) != 1 || u.Groups[0] != used {
		t.Fatalf("member's groups after the delete: %v", u.Groups)
	}
	wantStatus(t, b.post("/groups/nosuch/delete", nil), http.StatusNotFound)
}

// Renaming a user is for Root's admins; names are checked as at creation.
func TestRenameUser(t *testing.T) {
	f := newFixture(t)
	b, _ := f.admin("root1")
	gops := f.group("operators")
	id, _ := f.addUser("tina", "her pass", []string{gops}, true)
	f.addUser("tom", "his pass", nil, true)
	ga := f.group("lab admins")
	f.branch("Lab", f.root, []string{ga}, nil, nil)
	labAdmin := f.person("lara", ga)

	wantStatus(t, labAdmin.post("/users/"+id+"/rename", url.Values{"name": {"tina2"}}), http.StatusForbidden)
	wantStatus(t, b.do("POST", "/users/"+id+"/rename", "https://evil.test", url.Values{"name": {"tina2"}}), http.StatusForbidden)
	for _, bad := range []string{"", "Tina", "tina 2", "<b>", "tom", "root1"} {
		wantStatus(t, b.post("/users/"+id+"/rename", url.Values{"name": {bad}}), http.StatusBadRequest)
	}
	wantStatus(t, b.post("/users/"+store.NewID()+"/rename", url.Values{"name": {"tina2"}}), http.StatusNotFound)
	if u, _ := f.user(id); u.Name != "tina" {
		t.Fatalf("renamed without the right or to a refused name: %+v", u)
	}

	wantIn(t, b.get("/users").Body.String(), `action="/users/`+id+`/rename"`)
	before, _ := f.user(id)
	wantRedirect(t, b.post("/users/"+id+"/rename", url.Values{"name": {"tina2"}}), "/users")
	u, _ := f.user(id)
	if u.Name != "tina2" || u.Hash != before.Hash || string(u.TOTPSecret) != string(before.TOTPSecret) ||
		!u.TOTPEnabled || len(u.Groups) != 1 || u.Groups[0] != gops {
		t.Fatalf("after the rename %+v, was %+v", u, before)
	}
	if _, ok := f.userByName("tina"); ok {
		t.Fatal("the old name still finds the user")
	}
}

// A rename ends the user's sessions, and the count of failed logins follows the new name:
// the old one starts afresh.
func TestRenameUserEndsSessionsAndMovesLockout(t *testing.T) {
	f := newFixture(t)
	b, _ := f.admin("root1")
	id, secret := f.addUser("amy", "her pass", nil, true)
	ab := f.browser("192.0.2.30")
	ab.loggedIn("amy", "her pass", secret)
	wantStatus(t, ab.get("/"), http.StatusOK)
	other := f.browser("192.0.2.31")
	for i := 0; i < 2; i++ {
		wantStatus(t, other.login("amy", "bad pass", ""), http.StatusUnauthorized)
	}

	wantRedirect(t, b.post("/users/"+id+"/rename", url.Values{"name": {"amy2"}}), "/users")
	wantRedirect(t, ab.get("/"), "/login")

	wantStatus(t, other.login("amy2", "bad pass", ""), http.StatusUnauthorized)
	f.clk.Add(30 * time.Second)
	wantStatus(t, f.browser("192.0.2.32").login("amy2", "her pass", f.code(secret)), http.StatusTooManyRequests)
	w := f.browser("192.0.2.32").login("amy", "her pass", f.code(secret))
	wantStatus(t, w, http.StatusUnauthorized)
	wantIn(t, w.Body.String(), "Wrong name or password.")

	// Once the lockout is over, the new name logs in.
	f.clk.Add(lockFor)
	f.browser("192.0.2.32").loggedIn("amy2", "her pass", secret)
}

// Failures at the new name before the rename were at a name nobody had: they are not the
// user's, and do not add to the count that follows the user.
func TestRenameUserDropsNewNamesCount(t *testing.T) {
	f := newFixture(t)
	b, _ := f.admin("root1")
	id, secret := f.addUser("amy", "her pass", nil, true)
	x := f.browser("192.0.2.40")
	for i := 0; i < 2; i++ {
		wantStatus(t, x.login("amy2", "a guess", ""), http.StatusUnauthorized)
	}
	wantRedirect(t, b.post("/users/"+id+"/rename", url.Values{"name": {"amy2"}}), "/users")
	wantStatus(t, x.login("amy2", "a guess", ""), http.StatusUnauthorized)
	f.browser("192.0.2.41").loggedIn("amy2", "her pass", secret)
}

// An administrator who renames themselves ends their own session too.
func TestRenameSelf(t *testing.T) {
	f := newFixture(t)
	b, id := f.admin("root1")
	f.admin("root2") // Root keeps an admin with a session either way
	wantRedirect(t, b.post("/users/"+id+"/rename", url.Values{"name": {"root9"}}), "/users")
	wantRedirect(t, b.get("/users"), "/login")
	if u, _ := f.user(id); u.Name != "root9" {
		t.Fatalf("not renamed: %+v", u)
	}
}

// A session holds only while its user has the name it logged in with: a login that was
// under way while the user was renamed (EndUser done before it stored its session) gets a
// session that ends at its first use. Here the name changes in the database alone, with no
// EndUser.
func TestSessionEndsWhenNameChanges(t *testing.T) {
	f := newFixture(t)
	id, secret := f.addUser("amy", "her pass", []string{f.admins}, true)
	full := f.browser("192.0.2.50")
	full.loggedIn("amy", "her pass", secret)
	nid, _ := f.addUser("ned", "his pass", nil, false)
	half := f.browser("192.0.2.51")
	wantRedirect(t, half.login("ned", "his pass", ""), "/")
	wantStatus(t, full.get("/users"), http.StatusOK)
	wantStatus(t, half.get("/totp"), http.StatusOK)

	for userID, name := range map[string]string{id: "amy2", nid: "ned2"} {
		err := f.db.Update("test", func(tx *store.Tx) error {
			u, _ := tx.User(userID)
			u.Name = name
			return tx.Put(u)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	wantRedirect(t, full.get("/users"), "/login")
	wantRedirect(t, half.get("/totp"), "/login")
}

// mustChange marks a user as one who must change the password (as init makes admin).
func (f *fixture) mustChange(id string) {
	f.t.Helper()
	err := f.db.Update("test", func(tx *store.Tx) error {
		u, _ := tx.User(id)
		u.MustChange = true
		return tx.Put(u)
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

// The default admin (admin/admin, MustChange) gets the password page and logout only, until
// the password is changed; then every page opens.
func TestMustChangePassword(t *testing.T) {
	f := newFixture(t)
	id, _ := f.addUser("admin", "admin", []string{f.admins}, false)
	f.mustChange(id)
	other := f.browser("192.0.2.61") // a second login of the same user
	wantRedirect(t, other.login("admin", "admin", ""), "/password")

	b := f.browser("192.0.2.60")
	wantRedirect(t, b.login("admin", "admin", ""), "/password")
	for _, p := range []string{"/", "/devices", "/users", "/alerts", "/totp", "/b/" + f.root} {
		wantRedirect(t, b.get(p), "/password")
	}
	for _, p := range []string{"/devices", "/users", "/totp", "/totp/off", "/notice"} {
		w := b.post(p, url.Values{"name": {"x"}})
		wantStatus(t, w, http.StatusForbidden)
		if !strings.Contains(w.Body.String(), "change your password first") {
			t.Fatalf("POST %s: %q", p, w.Body.String())
		}
	}
	for _, p := range []string{"/api/tree/" + f.root, "/api/alerts/summary", "/api/bookmarks"} {
		w := b.get(p)
		wantStatus(t, w, http.StatusForbidden)
		if strings.TrimSpace(w.Body.String()) != `{"error":"change your password first"}` {
			t.Fatalf("GET %s: %q", p, w.Body.String())
		}
	}
	w := b.get("/password")
	wantStatus(t, w, http.StatusOK)
	if !strings.Contains(w.Body.String(), `action="/password"`) {
		t.Fatalf("no password form:\n%s", w.Body.String())
	}

	// The refusals: the same password again, too short, not the same twice, the current one
	// wrong; none changes anything.
	for _, c := range []struct {
		form   url.Values
		status int
	}{
		{url.Values{"current": {"admin"}, "new": {"admin"}, "again": {"admin"}}, http.StatusBadRequest},
		{url.Values{"current": {"admin"}, "new": {"short"}, "again": {"short"}}, http.StatusBadRequest},
		{url.Values{"current": {"admin"}, "new": {"long enough now 1"}, "again": {"long enough now 2"}}, http.StatusBadRequest},
		{url.Values{"current": {"wrong"}, "new": {"long enough now"}, "again": {"long enough now"}}, http.StatusUnauthorized},
	} {
		wantStatus(t, b.post("/password", c.form), c.status)
	}
	if u, _ := f.user(id); !u.MustChange || !auth.VerifyPassword(u.Hash, "admin") {
		t.Fatal("a refused change changed the user")
	}
	wantStatus(t, b.post("/password", url.Values{"current": {"admin"}, "new": {"admin"}, "again": {"admin"}}),
		http.StatusBadRequest) // the same password is refused whatever the count of tries

	// Sent from elsewhere: refused.
	wantStatus(t, b.do("POST", "/password", "https://elsewhere.example",
		url.Values{"current": {"admin"}, "new": {"new admin pass"}, "again": {"new admin pass"}}), http.StatusForbidden)

	wantRedirect(t, b.post("/password", url.Values{"current": {"admin"}, "new": {"new admin pass"},
		"again": {"new admin pass"}}), "/")
	u, _ := f.user(id)
	if u.MustChange || !auth.VerifyPassword(u.Hash, "new admin pass") {
		t.Fatalf("after the change: %+v", u)
	}
	// This browser stays logged in and every page opens; the other login has ended.
	for _, p := range []string{"/", "/devices", "/users", "/totp", "/password"} {
		wantStatus(t, b.get(p), http.StatusOK)
	}
	wantStatus(t, b.get("/api/tree/"+f.root), http.StatusOK)
	if w := b.get("/"); !strings.Contains(w.Body.String(), `href="/password"`) {
		t.Fatal("the header has no link to the password page")
	}
	wantRedirect(t, other.get("/"), "/login")

	// admin no longer logs in; the new password does, straight to the front page.
	nb := f.browser("192.0.2.62")
	wantStatus(t, nb.login("admin", "admin", ""), http.StatusUnauthorized)
	wantRedirect(t, nb.login("admin", "new admin pass", ""), "/")
}

// Logout works for a user who must change the password.
func TestMustChangeLogout(t *testing.T) {
	f := newFixture(t)
	id, _ := f.addUser("admin", "admin", []string{f.admins}, false)
	f.mustChange(id)
	b := f.browser("192.0.2.63")
	wantRedirect(t, b.login("admin", "admin", ""), "/password")
	wantRedirect(t, b.post("/logout", nil), "/login")
	wantRedirect(t, b.get("/password"), "/login")
}

// A user with TOTP who must change the password lands on the password page after the code.
func TestMustChangeAfterTOTP(t *testing.T) {
	f := newFixture(t)
	id, secret := f.addUser("tom", "tom pass", nil, true)
	f.mustChange(id)
	b := f.browser("192.0.2.64")
	wantRedirect(t, b.login("tom", "tom pass", f.code(secret)), "/password")
	wantRedirect(t, b.get("/"), "/password")
}

// Every user changes their own password on /password; the change is logged. An
// administrator's reset in the web UI does not make the user change it.
func TestChangeOwnPassword(t *testing.T) {
	f := newFixture(t)
	l := f.logs()
	id, secret := f.addUser("amy", "her pass 1", nil, true)
	b := f.browser("192.0.2.65")
	b.loggedIn("amy", "her pass 1", secret)
	wantRedirect(t, b.post("/password", url.Values{"current": {"her pass 1"}, "new": {"her second password"},
		"again": {"her second password"}}), "/")
	wantStatus(t, b.get("/"), http.StatusOK)
	if u, _ := f.user(id); !auth.VerifyPassword(u.Hash, "her second password") || u.MustChange {
		t.Fatalf("after the change: %+v", u)
	}
	l.eventually(t, "amy changed their password")

	a, _ := f.admin("root1")
	wantRedirect(t, a.post("/users/"+id+"/password", url.Values{"password": {"a reset password"}, "again": {"a reset password"}}), "/users")
	if u, _ := f.user(id); u.MustChange {
		t.Fatal("an administrator's reset set MustChange")
	}
}
