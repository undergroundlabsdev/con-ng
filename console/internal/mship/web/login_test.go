// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"crypto/tls"
	"encoding/base32"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/guard"
	"con-ng/console/internal/guard/guardtest"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/totp"
)

const host = "mothership.test"

const (
	testFingerprint = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
	testLinkAddress = "mothership.test:7022"
)

// clock is the tests' time: it moves only when told to.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fixture struct {
	t      *testing.T
	db     *store.DB
	state  string
	clk    *clock
	srv    *Server
	reg    *registry.Registry // kept over a restart of the web UI
	h      http.Handler
	root   string // Root's id
	admins string // the group "administrators"
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := rights.Bootstrap(db); err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, db: db, state: filepath.Join(dir, "state"),
		clk: &clock{t: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)}}
	db.View(func(v *store.View) {
		f.root = v.Meta().RootID
		for _, g := range v.Groups() {
			if g.Name == "administrators" {
				f.admins = g.ID
			}
		}
	})
	if f.root == "" || f.admins == "" {
		t.Fatal("bootstrap made no Root or no administrators group")
	}
	f.reg = registry.New(db, nil) // no CA: the web UI does not enrol
	f.start()
	return f
}

// logTo is t.Logf until the test ends: what a server says later, from a goroutine that outlives
// the test for a moment, is dropped. (t.Logf then would be a race with the test's end.)
func logTo(t *testing.T) func(string, ...any) {
	var mu sync.Mutex
	over := false
	t.Cleanup(func() { mu.Lock(); over = true; mu.Unlock() })
	return func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		if !over {
			t.Logf(format, args...)
		}
	}
}

// start makes a new Server on the same database and state directory (a restart).
func (f *fixture) start() {
	f.srv = &Server{DB: f.db, Reg: f.reg, CAFingerprint: testFingerprint, LinkAddress: testLinkAddress,
		StateDir: f.state, Now: f.clk.Now, Logf: logTo(f.t)}
	f.h = f.srv.Handler()
}

// addUser puts a user straight into the database; with totpOn the user has a secret and
// TOTP enabled.
func (f *fixture) addUser(name, password string, groups []string, totpOn bool) (string, []byte) {
	f.t.Helper()
	hash, err := auth.HashPassword(password)
	if err != nil {
		f.t.Fatal(err)
	}
	u := store.User{ID: store.NewID(), Name: name, Hash: hash, Groups: groups}
	if totpOn {
		if u.TOTPSecret, err = totp.NewSecret(); err != nil {
			f.t.Fatal(err)
		}
		u.TOTPEnabled = true
	}
	if err := f.db.Update("test", func(tx *store.Tx) error { return tx.Put(u) }); err != nil {
		f.t.Fatal(err)
	}
	return u.ID, u.TOTPSecret
}

func (f *fixture) user(id string) (store.User, bool) {
	var u store.User
	var ok bool
	f.db.View(func(v *store.View) { u, ok = v.User(id) })
	return u, ok
}

// code is the TOTP code of a secret now.
func (f *fixture) code(secret []byte) string { return totp.Code(secret, f.clk.Now()) }

// browser is one person's browser: an address and the session cookie it was given.
type browser struct {
	f      *fixture
	addr   string
	cookie string
}

func (f *fixture) browser(addr string) *browser { return &browser{f: f, addr: addr} }

func (b *browser) do(method, path, origin string, form url.Values) *httptest.ResponseRecorder {
	b.f.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, "https://"+host+path, body)
	r.RemoteAddr = net.JoinHostPort(b.addr, "40000")
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if b.cookie != "" {
		r.AddCookie(&http.Cookie{Name: "__Host-mothership", Value: b.cookie})
		r.Header.Set(guard.KeyHeader, b.f.srv.guard.Key(b.cookie))
	}
	w := httptest.NewRecorder()
	b.f.h.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.Name == "__Host-mothership" {
			if c.MaxAge < 0 || c.Value == "" {
				b.cookie = ""
			} else {
				b.cookie = c.Value
			}
		}
	}
	return w
}

func (b *browser) get(path string) *httptest.ResponseRecorder { return b.do("GET", path, "", nil) }

func (b *browser) post(path string, form url.Values) *httptest.ResponseRecorder {
	return b.do("POST", path, "https://"+host, form)
}

// login logs in as a person does: the name and the password, then, if the second page is
// asked for and code is not empty, the code on it. It returns the last answer.
func (b *browser) login(name, password, code string) *httptest.ResponseRecorder {
	w := b.post("/login", url.Values{"name": {name}, "password": {password}})
	if code == "" || next(w) != "/login/code" {
		return w
	}
	return b.post("/login/code", url.Values{"code": {code}})
}

// Whose connection the listener keeps: that of a request with a whole login, and of the
// login itself; not of one that waits for its code, or of a wrong password.
func TestLoggedInIsTold(t *testing.T) {
	f := newFixture(t)
	f.addUser("amy", "amy's password", nil, false)
	_, secret := f.addUser("tom", "tom's password", nil, true)
	told := 0
	f.srv.LoggedIn = func(context.Context) { told++ }
	want := func(what string, n int) {
		t.Helper()
		if (told > 0) != (n > 0) {
			t.Errorf("%s: told %d times", what, told)
		}
		told = 0
	}
	b := f.browser("192.0.2.1")
	b.get("/login")
	want("the login page", 0)
	b.login("amy", "wrong", "")
	want("a wrong password", 0)
	wantRedirect(t, b.login("amy", "amy's password", ""), "/")
	want("a login", 1)
	b.get("/")
	want("a page", 1)
	c := f.browser("192.0.2.2")
	wantRedirect(t, c.login("tom", "tom's password", ""), "/login/code")
	c.get("/login/code")
	want("a login waiting for its code", 0)
	wantRedirect(t, c.post("/login/code", url.Values{"code": {f.code(secret)}}), "/")
	want("a login with its code", 1)
	c.get("/ws/d/none/p/1")
	c.do("GET", "/ws/d/none/p/1", "https://"+host, nil)
	want("a terminal", 1)
}

// The listener is told of a login while its password, or its code, is being checked.
func TestCheckingIsTold(t *testing.T) {
	f := newFixture(t)
	_, secret := f.addUser("tom", "tom's password", nil, true)
	began, now := 0, 0
	f.srv.Checking = func(context.Context) func() { began++; now++; return func() { now-- } }
	want := func(what string, n int) {
		t.Helper()
		if began != n || now != 0 {
			t.Errorf("%s: told of %d, %d not over", what, began, now)
		}
		began = 0
	}
	b := f.browser("192.0.2.1")
	b.get("/login")
	want("the login page", 0)
	b.login("tom", "wrong", "")
	want("a wrong password", 1)
	b.login("tom", "tom's password", "")
	want("a right password", 1)
	b.post("/login/code", url.Values{"code": {"x"}})
	want("a wrong code", 1)
	b.post("/login/code", url.Values{"code": {f.code(secret)}})
	want("a right code", 1)
	for range 5 {
		b.login("tom", "wrong", "")
	}
	began = 0
	b.login("tom", "wrong", "")
	want("held off", 0)
}

func wantStatus(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status %d, want %d; body:\n%s", w.Code, status, w.Body.String())
	}
}

// next is where an answer sends the browser.
func next(w *httptest.ResponseRecorder) string {
	return guardtest.Next(w.Code, w.Header(), w.Body.String())
}

func wantRedirect(t *testing.T, w *httptest.ResponseRecorder, to string) {
	t.Helper()
	if got := next(w); got != to {
		t.Fatalf("got %d to %q, want to go on to %q; body:\n%s", w.Code, got, to, w.Body.String())
	}
}

// loggedIn logs a user with TOTP in and checks it worked.
func (b *browser) loggedIn(name, password string, secret []byte) {
	b.f.t.Helper()
	wantRedirect(b.f.t, b.login(name, password, b.f.code(secret)), "/")
	if b.cookie == "" {
		b.f.t.Fatal("no session cookie after a login")
	}
}

func TestLoginNeedsTOTP(t *testing.T) {
	f := newFixture(t)
	_, secret := f.addUser("alice", "right horse", []string{f.admins}, true)
	b := f.browser("192.0.2.1")

	// A wrong password and an unknown user: refused alike on the first page, without
	// saying which part was wrong.
	var bodies []string
	for _, try := range [][2]string{{"alice", "wrong horse"}, {"nobody", "right horse"}} {
		w := b.login(try[0], try[1], f.code(secret))
		wantStatus(t, w, http.StatusUnauthorized)
		if b.cookie != "" {
			t.Fatalf("%v: a session cookie was given", try)
		}
		bodies = append(bodies, w.Body.String())
	}
	if bodies[0] != bodies[1] {
		t.Fatalf("refusals differ:\n%s\n---\n%s", bodies[0], bodies[1])
	}
	if !strings.Contains(bodies[0], "Wrong name or password.") {
		t.Fatalf("the refusal does not say so:\n%s", bodies[0])
	}
	wantRedirect(t, b.get("/users"), "/login")

	// The password alone is not a login: it leads to the second page.
	wantRedirect(t, b.login("alice", "right horse", ""), "/login/code")
	wantRedirect(t, b.get("/users"), "/login/code")
	b = f.browser("192.0.2.1")
	b.loggedIn("alice", "right horse", secret)
	wantStatus(t, b.get("/users"), http.StatusOK)

	// TOTP enabled without a secret (a damaged record): no code is right, not even the
	// one of an empty key.
	id, _ := f.addUser("zack", "his pass", []string{f.admins}, false)
	if err := f.db.Update("test", func(tx *store.Tx) error {
		u, _ := tx.User(id)
		u.TOTPEnabled = true
		return tx.Put(u)
	}); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, f.browser("192.0.2.7").login("zack", "his pass", totp.Code(nil, f.clk.Now())), http.StatusUnauthorized)
}

// With TOTP on, the code is asked for on a second page, after a right password: that
// half-done login reaches only the second page, for 5 minutes, and a code taken there is
// a whole login under a new session id.
func TestLoginTwoSteps(t *testing.T) {
	f := newFixture(t)
	_, secret := f.addUser("alice", "right horse", []string{f.admins}, true)
	b := f.browser("192.0.2.1")

	wantRedirect(t, b.get("/login/code"), "/login") // no login under way
	// A code posted with the password on the first page skips nothing.
	wantRedirect(t, b.post("/login", url.Values{"name": {"alice"}, "password": {"right horse"}, "code": {f.code(secret)}}), "/login/code")
	wantRedirect(t, b.get("/users"), "/login/code")
	f.clk.Add(30 * time.Second)
	b = f.browser("192.0.2.1")
	wantRedirect(t, b.login("alice", "right horse", ""), "/login/code")
	half := b.cookie
	if half == "" {
		t.Fatal("no cookie for the second page")
	}
	// Nothing but the second page: pages lead back to it, changes and the API are refused.
	for _, p := range []string{"/", "/users", "/totp"} {
		wantRedirect(t, b.get(p), "/login/code")
	}
	wantStatus(t, b.post("/users", url.Values{"name": {"eve"}, "password": {"x"}, "again": {"x"}}), http.StatusUnauthorized)
	wantRedirect(t, b.post("/totp/off", url.Values{"password": {"right horse"}, "code": {f.code(secret)}}), "/login")
	wantStatus(t, b.get("/api/tree/"+f.root), http.StatusUnauthorized)
	w := b.get("/login/code")
	wantStatus(t, w, http.StatusOK)
	for _, want := range []string{`action="/login/code"`, `name="code"`, `href="/login"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Fatalf("the second page lacks %s:\n%s", want, w.Body.String())
		}
	}
	if strings.Contains(w.Body.String(), `name="password"`) {
		t.Fatal("the second page asks for the password")
	}

	// A wrong code: the second page again, saying so.
	w = b.post("/login/code", url.Values{"code": {"000000"}})
	wantStatus(t, w, http.StatusUnauthorized)
	if !strings.Contains(w.Body.String(), "That code is not right.") || !strings.Contains(w.Body.String(), `action="/login/code"`) {
		t.Fatalf("a wrong code:\n%s", w.Body.String())
	}
	// The right one: a whole login under a new id; the half one is dead.
	wantRedirect(t, b.post("/login/code", url.Values{"code": {f.code(secret)}}), "/")
	if b.cookie == "" || b.cookie == half {
		t.Fatal("the session id was not renewed by the code")
	}
	wantStatus(t, b.get("/users"), http.StatusOK)
	wantRedirect(t, b.get("/login/code"), "/")
	old := &browser{f: f, addr: b.addr, cookie: half}
	wantRedirect(t, old.get("/login/code"), "/login")

	// A half-done login lasts 5 minutes.
	late := f.browser("192.0.2.2")
	wantRedirect(t, late.login("alice", "right horse", ""), "/login/code")
	f.clk.Add(5*time.Minute + time.Second)
	wantRedirect(t, late.post("/login/code", url.Values{"code": {f.code(secret)}}), "/login")

	// A user without TOTP never sees the second page.
	f.addUser("bob", "his pass", []string{f.admins}, false)
	wantRedirect(t, f.browser("192.0.2.3").login("bob", "his pass", ""), "/")
}

// Turning TOTP on or off takes the password and a code, and both count as logins do: a
// stolen session can neither guess codes on the TOTP page nor change TOTP without the
// password. The session it goes on in keeps the start of the login: no new 12 hours.
func TestTOTPChangesNeedPasswordAndCount(t *testing.T) {
	f := newFixture(t)
	id, secret := f.addUser("eve", "her pass", []string{f.admins}, true)
	b := f.browser("192.0.2.60")
	b.loggedIn("eve", "her pass", secret)
	f.clk.Add(30 * time.Second)

	// A right code without the right password: refused, and counted.
	for _, pw := range []string{"", "bad pass"} {
		wantStatus(t, b.post("/totp/off", url.Values{"password": {pw}, "code": {f.code(secret)}}), http.StatusBadRequest)
	}
	// A wrong code with the right password: refused, and counted: the third failure locks.
	wantStatus(t, b.post("/totp/off", url.Values{"password": {"her pass"}, "code": {"000000"}}), http.StatusBadRequest)
	w := b.post("/totp/off", url.Values{"password": {"her pass"}, "code": {f.code(secret)}})
	wantStatus(t, w, http.StatusTooManyRequests)
	if !strings.Contains(w.Body.String(), "Try again in a minute") {
		t.Fatalf("locked on the TOTP page:\n%s", w.Body.String())
	}
	if u, _ := f.user(id); !u.TOTPEnabled {
		t.Fatal("TOTP was turned off")
	}
	wantStatus(t, f.browser("192.0.2.61").login("eve", "her pass", f.code(secret)), http.StatusTooManyRequests)

	// Turning it on takes the password too.
	f.clk.Add(time.Minute)
	nid, _ := f.addUser("nia", "nia pass", []string{f.admins}, false)
	start := f.clk.Now()
	n := f.browser("192.0.2.62")
	wantRedirect(t, n.login("nia", "nia pass", ""), "/")
	mine := pageSecret(t, n.get("/totp").Body.String())
	wantStatus(t, n.post("/totp", url.Values{"password": {"bad pass"}, "code": {f.code(mine)}}), http.StatusBadRequest)
	if u, _ := f.user(nid); u.TOTPEnabled {
		t.Fatal("TOTP was turned on without the password")
	}
	// Kept in use to near the 12 hours, then turned on: the new session ends at the 12
	// hours of the login all the same.
	for f.clk.Now().Sub(start) < lifeLimit-30*time.Minute {
		f.clk.Add(25 * time.Minute)
		wantStatus(t, n.get("/users"), http.StatusOK)
	}
	wantRedirect(t, n.post("/totp", url.Values{"password": {"nia pass"}, "code": {f.code(mine)}}), "/")
	wantStatus(t, n.get("/users"), http.StatusOK)
	f.clk.Add(30 * time.Minute)
	wantRedirect(t, n.get("/users"), "/login")
}

// Wrong codes on the second page count as failed logins of the user, and a right password
// does not clear them: three wrong codes lock the user name, whatever logins they came in.
func TestLoginSecondStepLockout(t *testing.T) {
	f := newFixture(t)
	_, secret := f.addUser("dan", "good pass", []string{f.admins}, true)
	b := f.browser("192.0.2.14")
	for i := 0; i < 2; i++ {
		wantStatus(t, b.login("dan", "good pass", "000000"), http.StatusUnauthorized)
	}
	// A new login: the password is right, but the count goes on.
	c := f.browser("192.0.2.15")
	wantRedirect(t, c.login("dan", "good pass", ""), "/login/code")
	wantStatus(t, c.post("/login/code", url.Values{"code": {"000000"}}), http.StatusUnauthorized)
	// Locked: the second page refuses even the right code, ends the half-done login and
	// says why; the first page refuses too.
	w := c.post("/login/code", url.Values{"code": {f.code(secret)}})
	wantStatus(t, w, http.StatusTooManyRequests)
	if !strings.Contains(w.Body.String(), "Try again in a minute") || c.cookie != "" {
		t.Fatalf("locked on the second page (cookie %q):\n%s", c.cookie, w.Body.String())
	}
	wantStatus(t, f.browser("192.0.2.16").login("dan", "good pass", ""), http.StatusTooManyRequests)
	f.clk.Add(time.Minute)
	f.browser("192.0.2.16").loggedIn("dan", "good pass", secret)
}

// TOTP is optional for every user: without it the password alone logs in, fully. A user
// turns it on from /totp (a secret of the session's own, enabled by a right code) and off
// again with a current code; either way the user's other sessions end.
func TestTOTPOptional(t *testing.T) {
	f := newFixture(t)
	id, _ := f.addUser("bob", "first pass", []string{f.admins}, false)
	b := f.browser("192.0.2.2")

	// The password alone: a whole login (a code typed anyway is not looked at).
	wantRedirect(t, b.login("bob", "first pass", ""), "/")
	for _, p := range []string{"/users", "/groups", "/"} {
		wantStatus(t, b.get(p), http.StatusOK)
	}
	wantRedirect(t, b.get("/login"), "/")
	wantRedirect(t, f.browser("192.0.2.4").post("/login", url.Values{"name": {"bob"}, "password": {"first pass"}, "code": {"123456"}}), "/")

	// The TOTP page shows the secret (base32) and the otpauth URI. The secret is this
	// session's own: nothing is written to the database until it is enabled.
	seq := f.db.Seq()
	w := b.get("/totp")
	wantStatus(t, w, http.StatusOK)
	mine := pageSecret(t, w.Body.String())
	uri := totp.URI("mothership", "bob", mine)
	if !strings.Contains(w.Body.String(), strings.ReplaceAll(uri, "&", "&amp;")) {
		t.Fatalf("the page lacks the URI %s:\n%s", uri, w.Body.String())
	}
	if u, _ := f.user(id); len(u.TOTPSecret) != 0 || u.TOTPEnabled || f.db.Seq() != seq {
		t.Fatalf("the TOTP page changed the database: secret %d bytes, enabled %v", len(u.TOTPSecret), u.TOTPEnabled)
	}
	// The same secret on a second look in this session.
	if again := pageSecret(t, b.get("/totp").Body.String()); string(again) != string(mine) {
		t.Fatal("the secret changed when the page was shown again")
	}

	// A wrong code changes nothing, and the login stays.
	wantStatus(t, b.post("/totp", url.Values{"password": {"first pass"}, "code": {"123456"}}), http.StatusBadRequest)
	wantStatus(t, b.get("/users"), http.StatusOK)

	// A second browser sees a secret of its own.
	other := f.browser("192.0.2.9")
	wantRedirect(t, other.login("bob", "first pass", ""), "/")
	theirs := pageSecret(t, other.get("/totp").Body.String())
	if string(theirs) == string(mine) {
		t.Fatal("two sessions share a TOTP secret")
	}

	// The right code enables TOTP with this session's secret, with a new session id.
	before := b.cookie
	wantRedirect(t, b.post("/totp", url.Values{"password": {"first pass"}, "code": {f.code(mine)}}), "/")
	if b.cookie == "" || b.cookie == before {
		t.Fatal("the session id was not renewed when TOTP was enabled")
	}
	if u, _ := f.user(id); !u.TOTPEnabled || string(u.TOTPSecret) != string(mine) {
		t.Fatal("TOTP is not enabled with the session's secret")
	}
	wantStatus(t, b.get("/users"), http.StatusOK)
	// Now the page says it is on, shows no secret, and offers to turn it off.
	w = b.get("/totp")
	wantStatus(t, w, http.StatusOK)
	if strings.Contains(w.Body.String(), "secret=") || !strings.Contains(w.Body.String(), `action="/totp/off"`) {
		t.Fatalf("the page with TOTP on:\n%s", w.Body.String())
	}

	// The old session id is dead, and so is the other browser's session.
	old := &browser{f: f, addr: b.addr, cookie: before}
	wantRedirect(t, old.get("/users"), "/login")
	kept := other.cookie
	wantRedirect(t, other.get("/totp"), "/login")
	f.clk.Add(30 * time.Second)
	other.cookie = kept
	wantRedirect(t, other.post("/totp", url.Values{"password": {"first pass"}, "code": {f.code(theirs)}}), "/login")
	if u, _ := f.user(id); string(u.TOTPSecret) != string(mine) {
		t.Fatal("the other session's secret was enabled")
	}

	// From now on the password alone is not enough, and only the enabled secret's codes
	// are taken.
	b2 := f.browser("192.0.2.3")
	wantRedirect(t, b2.login("bob", "first pass", ""), "/login/code")
	wantStatus(t, b2.login("bob", "first pass", f.code(theirs)), http.StatusUnauthorized)
	b2.loggedIn("bob", "first pass", mine)

	// Turning it off takes a current code: a wrong one changes nothing.
	f.clk.Add(30 * time.Second)
	wantStatus(t, b.post("/totp/off", url.Values{"password": {"first pass"}, "code": {"000000"}}), http.StatusBadRequest)
	if u, _ := f.user(id); !u.TOTPEnabled {
		t.Fatal("a wrong code turned TOTP off")
	}
	before = b.cookie
	wantRedirect(t, b.post("/totp/off", url.Values{"password": {"first pass"}, "code": {f.code(mine)}}), "/")
	if b.cookie == "" || b.cookie == before {
		t.Fatal("the session id was not renewed when TOTP was turned off")
	}
	if u, _ := f.user(id); u.TOTPEnabled || len(u.TOTPSecret) != 0 {
		t.Fatalf("after turning TOTP off: %+v", u)
	}
	wantStatus(t, b.get("/users"), http.StatusOK)
	wantRedirect(t, b2.get("/users"), "/login") // the other session ended
	wantRedirect(t, f.browser("192.0.2.5").login("bob", "first pass", ""), "/")

	// Without TOTP on, there is nothing to turn off.
	wantStatus(t, b.post("/totp/off", url.Values{"password": {"first pass"}, "code": {f.code(mine)}}), http.StatusConflict)
}

// pageSecret is the TOTP secret the TOTP page shows, from its otpauth URI.
func pageSecret(t *testing.T, body string) []byte {
	t.Helper()
	i := strings.Index(body, "secret=")
	if i < 0 {
		t.Fatalf("no secret on the page:\n%s", body)
	}
	rest := body[i+len("secret="):]
	j := strings.Index(rest, "&")
	if j < 0 {
		t.Fatalf("no end to the secret:\n%s", body)
	}
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(rest[:j])
	if err != nil || len(b) == 0 {
		t.Fatalf("secret %q: %v", rest[:j], err)
	}
	return b
}

func TestCodeNotReused(t *testing.T) {
	f := newFixture(t)
	_, secret := f.addUser("carol", "pass word", []string{f.admins}, true)
	b := f.browser("192.0.2.4")
	code := f.code(secret)
	wantRedirect(t, b.login("carol", "pass word", code), "/")
	wantRedirect(t, b.post("/logout", nil), "/login")

	// The same code again, at once: refused.
	wantStatus(t, b.login("carol", "pass word", code), http.StatusUnauthorized)

	// Kept in totp-last.json (0600), not in the master database: a restart still refuses it.
	fi, err := os.Stat(filepath.Join(f.state, "totp-last.json"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("totp-last.json mode %v", fi.Mode().Perm())
	}
	if di, err := os.Stat(f.state); err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("state directory: %v %v", di.Mode().Perm(), err)
	}
	f.start()
	b = f.browser("192.0.2.4")
	wantStatus(t, b.login("carol", "pass word", code), http.StatusUnauthorized)

	// The next step's code is accepted.
	f.clk.Add(30 * time.Second)
	b.loggedIn("carol", "pass word", secret)
}

func TestCodeLastUnreadable(t *testing.T) {
	f := newFixture(t)
	_, secret := f.addUser("dave", "pass word", []string{f.admins}, true)
	b := f.browser("192.0.2.5")
	code := f.code(secret)
	wantRedirect(t, b.login("dave", "pass word", code), "/")
	// A damaged file: no code from before the restart is taken; a later one is.
	if err := os.WriteFile(filepath.Join(f.state, "totp-last.json"), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.start()
	b = f.browser("192.0.2.5")
	wantStatus(t, b.login("dave", "pass word", code), http.StatusUnauthorized)
	f.clk.Add(30 * time.Second)
	wantStatus(t, b.login("dave", "pass word", f.code(secret)), http.StatusUnauthorized)
	f.clk.Add(30 * time.Second)
	b.loggedIn("dave", "pass word", secret)
}

func TestLockoutUser(t *testing.T) {
	f := newFixture(t)
	_, secret := f.addUser("amy", "good pass", []string{f.admins}, true)
	b := f.browser("192.0.2.6")
	for i := 0; i < 3; i++ {
		wantStatus(t, b.login("amy", "bad pass", f.code(secret)), http.StatusUnauthorized)
	}
	// Locked: refused even with the right password and code, from any address.
	for _, addr := range []string{"192.0.2.6", "198.51.100.7"} {
		w := f.browser(addr).login("amy", "good pass", f.code(secret))
		wantStatus(t, w, http.StatusTooManyRequests)
		if !strings.Contains(w.Body.String(), "Try again in a minute") {
			t.Fatalf("the refusal does not say why:\n%s", w.Body.String())
		}
	}
	// Other users are not locked.
	_, s2 := f.addUser("frank", "his pass", []string{f.admins}, true)
	f.browser("192.0.2.6").loggedIn("frank", "his pass", s2)

	f.clk.Add(59 * time.Second)
	wantStatus(t, b.login("amy", "good pass", f.code(secret)), http.StatusTooManyRequests)
	f.clk.Add(time.Second)
	b.loggedIn("amy", "good pass", secret)
}

func TestLockoutWrongTOTPCounts(t *testing.T) {
	f := newFixture(t)
	_, secret := f.addUser("bob", "good pass", []string{f.admins}, true)
	b := f.browser("192.0.2.12")
	for i := 0; i < 3; i++ {
		wantStatus(t, b.login("bob", "good pass", "000000"), http.StatusUnauthorized)
	}
	wantStatus(t, b.login("bob", "good pass", f.code(secret)), http.StatusTooManyRequests)
}

func TestLockoutSuccessClears(t *testing.T) {
	f := newFixture(t)
	_, secret := f.addUser("cat", "good pass", []string{f.admins}, true)
	b := f.browser("192.0.2.13")
	for i := 0; i < 2; i++ {
		wantStatus(t, b.login("cat", "bad pass", ""), http.StatusUnauthorized)
	}
	b.loggedIn("cat", "good pass", secret)
	for i := 0; i < 2; i++ {
		wantStatus(t, b.login("cat", "bad pass", ""), http.StatusUnauthorized)
	}
	f.clk.Add(30 * time.Second)
	b.loggedIn("cat", "good pass", secret)
}

func TestLockoutUserWindow(t *testing.T) {
	f := newFixture(t)
	_, secret := f.addUser("gina", "good pass", []string{f.admins}, true)
	b := f.browser("192.0.2.8")
	// Three failures spread over more than 15 minutes do not lock.
	for i := 0; i < 3; i++ {
		wantStatus(t, b.login("gina", "bad pass", ""), http.StatusUnauthorized)
		f.clk.Add(8 * time.Minute)
	}
	b.loggedIn("gina", "good pass", secret)
}

func TestLockoutAddress(t *testing.T) {
	f := newFixture(t)
	_, secret := f.addUser("hank", "good pass", []string{f.admins}, true)
	bad := f.browser("203.0.113.9")
	// 20 failures from one address, over many names (none reaching 3).
	for i := 0; i < 20; i++ {
		name := "u" + string(rune('a'+i%10)) // each twice
		if i == 3 {
			name = "hank"
		}
		wantStatus(t, bad.login(name, "guess", ""), http.StatusUnauthorized)
	}
	if bad.login("hank", "good pass", f.code(secret)).Code != http.StatusTooManyRequests {
		t.Fatal("the address is not locked after 20 failures")
	}
	// hank had only 2 failures: from another address the login works.
	f.browser("198.51.100.10").loggedIn("hank", "good pass", secret)
	f.clk.Add(59 * time.Second)
	wantStatus(t, bad.login("hank", "good pass", f.code(secret)), http.StatusTooManyRequests)
	f.clk.Add(time.Second)
	bad.loggedIn("hank", "good pass", secret)
}

func TestLockoutIPv6Slash64(t *testing.T) {
	f := newFixture(t)
	_, secret := f.addUser("ida", "good pass", []string{f.admins}, true)
	for i := 0; i < 20; i++ {
		addr := "2001:db8:1:2::1"
		if i%2 == 1 {
			addr = "2001:db8:1:2::ffff"
		}
		done, ok := f.srv.attempt("n"+string(rune('a'+i)), addr)
		if !ok {
			t.Fatalf("attempt %d refused", i+1)
		}
		done(failed)
	}
	for _, addr := range []string{"2001:db8:1:2::1", "2001:db8:1:2::ffff", "2001:db8:1:2:5::9"} {
		wantStatus(t, f.browser(addr).login("ida", "good pass", f.code(secret)), http.StatusTooManyRequests)
	}
	f.browser("2001:db8:1:3::1").loggedIn("ida", "good pass", secret)
}

func TestLockoutConcurrent(t *testing.T) {
	f := newFixture(t)
	// Two failures, then two attempts at once: only one may go on, or the third and a
	// fourth guess would both be checked.
	for i := 0; i < 2; i++ {
		done, ok := f.srv.attempt("olga", "192.0.2.30")
		if !ok {
			t.Fatalf("attempt %d refused", i+1)
		}
		done(failed)
	}
	done, ok := f.srv.attempt("olga", "192.0.2.31")
	if !ok {
		t.Fatal("the third attempt refused")
	}
	if _, ok := f.srv.attempt("olga", "192.0.2.32"); ok {
		t.Fatal("a fourth attempt went on while the third was being checked")
	}
	done(passed) // the third was right: the user's count starts again
	if done, ok := f.srv.attempt("olga", "192.0.2.32"); !ok {
		t.Fatal("refused after a success")
	} else {
		done(passed)
	}
	// The same for an address: 19 failures, then two at once.
	for i := 0; i < 19; i++ {
		done, ok := f.srv.attempt("n"+string(rune('a'+i)), "203.0.113.40")
		if !ok {
			t.Fatalf("address attempt %d refused", i+1)
		}
		done(failed)
	}
	done, ok = f.srv.attempt("zed", "203.0.113.40")
	if !ok {
		t.Fatal("the 20th attempt refused")
	}
	if _, ok := f.srv.attempt("zoe", "203.0.113.40"); ok {
		t.Fatal("a 21st attempt went on while the 20th was being checked")
	}
	done(passed) // a success does not clear the address's count: one more failure locks it
	done, ok = f.srv.attempt("zoe", "203.0.113.40")
	if !ok {
		t.Fatal("refused with 19 failures")
	}
	done(failed)
	if _, ok := f.srv.attempt("amy", "203.0.113.40"); ok {
		t.Fatal("an address's count was cleared by a success")
	}
}

func TestSessionIdle(t *testing.T) {
	f := newFixture(t)
	_, secret := f.addUser("ivan", "his pass", []string{f.admins}, true)
	b := f.browser("192.0.2.11")
	b.loggedIn("ivan", "his pass", secret)
	f.clk.Add(29 * time.Minute)
	wantStatus(t, b.get("/users"), http.StatusOK) // use keeps it alive
	f.clk.Add(29 * time.Minute)
	wantStatus(t, b.get("/users"), http.StatusOK)
	f.clk.Add(31 * time.Minute)
	wantRedirect(t, b.get("/users"), "/login")
	f.clk.Add(time.Second)
	wantRedirect(t, b.get("/users"), "/login") // gone, not revived
}

func TestSessionMax(t *testing.T) {
	f := newFixture(t)
	_, secret := f.addUser("judy", "her pass", []string{f.admins}, true)
	b := f.browser("192.0.2.12")
	b.loggedIn("judy", "her pass", secret)
	for i := 0; i < 12*3-1; i++ { // used every 20 minutes for 11 h 40 min
		f.clk.Add(20 * time.Minute)
		wantStatus(t, b.get("/users"), http.StatusOK)
	}
	f.clk.Add(19 * time.Minute) // 11 h 59 min
	wantStatus(t, b.get("/users"), http.StatusOK)
	f.clk.Add(2 * time.Minute) // 12 h 1 min
	wantRedirect(t, b.get("/users"), "/login")
}

func TestOriginChecked(t *testing.T) {
	f := newFixture(t)
	_, secret := f.addUser("kate", "her pass", []string{f.admins}, true)
	b := f.browser("192.0.2.13")
	form := url.Values{"name": {"kate"}, "password": {"her pass"}, "code": {f.code(secret)}}
	for _, origin := range []string{"", "https://evil.test", "http://" + host, "null"} {
		wantStatus(t, b.do("POST", "/login", origin, form), http.StatusForbidden)
	}
	// The second page too.
	wantRedirect(t, b.login("kate", "her pass", ""), "/login/code")
	for _, origin := range []string{"", "https://evil.test"} {
		wantStatus(t, b.do("POST", "/login/code", origin, url.Values{"code": {f.code(secret)}}), http.StatusForbidden)
	}
	b.loggedIn("kate", "her pass", secret)

	newUser := url.Values{"name": {"mallory"}, "password": {"a new password"}, "again": {"a new password"}}
	for _, origin := range []string{"", "https://evil.test"} {
		wantStatus(t, b.do("POST", "/users", origin, newUser), http.StatusForbidden)
		wantStatus(t, b.do("POST", "/groups", origin, url.Values{"name": {"g"}}), http.StatusForbidden)
		wantStatus(t, b.do("POST", "/logout", origin, nil), http.StatusForbidden)
		wantStatus(t, b.do("POST", "/totp", origin, url.Values{"code": {"123456"}}), http.StatusForbidden)
		wantStatus(t, b.do("POST", "/totp/off", origin, url.Values{"code": {"123456"}}), http.StatusForbidden)
	}
	f.db.View(func(v *store.View) {
		if _, ok := v.UserByName("mallory"); ok {
			t.Fatal("a cross-site form created a user")
		}
	})
	wantStatus(t, b.get("/users"), http.StatusOK) // the logout was refused
	// GET never changes anything: a form sent with GET is not a route.
	if w := b.get("/users/x/delete"); w.Code == http.StatusOK || w.Code == http.StatusSeeOther {
		t.Fatalf("GET of a change answered %d", w.Code)
	}
}

func TestLogoutEndsSession(t *testing.T) {
	f := newFixture(t)
	_, secret := f.addUser("leo", "his pass", []string{f.admins}, true)
	b := f.browser("192.0.2.14")
	b.loggedIn("leo", "his pass", secret)
	kept := b.cookie
	w := b.post("/logout", nil)
	wantRedirect(t, w, "/login")
	if b.cookie != "" {
		t.Fatal("the cookie was not cleared")
	}
	// The old id is dead on the server, whatever a browser kept.
	old := &browser{f: f, addr: b.addr, cookie: kept}
	wantRedirect(t, old.get("/users"), "/login")
}

func TestCookieAttributes(t *testing.T) {
	f := newFixture(t)
	_, secret := f.addUser("mia", "her pass", []string{f.admins}, true)
	w := f.browser("192.0.2.15").login("mia", "her pass", f.code(secret))
	var c *http.Cookie
	for _, x := range w.Result().Cookies() {
		if x.Name == "__Host-mothership" {
			c = x
		}
	}
	if c == nil {
		t.Fatal("no __Host-mothership cookie")
	}
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
		t.Fatalf("cookie %+v", c)
	}
	if len(c.Value) < 43 { // 32 random bytes, encoded
		t.Fatalf("session id %q is short", c.Value)
	}
}

func TestLoginOverTLS(t *testing.T) {
	f := newFixture(t)
	_, secret := f.addUser("noah", "his pass", []string{f.admins}, true)
	ts := httptest.NewTLSServer(f.h)
	defer ts.Close()
	jar, _ := cookiejar.New(nil)
	c := ts.Client()
	c.Jar = jar
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.Transport.(*http.Transport).TLSClientConfig.MinVersion = tls.VersionTLS13
	c.Transport = guardtest.Transport{Transport: c.Transport.(*http.Transport)}

	post := func(path string, form url.Values, to string) {
		req, _ := http.NewRequest("POST", ts.URL+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", ts.URL)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if got := guardtest.Next(resp.StatusCode, resp.Header, string(b)); got != to {
			t.Fatalf("%s: %d to %q, want %q", path, resp.StatusCode, got, to)
		}
	}
	post("/login", url.Values{"name": {"noah"}, "password": {"his pass"}}, "/login/code")
	post("/login/code", url.Values{"code": {f.code(secret)}}, "/")
	resp, err := c.Get(ts.URL + "/users")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "noah") {
		t.Fatalf("users page over TLS: %d\n%s", resp.StatusCode, body)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Fatalf("no Content-Security-Policy: %q", csp)
	}
}

func TestStaticFiles(t *testing.T) {
	f := newFixture(t)
	b := f.browser("192.0.2.16")
	for _, p := range []string{"/static/app.css", "/static/logo.svg", "/static/favicon.svg"} {
		wantStatus(t, b.get(p), http.StatusOK)
	}
	w := b.get("/login")
	wantStatus(t, w, http.StatusOK)
	for _, want := range []string{`name="name"`, `name="password"`, "/static/logo.svg"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Fatalf("login page lacks %s", want)
		}
	}
	if strings.Contains(w.Body.String(), `name="code"`) {
		t.Fatal("the first login page asks for the code: that is the second page's")
	}
}

// The sweep of the limiter's maps runs at most once in 30 s, however many attempts come.
func TestLimiterSweepBounded(t *testing.T) {
	f := newFixture(t)
	fill := func() {
		f.srv.mu.Lock()
		defer f.srv.mu.Unlock()
		old := f.clk.Now().Add(-failWindow - time.Second)
		for i := 0; i < 20000; i++ {
			f.srv.limits.fails["a:"+strconv.Itoa(i)] = []time.Time{old}
		}
	}
	size := func() int {
		f.srv.mu.Lock()
		defer f.srv.mu.Unlock()
		return len(f.srv.limits.fails)
	}
	sweeps := func() int {
		f.srv.mu.Lock()
		defer f.srv.mu.Unlock()
		return f.srv.limits.sweeps
	}
	try := func() {
		done, ok := f.srv.attempt("amy", "192.0.2.9")
		if !ok {
			t.Fatal("attempt refused")
		}
		done(passed)
	}
	fill()
	try() // the first sweep: every expired entry goes
	if sweeps() != 1 || size() != 0 {
		t.Fatalf("after the first attempt: %d sweeps, %d entries", sweeps(), size())
	}
	fill()
	for i := 0; i < 5; i++ {
		f.clk.Add(5 * time.Second)
		try()
	}
	if sweeps() != 1 || size() < 20000 {
		t.Fatalf("within 30 s: %d sweeps, %d entries", sweeps(), size())
	}
	f.clk.Add(5 * time.Second)
	try()
	if sweeps() != 2 || size() != 0 {
		t.Fatalf("after 30 s: %d sweeps, %d entries", sweeps(), size())
	}
}

// Logins from ::1 (the request's address is "[::1]:40000") count against ::1's /64 and
// against the user name, as over IPv4.
func TestLoginLockoutOverIPv6(t *testing.T) {
	t.Run("user name", func(t *testing.T) {
		f := newFixture(t)
		_, secret := f.addUser("jan", "good pass", []string{f.admins}, true)
		bad := f.browser("::1")
		for i := 0; i < 3; i++ {
			wantStatus(t, bad.login("jan", "bad pass", f.code(secret)), http.StatusUnauthorized)
		}
		// locked from every address, over IPv4 too
		wantStatus(t, bad.login("jan", "good pass", f.code(secret)), http.StatusTooManyRequests)
		wantStatus(t, f.browser("198.51.100.7").login("jan", "good pass", f.code(secret)), http.StatusTooManyRequests)
		f.clk.Add(time.Minute)
		bad.loggedIn("jan", "good pass", secret)
	})
	t.Run("source", func(t *testing.T) {
		f := newFixture(t)
		_, secret := f.addUser("jan", "good pass", []string{f.admins}, true)
		bad := f.browser("::1")
		// 20 failures over many names (none reaching 3) lock ::1 and the rest of its /64
		for i := 0; i < 20; i++ {
			wantStatus(t, bad.login("v"+strconv.Itoa(i), "guess", ""), http.StatusUnauthorized)
		}
		wantStatus(t, bad.login("jan", "good pass", f.code(secret)), http.StatusTooManyRequests)
		wantStatus(t, f.browser("::2").login("jan", "good pass", f.code(secret)), http.StatusTooManyRequests)
		// another source is in
		f.browser("198.51.100.10").loggedIn("jan", "good pass", secret)
		f.clk.Add(time.Minute)
		bad.loggedIn("jan", "good pass", secret)
	})
}
