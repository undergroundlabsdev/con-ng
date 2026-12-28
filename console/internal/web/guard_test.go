// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/connlimit"
	"con-ng/console/internal/guard"
	"con-ng/console/internal/guard/guardtest"
)

// What is done with a stolen cookie, and that our own pages still work: package guard.

// thief sends requests with what it is given and nothing else.
type thief struct {
	f            *fixture
	cookie, key  string
	origin, sent string // Origin, "" for none; body
}

func (f *fixture) thief(t *testing.T) *thief {
	t.Helper()
	c := f.client.Jar.Cookies(mustURL(f.ts.URL))
	if len(c) != 1 {
		t.Fatalf("cookies: %v", c)
	}
	return &thief{f: f, cookie: c[0].Value, origin: f.ts.URL}
}

func (th *thief) do(method, target string, h ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, th.f.ts.URL+target, strings.NewReader(th.sent))
	r.RequestURI = target // as a browser asks
	r.RemoteAddr = "192.0.2.66:4000"
	if th.cookie != "" {
		r.AddCookie(&http.Cookie{Name: cookieName, Value: th.cookie})
	}
	if th.key != "" {
		r.Header.Set(guard.KeyHeader, th.key)
	}
	if th.origin != "" {
		r.Header.Set("Origin", th.origin)
	}
	for i := 0; i < len(h); i += 2 {
		r.Header.Set(h[i], h[i+1])
	}
	w := httptest.NewRecorder()
	th.f.ts.Config.Handler.ServeHTTP(w, r)
	return w
}

// routes are the service's, from its source.
func routes(t *testing.T) (all [][2]string) {
	t.Helper()
	src, err := os.ReadFile("web.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`mux\.HandleFunc\("([A-Z]+) ([^"]+)"`).FindAllStringSubmatch(string(src), -1) {
		p := strings.NewReplacer("{$}", "", "{n}", "3", "{id}", "1", "{day}", "2026-01-02", "{name}", "bob", "{kind}", "rootfs").Replace(m[2])
		all = append(all, [2]string{m[1], p})
	}
	if len(all) < 80 {
		t.Fatalf("only %d routes found", len(all))
	}
	return all
}

func loader(w *httptest.ResponseRecorder) bool {
	return strings.Contains(w.Body.String(), ` data-guard="load"></script>`) && w.Header().Get(guard.KeyHeader) == ""
}

// The cookie alone opens nothing, on any route; nor does the key alone, or another login's.
func TestCookieAloneOpensNothing(t *testing.T) {
	f := setup(t)
	if err := f.srv.Users.SetPassword("bob", "bob's password", auth.RoleUser); err != nil {
		t.Fatal(err)
	}
	f.loginAs(t, "bob", "bob's password")
	bob := f.thief(t)
	f.login(t)
	mine := f.thief(t)
	key, bobs := f.srv.Guard.Key(mine.cookie), f.srv.Guard.Key(bob.cookie)
	used, _ := f.srv.Guard.Ticket(mine.cookie, "admin", "GET", "/")
	mine.do("GET", "/?ticket="+used)
	for _, rt := range append(routes(t), [2]string{"GET", "/nothing-here"}, [2]string{"GET", "/api/nothing"}, [2]string{"POST", "/nothing"}, [2]string{"HEAD", "/"}) {
		method, path := rt[0], rt[1]
		if path == "/login" || path == "/logout" {
			continue
		}
		for what, th := range map[string]*thief{"the cookie alone": {cookie: mine.cookie}, "the key alone": {key: key},
			"another login's key": {cookie: mine.cookie, key: bobs}, "a used ticket": {cookie: mine.cookie, sent: "ticket"}, "nothing": {}} {
			th.f, th.origin = f, f.ts.URL
			target := path
			if th.sent != "" {
				target, th.sent = path+"?ticket="+used, ""
			}
			w := th.do(method, target)
			ok := false
			switch {
			case path == "/api/settings/backup" || method == "GET" && (strings.HasPrefix(path, "/api/recovery/files/") || strings.Contains(path, "/snapshots/")):
				ok = w.Code == 401 && loader(w)
			case strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/ws/"):
				ok = w.Code == 401 && strings.TrimSpace(w.Body.String()) == "not logged in"
			case method == "GET" || method == "HEAD":
				ok = w.Code == 200 && loader(w)
			default:
				ok = w.Code == 303 && w.Header().Get("Location") == "/login"
			}
			if !ok {
				t.Errorf("%s %s with %s: %d %.80s", method, path, what, w.Code, w.Body)
			}
		}
	}
	// And the login is still good for its owner.
	if resp, _ := f.get(t, "/api/me"); resp.StatusCode != http.StatusOK {
		t.Errorf("the owner afterwards: %d", resp.StatusCode)
	}
}

// The loader page tells nobody whether a login exists.
func TestLoaderIsTheSameForEverybody(t *testing.T) {
	f := setup(t)
	f.login(t)
	with := f.thief(t).do("GET", "/port/3")
	without := (&thief{f: f}).do("GET", "/port/3")
	if with.Code != without.Code || !bytes.Equal(with.Body.Bytes(), without.Body.Bytes()) {
		t.Errorf("%d and %d:\n%s\n%s", with.Code, without.Code, with.Body, without.Body)
	}
	for k := range with.Header() {
		if a, b := with.Header().Get(k), without.Header().Get(k); a != b {
			t.Errorf("%s: %q and %q", k, a, b)
		}
	}
}

// Each proof opens what it is for.
func TestProofsOpen(t *testing.T) {
	f := setup(t)
	f.login(t)
	th := f.thief(t)
	key := f.srv.Guard.Key(th.cookie)
	ticket := func(method, target string) string {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"method": method, "target": target})
		a := &thief{f: f, cookie: th.cookie, key: key, origin: f.ts.URL, sent: string(b)}
		w := a.do("POST", "/api/ticket", "Content-Type", "application/json")
		var got struct{ Ticket string }
		if json.Unmarshal(w.Body.Bytes(), &got); w.Code != 200 || len(got.Ticket) != 64 {
			t.Fatalf("no ticket: %d %s", w.Code, w.Body)
		}
		return got.Ticket
	}
	if w := th.do("GET", "/api/me", guard.KeyHeader, key); w.Code != 200 {
		t.Errorf("the header: %d", w.Code)
	}
	for path, want := range map[string]string{"/": `id="strip"`, "/port/3": `data-port="3"`, "/password": "new password", "/api/settings/backup": ""} {
		id := ticket("GET", path)
		if w := th.do("GET", path+"?ticket="+id); w.Code != 200 || loader(w) || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s with a ticket: %d", path, w.Code)
		} else if strings.Contains(w.Body.String(), id) {
			t.Errorf("%s: its ticket is in the answer", path)
		}
		if w := th.do("GET", path+"?ticket="+id); !loader(w) {
			t.Errorf("%s with the ticket again: %d", path, w.Code)
		}
	}
	// Whoever is logged in goes on from the login page, by a ticket for it.
	if w := th.do("GET", "/login?ticket="+ticket("GET", "/login")); w.Code != 303 || w.Header().Get("Location") != "/" {
		t.Errorf("the login page with a ticket: %d", w.Code)
	}
	if w := th.do("GET", "/login"); w.Code != 200 || !strings.Contains(w.Body.String(), "Log in") {
		t.Errorf("the login page with the cookie alone: %d", w.Code)
	}
	// A form.
	form := url.Values{"current": {"wrong"}, "new": {"another password"}, "again": {"another password"}}.Encode()
	send := *th
	send.sent = form
	if w := send.do("POST", "/password?ticket="+ticket("POST", "/password"), "Content-Type", "application/x-www-form-urlencoded"); w.Code != 401 || !strings.Contains(w.Body.String(), "current") {
		t.Errorf("a form with a ticket: %d %s", w.Code, w.Body)
	}
	// A ticket is not given for the cookie alone, nor to another site's page.
	ask := *th
	ask.sent = `{"method":"GET","target":"/"}`
	if w := ask.do("POST", "/api/ticket"); w.Code != 401 {
		t.Errorf("a ticket for the cookie alone: %d", w.Code)
	}
	ask.key, ask.origin = key, "https://unit.test:9443"
	if w := ask.do("POST", "/api/ticket"); w.Code != 403 {
		t.Errorf("a ticket for another port's page: %d", w.Code)
	}
}

func (f *fixture) socketAs(t *testing.T, cookie string, protocols ...string) (*websocket.Conn, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h := http.Header{"Origin": {f.ts.URL}, "Cookie": {cookieName + "=" + cookie}}
	c, resp, err := websocket.Dial(ctx, strings.Replace(f.ts.URL, "https://", "wss://", 1)+"/ws/port/1",
		&websocket.DialOptions{HTTPClient: &http.Client{Transport: f.client.Transport}, HTTPHeader: h, Subprotocols: protocols})
	if err != nil {
		return nil, resp.StatusCode
	}
	t.Cleanup(func() { c.CloseNow() })
	return c, resp.StatusCode
}

func TestTerminalNeedsTheKey(t *testing.T) {
	f := setup(t)
	f.login(t)
	cookie := f.thief(t).cookie
	key := f.srv.Guard.Key(cookie)
	f.client.Transport = f.client.Transport.(guardtest.Transport).Transport // it adds no key
	if c, code := f.socketAs(t, cookie); c != nil || code != 401 {
		t.Errorf("the cookie alone: %d", code)
	}
	if c, code := f.socketAs(t, cookie, "con-ng", "key."+f.srv.Guard.Key("x")); c != nil || code != 401 {
		t.Errorf("a wrong key: %d", code)
	}
	c, code := f.socketAs(t, cookie, "con-ng", "key."+key)
	if c == nil {
		t.Fatalf("with the key: %d", code)
	}
	if c.Subprotocol() != "con-ng" {
		t.Errorf("answered with the subprotocol %q", c.Subprotocol())
	}
}

// A new login, and a change of the password, give a new pair; the old one is over.
func TestNewLoginNewKey(t *testing.T) {
	f := setup(t)
	f.login(t)
	old := f.thief(t)
	old.key = f.srv.Guard.Key(old.cookie)
	resp, _ := f.post(t, "/password", url.Values{"current": {"the right password"}, "new": {"another one"}, "again": {"another one"}}, f.ts.URL)
	now := f.thief(t)
	now.key = resp.Header.Get(guard.KeyHeader)
	if now.cookie == old.cookie || now.key == old.key {
		t.Error("the same pair")
	}
	if w := old.do("GET", "/api/me"); w.Code != 401 {
		t.Errorf("the old pair: %d", w.Code)
	}
	if w := now.do("GET", "/api/me"); w.Code != 200 {
		t.Errorf("the new pair: %d", w.Code)
	}
	mixed := *now
	mixed.key = old.key
	if w := mixed.do("GET", "/api/me"); w.Code != 401 {
		t.Errorf("the new cookie with the old key: %d", w.Code)
	}
}

// Whoever must change the password gets there by a ticket.
func TestMustChangeByTicket(t *testing.T) {
	f := setupWith(t, func(s *auth.Store) {
		if _, err := s.MakeDefault(); err != nil {
			t.Fatal(err)
		}
	})
	resp, body := f.post(t, "/login", url.Values{"name": {"admin"}, "password": {"admin"}}, f.ts.URL)
	if next(resp, body) != "/password" {
		t.Fatalf("login: %s", body)
	}
	th := f.thief(t)
	th.key, th.sent = f.srv.Guard.Key(th.cookie), `{"method":"GET","target":"/password"}`
	w := th.do("POST", "/api/ticket")
	var got struct{ Ticket string }
	json.Unmarshal(w.Body.Bytes(), &got)
	th.key, th.sent = "", ""
	if w := th.do("GET", "/password?ticket="+got.Ticket); w.Code != 200 || loader(w) {
		t.Errorf("the password page: %d %s", w.Code, w.Body)
	}
}

// With the cookie alone a login is not ended, by another port's page or by our own.
func TestLogoutNeedsTheKey(t *testing.T) {
	f := setup(t)
	f.login(t)
	th := f.thief(t)
	key := f.srv.Guard.Key(th.cookie)
	th.origin = "https://unit.test:9443"
	if w := th.do("POST", "/logout"); w.Header().Get("Set-Cookie") != "" {
		t.Error("another port's page took the cookie away")
	}
	th.origin = f.ts.URL
	if w := th.do("POST", "/logout"); w.Code != 303 || !strings.Contains(w.Header().Get("Set-Cookie"), "Max-Age=0") {
		t.Errorf("our page without a key: %d, %q", w.Code, w.Header().Get("Set-Cookie"))
	}
	th.key = key
	if w := th.do("GET", "/api/me"); w.Code != 200 {
		t.Fatalf("the login was ended: %d", w.Code)
	}
	if w := th.do("POST", "/logout"); w.Code != 303 {
		t.Errorf("the logout: %d", w.Code)
	}
	if w := th.do("GET", "/api/me"); w.Code != 401 {
		t.Errorf("after the logout: %d", w.Code)
	}
}

// The record says once for a login that its cookie came without the key, and not for one that
// has just begun, nor for a page's address (a bookmark, a typed address).
func TestLoneCookieRecorded(t *testing.T) {
	f := setup(t)
	now := time.Now()
	f.srv.Sessions = auth.NewSessionsAt(time.Hour, func() time.Time { return now })
	f.login(t)
	th := f.thief(t)
	lines := func() int {
		b, _ := os.ReadFile(f.srv.AuditPath)
		if strings.Contains(string(b), th.cookie) || strings.Contains(string(b), f.srv.Guard.Key(th.cookie)) {
			t.Error("a secret is in the record")
		}
		return strings.Count(string(b), "the login cookie of admin came without its key, from 192.0.2.66: refused")
	}
	th.do("GET", "/api/ports")
	if lines() != 0 {
		t.Error("told of a login that has just begun")
	}
	now = now.Add(time.Minute)
	th.do("GET", "/")
	th.do("GET", "/api/settings/backup")
	(&thief{f: f, cookie: "nobody's"}).do("GET", "/api/ports")
	if lines() != 0 {
		t.Error("told of a page's address, or of a cookie that is nobody's")
	}
	for range 3 {
		th.do("GET", "/api/ports")
	}
	if n := lines(); n != 1 {
		t.Errorf("%d lines", n)
	}
	if resp, _ := f.get(t, "/api/me"); resp.StatusCode != 200 {
		t.Error("the login was ended")
	}
}

// A stolen cookie does not buy the room kept for who is logged in.
func TestCookieAloneIsNotKnown(t *testing.T) {
	f := setup(t)
	f.login(t)
	cookie := f.thief(t).cookie
	known := func(kept bool, key string) (got bool) {
		f.srv.WasLoggedIn = func(context.Context) bool { return kept }
		r := httptest.NewRequest("GET", "/static/app.css", nil)
		r.AddCookie(&http.Cookie{Name: cookieName, Value: cookie})
		r.Header.Set(guard.KeyHeader, key)
		f.srv.Guard.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = f.srv.known(r) })).ServeHTTP(httptest.NewRecorder(), r)
		return got
	}
	if known(false, "") {
		t.Error("the cookie alone is known")
	}
	if !known(true, "") || !known(false, f.srv.Guard.Key(cookie)) {
		t.Error("who is logged in is not known")
	}
	if connlimit.Kept(context.Background()) {
		t.Error("kept without a connection")
	}
}

// Nothing that reaches the other ports of this name, on any kind of answer.
func TestGuardHeaders(t *testing.T) {
	f := setup(t)
	f.login(t)
	for _, p := range []string{"/", "/login", "/port/1", "/api/ports", "/static/app.css", "/nothing"} {
		resp, _ := f.get(t, p)
		for k, want := range map[string]string{"X-Frame-Options": "DENY", "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin",
			"Origin-Agent-Cluster": "?1", "Strict-Transport-Security": "", "Clear-Site-Data": ""} {
			if got := resp.Header.Get(k); got != want {
				t.Errorf("%s: %s: %q", p, k, got)
			}
		}
	}
}

// Another browser's jar: a second login beside the first keeps its own key.
func TestTwoBrowsers(t *testing.T) {
	f := setup(t)
	f.login(t)
	first := f.client.Jar
	f.client.Jar, _ = cookiejar.New(nil)
	f.login(t)
	second := f.client.Jar
	for i, jar := range []http.CookieJar{first, second, first} {
		f.client.Jar = jar
		if resp, _ := f.get(t, "/api/me"); resp.StatusCode != 200 {
			t.Errorf("%d: %d", i, resp.StatusCode)
		}
	}
}
