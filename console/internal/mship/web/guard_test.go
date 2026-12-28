// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/guard"
	"con-ng/console/internal/guard/guardtest"
	"con-ng/console/internal/mship/store"

	"github.com/coder/websocket"
)

// raw sends a request with the cookie, and the key if one is given, and nothing else.
func (f *fixture) raw(method, target, cookie, key, origin, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://"+host+target, strings.NewReader(body))
	r.RequestURI = target // as a browser asks
	r.RemoteAddr = "192.0.2.66:4000"
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: cookieName, Value: cookie})
	}
	if key != "" {
		r.Header.Set(guard.KeyHeader, key)
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w
}

const ours = "https://" + host

func (f *fixture) ticket(t *testing.T, cookie, method, target string) string {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"method": method, "target": target})
	w := f.raw("POST", "/api/ticket", cookie, f.srv.guard.Key(cookie), ours, string(b))
	var got struct{ Ticket string }
	if json.Unmarshal(w.Body.Bytes(), &got); w.Code != 200 || len(got.Ticket) != 64 {
		t.Fatalf("no ticket: %d %s", w.Code, w.Body)
	}
	return got.Ticket
}

// The cookie alone opens nothing, on any route.
func TestCookieAloneOpensNothing(t *testing.T) {
	l := newChangeLab(t)
	f := l.fixture
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	all := regexp.MustCompile(`mux\.HandleFunc\("([A-Z]+) ([^"]+)"`).FindAllStringSubmatch(string(src), -1)
	if len(all) < 60 {
		t.Fatalf("only %d routes found", len(all))
	}
	cookie := l.alice.cookie
	other := f.browser("192.0.2.78")
	other.login("boss", "the boss's password", "")
	before := l.marks()
	for _, rt := range all {
		method := rt[1]
		path := strings.NewReplacer("{$}", "", "{n}", "1", "/d/{id}", "/d/"+l.device, "/b/{id}", "/b/"+l.branch, "{id}", l.id).Replace(rt[2])
		if path == "/login" || path == "/logout" {
			continue
		}
		for what, key := range map[string]string{"the cookie alone": "", "another login's key": f.srv.guard.Key(other.cookie)} {
			w := f.raw(method, path, cookie, key, ours, "x=y")
			body := w.Body.String()
			ok := false
			switch {
			case strings.HasPrefix(path, "/api/"), strings.HasPrefix(path, "/ws/"):
				ok = w.Code == 401 && strings.Contains(body, "not logged in")
			case method == "GET":
				ok = guardtest.Next(w.Code, w.Header(), body) == "/login"
			case path == "/login/code" || path == "/totp" || path == "/totp/off":
				ok = w.Code == 303 && w.Header().Get("Location") == "/login"
			default:
				ok = w.Code == 401
			}
			if !ok {
				t.Errorf("%s %s with %s: %d %.80s", method, path, what, w.Code, body)
			}
		}
	}
	if now := l.marks(); now != before {
		t.Errorf("something was changed: %v after %v", now, before)
	}
	if with, without := f.raw("GET", "/users", cookie, "", "", ""), f.raw("GET", "/users", "", "", "", ""); with.Body.String() != without.Body.String() {
		t.Error("the loader page tells of a login")
	}
	if w := f.raw("GET", "/users", cookie, f.srv.guard.Key(cookie), "", ""); w.Code != 200 {
		t.Errorf("with the key: %d", w.Code)
	}
}

// Pages, forms and the login page by tickets; a login waiting for its code and a user who must
// change the password have them too.
func TestTicketsOpenPages(t *testing.T) {
	f := newFixture(t)
	f.addUser("amy", "amy's password", []string{f.admins}, false)
	_, secret := f.addUser("tom", "tom's password", nil, true)
	b := f.browser("192.0.2.1")
	b.login("amy", "amy's password", "")
	page := func(cookie, path string) *httptest.ResponseRecorder {
		t.Helper()
		return f.raw("GET", path+"?ticket="+f.ticket(t, cookie, "GET", path), cookie, "", "", "")
	}
	for _, p := range []string{"/", "/users", "/totp", "/password"} {
		if w := page(b.cookie, p); w.Code != 200 || next(w) != "" {
			t.Errorf("%s: %d %s", p, w.Code, next(w))
		}
	}
	if w := page(b.cookie, "/login"); w.Code != 303 || w.Header().Get("Location") != "/" {
		t.Errorf("the login page with a ticket: %d", w.Code)
	}
	if w := f.raw("GET", "/login", b.cookie, "", "", ""); w.Code != 200 {
		t.Errorf("the login page with the cookie alone: %d", w.Code)
	}
	if w := f.raw("POST", "/notice?ticket="+f.ticket(t, b.cookie, "POST", "/notice"), b.cookie, "", ours, "notice=hello"); next(w) != "/notice" {
		t.Errorf("a form: %d %s", w.Code, w.Body)
	}
	half := f.browser("192.0.2.2")
	half.login("tom", "tom's password", "")
	if w := page(half.cookie, "/login/code"); w.Code != 200 || next(w) != "" {
		t.Errorf("the code's page: %d", w.Code)
	}
	if w := page(half.cookie, "/"); next(w) != "/login/code" {
		t.Errorf("a page before the code: %d", w.Code)
	}
	w := f.raw("POST", "/login/code?ticket="+f.ticket(t, half.cookie, "POST", "/login/code"), half.cookie, "", ours, "code="+f.code(secret))
	if next(w) != "/" {
		t.Errorf("the code: %d %s", w.Code, w.Body)
	}
	id, _ := f.addUser("new", "new's password", nil, false)
	f.db.Update("test", func(tx *store.Tx) error { u, _ := tx.User(id); u.MustChange = true; return tx.Put(u) })
	must := f.browser("192.0.2.3")
	wantRedirect(t, must.login("new", "new's password", ""), "/password")
	if w := page(must.cookie, "/password"); w.Code != 200 || next(w) != "" {
		t.Errorf("the password page: %d", w.Code)
	}
}

// Asking for a ticket is no use of the session, the page that comes with it is.
func TestTicketIsNoUse(t *testing.T) {
	f := newFixture(t)
	f.addUser("amy", "amy's password", nil, false)
	b := f.browser("192.0.2.1")
	b.login("amy", "amy's password", "")
	f.clk.Add(idleLimit - time.Minute)
	f.ticket(t, b.cookie, "GET", "/")
	f.clk.Add(2 * time.Minute)
	if w := f.raw("POST", "/api/ticket", b.cookie, f.srv.guard.Key(b.cookie), ours, `{"method":"GET","target":"/"}`); w.Code != 401 {
		t.Errorf("a ticket kept the login: %d", w.Code)
	}
}

func TestTerminalNeedsTheKey(t *testing.T) {
	f := newFixture(t)
	p := managedUnit(f, "manage")
	alice := f.person("alice", f.admins)
	ts := httptest.NewTLSServer(f.h)
	defer ts.Close()
	key := f.srv.guard.Key(alice.cookie)
	for _, c := range []struct {
		protocols []string
		status    int
	}{{nil, 401}, {[]string{"con-ng", "key." + f.srv.guard.Key("x")}, 401}, {[]string{"con-ng", "key." + key}, 101}} {
		conn, resp, err := websocket.Dial(t.Context(), "wss"+strings.TrimPrefix(ts.URL, "https")+"/ws/d/"+p.id+"/p/1", &websocket.DialOptions{
			HTTPClient: ts.Client(), HTTPHeader: http.Header{"Origin": {ts.URL}, "Cookie": {cookieName + "=" + alice.cookie}}, Subprotocols: c.protocols})
		if resp == nil || resp.StatusCode != c.status {
			t.Errorf("%d protocols: %v %v", len(c.protocols), resp, err)
			continue
		}
		if conn != nil {
			if conn.Subprotocol() != "con-ng" {
				t.Errorf("answered with %q", conn.Subprotocol())
			}
			conn.CloseNow()
		}
	}
}

func TestLogoutNeedsTheKey(t *testing.T) {
	f := newFixture(t)
	f.addUser("amy", "amy's password", nil, false)
	b := f.browser("192.0.2.1")
	b.login("amy", "amy's password", "")
	key := f.srv.guard.Key(b.cookie)
	if w := f.raw("POST", "/logout", b.cookie, "", "https://"+host+":9443", ""); w.Header().Get("Set-Cookie") != "" {
		t.Error("another port's page took the cookie away")
	}
	f.raw("POST", "/logout", b.cookie, "", ours, "")
	if w := f.raw("GET", "/", b.cookie, key, "", ""); next(w) != "" {
		t.Error("the login was ended without its key")
	}
	f.raw("POST", "/logout", b.cookie, key, ours, "")
	if w := f.raw("GET", "/", b.cookie, key, "", ""); next(w) != "/login" {
		t.Error("the login goes on after its logout")
	}
}

func TestLoneCookieLogged(t *testing.T) {
	f := newFixture(t)
	f.addUser("amy", "amy's password", nil, false)
	var log strings.Builder
	f.srv.Logf = func(format string, a ...any) { fmt.Fprintf(&log, format+"\n", a...) }
	b := f.browser("192.0.2.1")
	b.login("amy", "amy's password", "")
	lines := func() int {
		if strings.Contains(log.String(), b.cookie) || strings.Contains(log.String(), f.srv.guard.Key(b.cookie)) {
			t.Error("a secret is in the log")
		}
		return strings.Count(log.String(), "the login cookie of amy came without its key, from 192.0.2.66: refused")
	}
	f.raw("GET", "/api/tree", b.cookie, "", "", "")
	if lines() != 0 {
		t.Error("told of a login that has just begun")
	}
	f.clk.Add(time.Minute)
	f.raw("GET", "/", b.cookie, "", "", "")
	f.raw("GET", "/api/tree", "nobody's", "", "", "")
	if lines() != 0 {
		t.Error("told of a page's address, or of a cookie that is nobody's")
	}
	for _, p := range []string{"/api/tree", "/ws/d/x/p/1", "/api/tree"} {
		f.raw("GET", p, b.cookie, "", ours, "")
	}
	if n := lines(); n != 1 {
		t.Errorf("%d lines:\n%s", n, log.String())
	}
	// As a device's page sends them, from another origin: whichever comes first is told.
	for _, rq := range [][2]string{{"GET", "/ws/d/x/p/1"}, {"POST", "/api/bookmarks"}, {"POST", "/api/ticket"}, {"POST", "/api/nosuch"}} {
		f.browser("192.0.2.1")
		b := f.browser("192.0.2.1")
		b.login("amy", "amy's password", "")
		f.clk.Add(time.Minute)
		log.Reset()
		w := f.raw(rq[0], rq[1], b.cookie, "", "https://"+host+":3099", "{}")
		if n := lines(); n != 1 || w.Code != 401 && w.Code != 403 {
			t.Errorf("%s: %d, %d lines", rq, w.Code, n)
		}
	}
}

func TestGuardHeaders(t *testing.T) {
	f := newFixture(t)
	for _, p := range []string{"/", "/login", "/api/tree", "/static/term/guard.js"} {
		h := f.raw("GET", p, "", "", "", "").Header()
		if h.Get("X-Frame-Options") != "DENY" || h.Get("Cross-Origin-Opener-Policy") != "same-origin" || h.Get("Cross-Origin-Resource-Policy") != "same-origin" ||
			h.Get("Origin-Agent-Cluster") != "?1" || h.Get("Strict-Transport-Security")+h.Get("Clear-Site-Data") != "" {
			t.Errorf("%s: %v", p, h)
		}
	}
	// The pages' script is the first, and has the key's name of mothership's own.
	page := f.raw("GET", "/login", "", "", "", "").Body.String()
	if i := strings.Index(page, "<script "); i < 0 || !strings.HasPrefix(page[i:], `<script src="/static/term/guard.js?v=`) || !strings.Contains(page, `data-store="mothership.key"`) {
		t.Error("the login page does not begin with guard.js")
	}
}
