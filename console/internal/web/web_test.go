// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"con-ng/console/internal/assets"
	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/cryptocfg"
	"con-ng/console/internal/guard"
	"con-ng/console/internal/guard/guardtest"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/netcfg"
	"con-ng/console/internal/notice"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/settings"
	"con-ng/console/internal/supply"
	"con-ng/console/internal/webterm"
)

type fixture struct {
	ts     *httptest.Server
	client *http.Client // with a cookie jar, not following redirects
	sims   []*port.Sim
	hubs   []*hub.Hub
	srv    *Server
	noRoot bool // send does not do root's part of a network change that is kept at once
}

func setup(t *testing.T) *fixture {
	t.Helper()
	return setupWith(t, func(store *auth.Store) {
		if err := store.SetPassword("admin", "the right password", auth.RoleAdmin); err != nil {
			t.Fatal(err)
		}
	})
}

// setupWith is setup with the users made by users.
func setupWith(t *testing.T, users func(*auth.Store)) *fixture {
	t.Helper()
	f := &fixture{}
	ctx, cancel := context.WithCancel(context.Background())
	for i := 0; i < 16; i++ {
		sim := port.NewSim("dev")
		h := hub.New("dev", func() (port.Port, error) { sim.Reopen(); return sim, nil })
		go h.Run(ctx)
		f.sims, f.hubs = append(f.sims, sim), append(f.hubs, h)
	}
	for _, h := range f.hubs {
		for i := 0; h.State() != "open"; i++ {
			if i > 1000 {
				t.Fatal("a port did not open")
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
	store, err := auth.OpenStore(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	users(store)
	portsFile := filepath.Join(t.TempDir(), "ports.json")
	cfgs, err := portcfg.Load(portsFile, len(f.hubs))
	if err != nil {
		t.Fatal(err)
	}
	ports, err := portcfg.NewManager(portsFile, f.hubs, cfgs, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	netDir := t.TempDir()
	f.srv = &Server{Hubs: portset.New(f.hubs), Ports: ports, Host: "test-unit", Users: store, Sessions: auth.NewSessions(time.Hour),
		Limiter: auth.NewLimiter(), Recheck: 50 * time.Millisecond,
		NetDir: netDir, NetTrial: filepath.Join(netDir, "net-trial"), NetGood: filepath.Join(t.TempDir(), "network.good.json"),
		Audit: audit.New(filepath.Join(netDir, "audit.log"), 1<<20), AuditPath: filepath.Join(netDir, "audit.log")}
	f.srv.Crypto, err = cryptocfg.NewLive(filepath.Join(netDir, "crypto.json"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	f.ts = httptest.NewTLSServer(f.srv.Handler())
	jar, _ := cookiejar.New(nil)
	f.client = f.ts.Client()
	f.client.Jar = jar
	f.client.Transport = guardtest.Transport{Transport: f.client.Transport.(*http.Transport)}
	f.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	t.Cleanup(func() { f.ts.Close(); cancel() })
	return f
}

// next is where an answer sends the browser ("": nowhere).
func next(resp *http.Response, body string) string {
	return guardtest.Next(resp.StatusCode, resp.Header, body)
}

// in says whether an answer is that of a login that worked (or of a password changed).
func in(resp *http.Response) bool { return resp.Header.Get(guard.KeyHeader) != "" }

func (f *fixture) get(t *testing.T, path string) (*http.Response, string) {
	t.Helper()
	resp, err := f.client.Get(f.ts.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

func (f *fixture) post(t *testing.T, path string, form url.Values, origin string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", f.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

func (f *fixture) login(t *testing.T) {
	t.Helper()
	resp, body := f.post(t, "/login", url.Values{"name": {"admin"}, "password": {"the right password"}}, f.ts.URL)
	if next(resp, body) != "/" {
		t.Fatalf("login: %d to %q: %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
}

func TestNeedsLogin(t *testing.T) {
	f := setup(t)
	for _, path := range []string{"/", "/port/1", "/port/16"} {
		resp, body := f.get(t, path)
		if next(resp, body) != "/login" {
			t.Errorf("GET %s without a login: %d to %q", path, resp.StatusCode, resp.Header.Get("Location"))
		}
		if strings.Contains(strings.ReplaceAll(body, "device-width", ""), "dev") {
			t.Errorf("GET %s without a login shows port data", path)
		}
	}
	for _, path := range []string{"/api/ports", "/ws/port/1"} {
		resp, body := f.get(t, path)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("GET %s without a login: %d, want 401", path, resp.StatusCode)
		}
		if strings.Contains(body, "dev") || strings.Contains(body, "admin") {
			t.Errorf("GET %s without a login leaks: %q", path, body)
		}
	}
	if resp, _ := f.post(t, "/logout", nil, f.ts.URL); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("POST /logout without a login: %d", resp.StatusCode)
	}
	resp, body := f.get(t, "/login")
	if resp.StatusCode != 200 || !strings.Contains(body, `name="password"`) {
		t.Errorf("GET /login: %d", resp.StatusCode)
	}
	if resp, _ := f.get(t, "/static/app.css"); resp.StatusCode != 200 {
		t.Errorf("GET /static/app.css without a login: %d (the login page needs it)", resp.StatusCode)
	}
	if resp, body := f.get(t, "/nothing-here"); next(resp, body) != "/login" {
		t.Errorf("GET of an unknown path: %d", resp.StatusCode)
	}
}

func TestHeaders(t *testing.T) {
	f := setup(t)
	resp, _ := f.get(t, "/login")
	csp := resp.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "frame-ancestors 'none'", "form-action 'self'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("Content-Security-Policy %q lacks %q", csp, want)
		}
	}
	if strings.Contains(csp, "http:") || strings.Contains(csp, "https:") || strings.Contains(csp, "*") {
		t.Errorf("Content-Security-Policy allows other hosts: %q", csp)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Referrer-Policy") != "same-origin" ||
		resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("headers: %v", resp.Header)
	}
}

func TestLogin(t *testing.T) {
	f := setup(t)
	_, wrongPw := f.post(t, "/login", url.Values{"name": {"admin"}, "password": {"wrong"}}, f.ts.URL)
	resp, wrongName := f.post(t, "/login", url.Values{"name": {"nobody"}, "password": {"wrong"}}, f.ts.URL)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a failed login: %d, want 401", resp.StatusCode)
	}
	if wrongPw != wrongName {
		t.Error("a wrong password and an unknown name give different pages")
	}
	if !strings.Contains(wrongPw, "Wrong user name or password") {
		t.Errorf("no message on a failed login")
	}
	if len(f.client.Jar.Cookies(mustURL(f.ts.URL))) != 0 {
		t.Error("a failed login set a cookie")
	}

	f.login(t)
	cookies := f.client.Jar.Cookies(mustURL(f.ts.URL))
	if len(cookies) != 1 || cookies[0].Name != "__Host-con-ng" {
		t.Fatalf("cookies after login: %v", cookies)
	}
	// The cookie's attributes are on the response, not in the jar: log in again and look.
	resp, _ = f.post(t, "/login", url.Values{"name": {"admin"}, "password": {"the right password"}}, f.ts.URL)
	sc := resp.Header.Get("Set-Cookie")
	for _, want := range []string{"__Host-con-ng=", "Path=/", "Secure", "HttpOnly", "SameSite=Strict"} {
		if !strings.Contains(sc, want) {
			t.Errorf("Set-Cookie %q lacks %q", sc, want)
		}
	}

	resp, body := f.get(t, "/")
	if resp.StatusCode != 200 {
		t.Fatalf("the port list after login: %d", resp.StatusCode)
	}
	if !strings.Contains(body, `id="strip"`) || !strings.Contains(body, "admin") {
		t.Errorf("the console page lacks the port strip or the user's name")
	}
	resp, body = f.get(t, "/port/3")
	if resp.StatusCode != 200 || !strings.Contains(body, `data-port="3"`) {
		t.Errorf("the terminal page: %d", resp.StatusCode)
	}
	for _, bad := range []string{"/port/0", "/port/17", "/port/x", "/port/3/extra"} {
		if resp, _ := f.get(t, bad); resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: %d, want 404", bad, resp.StatusCode)
		}
	}

	// Logging out ends it.
	if resp, body := f.post(t, "/logout", nil, f.ts.URL); next(resp, body) != "/login" {
		t.Errorf("logout: %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp, body := f.get(t, "/"); next(resp, body) != "/login" {
		t.Errorf("the port list after logout: %d", resp.StatusCode)
	}
}

// The listener is told of a login while its password is being checked, and that it is over.
func TestCheckingIsTold(t *testing.T) {
	f := setup(t)
	var began, now atomic.Int32
	f.srv.Checking = func(context.Context) func() {
		began.Add(1)
		now.Add(1)
		return func() { now.Add(-1) }
	}
	f.srv.LoggedIn = func(context.Context) {
		if now.Load() != 1 {
			t.Error("let go of before the login was whole")
		}
	}
	f.post(t, "/login", url.Values{"name": {"admin"}, "password": {"wrong"}}, f.ts.URL)
	f.post(t, "/login", url.Values{"name": {"admin"}, "password": {"the right password"}}, f.ts.URL)
	for i := 0; now.Load() != 0 && i < 100; i++ {
		time.Sleep(10 * time.Millisecond) // the answer may be here before the handler is done
	}
	if began.Load() != 2 || now.Load() != 0 {
		t.Errorf("told of %d, %d not over", began.Load(), now.Load())
	}
}

func TestLoginLimit(t *testing.T) {
	f := setup(t)
	for i := 0; i < 5; i++ {
		f.post(t, "/login", url.Values{"name": {"admin"}, "password": {"wrong"}}, f.ts.URL)
	}
	resp, body := f.post(t, "/login", url.Values{"name": {"admin"}, "password": {"the right password"}}, f.ts.URL)
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, "Too many") {
		t.Errorf("the sixth attempt: %d", resp.StatusCode)
	}
}

func TestOtherOrigins(t *testing.T) {
	f := setup(t)
	for _, origin := range []string{"https://evil.example", "", "null", strings.Replace(f.ts.URL, "https://", "http://", 1)} {
		resp, _ := f.post(t, "/login", url.Values{"name": {"admin"}, "password": {"the right password"}}, origin)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("a login posted from origin %q: %d, want 403", origin, resp.StatusCode)
		}
	}
	f.login(t)
	if resp, _ := f.post(t, "/logout", nil, "https://evil.example"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a logout posted from another origin: %d", resp.StatusCode)
	}
	if _, _, err := f.dial(t, 1, "https://evil.example"); err == nil {
		t.Error("a WebSocket from another origin was accepted")
	}
	if len(f.hubs[0].Presence()) != 0 {
		t.Error("the refused WebSocket is attached")
	}
}

func (f *fixture) dial(t *testing.T, n int, origin string) (*websocket.Conn, context.Context, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	h := http.Header{}
	h.Set("Origin", origin)
	c, _, err := websocket.Dial(ctx, strings.Replace(f.ts.URL, "https://", "wss://", 1)+"/ws/port/"+string(rune('0'+n)),
		&websocket.DialOptions{HTTPClient: f.client, HTTPHeader: h})
	return c, ctx, err
}

func wsUntil(t *testing.T, ctx context.Context, c *websocket.Conn, want string) string {
	t.Helper()
	var got bytes.Buffer
	for !strings.Contains(got.String(), want) {
		typ, data, err := c.Read(ctx)
		if err != nil {
			t.Fatalf("%q did not arrive (%v); got %q", want, err, got.String())
		}
		if typ != websocket.MessageBinary {
			t.Fatalf("a %v frame from the server; device output must be binary", typ)
		}
		got.Write(data)
	}
	return got.String()
}

func TestTerminal(t *testing.T) {
	f := setup(t)
	f.login(t)
	a, ctx, err := f.dial(t, 3, f.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer a.CloseNow()
	wsUntil(t, ctx, a, "dev> ") // the banner, from the scrollback
	if err := a.Write(ctx, websocket.MessageBinary, []byte("help\r")); err != nil {
		t.Fatal(err)
	}
	wsUntil(t, ctx, a, "Commands:")
	if got := string(f.sims[2].Written()); got != "help\r" {
		t.Errorf("port 3's device was sent %q", got)
	}

	b, ctxb, err := f.dial(t, 3, f.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer b.CloseNow()
	wsUntil(t, ctxb, b, "Commands:") // the second person sees what happened before
	a.Write(ctx, websocket.MessageBinary, []byte("show version\r"))
	wsUntil(t, ctxb, b, "simulated device")

	if err := a.Write(ctx, websocket.MessageText, []byte("break")); err != nil {
		t.Fatal(err)
	}
	wsUntil(t, ctx, a, "[break received]")
	if f.sims[2].Breaks() != 1 {
		t.Errorf("the device saw %d breaks", f.sims[2].Breaks())
	}
	if err := a.Write(ctx, websocket.MessageText, []byte("dtr")); err != nil {
		t.Fatal(err)
	}
	wsUntil(t, ctx, a, "[hung up]")
	if f.sims[2].DTRDrops() != 1 {
		t.Errorf("DTR was dropped %d times", f.sims[2].DTRDrops())
	}

	// The list knows who is there.
	_, body := f.get(t, "/api/ports")
	var ports []struct {
		N        int
		Line     string
		State    string
		CTS, DSR bool
		Attached []struct{ User, Via string }
	}
	if err := json.Unmarshal([]byte(body), &ports); err != nil || len(ports) != 16 {
		t.Fatalf("/api/ports: %v: %s", err, body)
	}
	p := ports[2]
	if p.N != 3 || p.Line != "9600 8N1" || p.State != "open" || !p.CTS || !p.DSR || len(p.Attached) != 2 ||
		p.Attached[0].User != "admin" || p.Attached[0].Via != "web" {
		t.Errorf("port 3 in the list: %+v", p)
	}
	if len(ports[0].Attached) != 0 {
		t.Errorf("port 1 has someone attached: %+v", ports[0])
	}

	// Closing the page detaches.
	a.Close(websocket.StatusNormalClosure, "")
	b.Close(websocket.StatusNormalClosure, "")
	for i := 0; len(f.hubs[2].Presence()) != 0; i++ {
		if i > 500 {
			t.Fatal("closed WebSockets are still attached")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// A session that ends while its terminal is open loses the terminal on its next use;
	// and a new WebSocket is refused.
	c, ctxc, err := f.dial(t, 4, f.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	wsUntil(t, ctxc, c, "dev> ")
	f.post(t, "/logout", nil, f.ts.URL)
	if _, _, err := f.dial(t, 4, f.ts.URL); err == nil {
		t.Error("a WebSocket was accepted after logout")
	}
}

// Nothing the browser is given may point at another host.
func TestNoOutsideLinks(t *testing.T) {
	f := setup(t)
	f.login(t)
	link := regexp.MustCompile(`(?i)(src|href|action|url\()\s*=?\s*["'(]?\s*(https?:)?//`)
	for _, path := range []string{"/", "/port/1", "/static/app.css", "/static/term/terminal.js", "/static/console.js", "/static/term/logic.js", "/static/logo.svg", "/static/favicon.svg"} {
		resp, body := f.get(t, path)
		if resp.StatusCode != 200 {
			t.Errorf("GET %s: %d", path, resp.StatusCode)
		}
		if m := link.FindString(body); m != "" {
			t.Errorf("%s points outside: %q", path, m)
		}
	}
	f.post(t, "/logout", nil, f.ts.URL)
	_, body := f.get(t, "/login")
	if m := link.FindString(body); m != "" {
		t.Errorf("/login points outside: %q", m)
	}
}

// The logo (owner, 2026-12-05: option B, the alien up out of the bit bucket): served as SVG
// to anyone (the login page shows it), plain drawing only, and every page names the tab icon.
func TestLogo(t *testing.T) {
	f := setup(t)
	for _, path := range []string{"/static/logo.svg", "/static/favicon.svg"} {
		resp, body := f.get(t, path)
		if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "image/svg+xml") {
			t.Errorf("GET %s: %d %q", path, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		if !strings.Contains(body, "<svg") || strings.Contains(strings.ToLower(body), "<script") ||
			strings.Contains(strings.ToLower(body), "foreignobject") {
			t.Errorf("%s: not a plain drawing", path)
		}
	}
	_, body := f.get(t, "/login")
	body = unversioned(t, body)
	if !strings.Contains(body, `href="/static/favicon.svg"`) || !strings.Contains(body, `src="/static/logo.svg"`) {
		t.Errorf("/login: no tab icon or logo")
	}
	f.login(t)
	for _, path := range []string{"/", "/port/1"} {
		if _, body := f.get(t, path); !strings.Contains(unversioned(t, body), `href="/static/favicon.svg"`) || !strings.Contains(unversioned(t, body), `src="/static/logo.svg"`) {
			t.Errorf("%s: no tab icon or logo in the header", path)
		}
	}
}

// The network panel's apply button and its banner speak of a rollback (owner, 2026-12-05),
// not a "trial": a change is applied, and rolled back unless it is confirmed.
func TestNetworkRollbackWording(t *testing.T) {
	f := setup(t)
	f.login(t)
	_, body := f.get(t, "/")
	if !strings.Contains(body, ">Apply with rollback<") || strings.Contains(body, "Apply on trial") {
		t.Error("the network panel's button is not \"Apply with rollback\"")
	}
	_, js := f.get(t, "/static/console.js")
	if strings.Contains(js, "is on trial") || !strings.Contains(js, "rolled back in") {
		t.Error("the banner does not speak of a rollback")
	}
}

// The View menu stays open while the text size is changed, so that A− or A+ can be
// pressed several times; its heading shows the size as it changes.
func TestViewTextSizeKeepsMenuOpen(t *testing.T) {
	f := setup(t)
	f.login(t)
	_, js := f.get(t, "/static/term/termtools.js")
	found := false
	for _, l := range strings.Split(js, "\n") {
		if strings.Contains(l, "size(s[1])") {
			found = true
			if strings.Contains(l, "close") || strings.Contains(l, "done") {
				t.Errorf("a text size button closes the View menu: %s", strings.TrimSpace(l))
			}
			if !strings.Contains(l, "sizeHead") {
				t.Errorf("a text size button does not update the heading: %s", strings.TrimSpace(l))
			}
		}
	}
	if !found {
		t.Error("no text size buttons in termtools.js")
	}
}

// The terminal's header carries the find box, the copy-on-select switch and the download
// button (owner); the View menu keeps the text size and the colours.
func TestTerminalHeaderTools(t *testing.T) {
	f := setup(t)
	f.login(t)
	_, js := f.get(t, "/static/term/termtools.js")
	for _, want := range []string{`"tfind"`, `"aria-pressed"`, `"📋"`, `"💾"`, `"slc-copyselect"`} {
		if !strings.Contains(js, want) {
			t.Errorf("termtools.js lacks %s", want)
		}
	}
	for _, gone := range []string{"Copy what is selected at once", "Find in the scrollback…", `item("Download the scrollback"`, "findbar"} {
		if strings.Contains(js, gone) {
			t.Errorf("termtools.js still has %s", gone)
		}
	}
	_, css := f.get(t, "/static/app.css")
	if !strings.Contains(css, ".tfind") {
		t.Error("app.css has no style for the find box")
	}
}

// The terminal's header has no Break button: the Keys menu sends a break (owner, for
// room on the header).
func TestNoBreakButtonOnTheHeader(t *testing.T) {
	f := setup(t)
	f.login(t)
	_, js := f.get(t, "/static/console.js")
	if strings.Contains(js, `"Break")`) {
		t.Error("the terminal's header still has a Break button")
	}
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

// The default administrator logs in with the default password, and is then held on the
// password page until the password is changed.
func TestDefaultUserMustChangePassword(t *testing.T) {
	f := setupWith(t, func(s *auth.Store) {
		if _, err := s.MakeDefault(); err != nil {
			t.Fatal(err)
		}
	})
	resp, body := f.post(t, "/login", url.Values{"name": {"admin"}, "password": {"admin"}}, f.ts.URL)
	if next(resp, body) != "/password" {
		t.Fatalf("login with the default password: %d to %q: %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	for _, path := range []string{"/", "/port/1"} {
		if resp, body := f.get(t, path); next(resp, body) != "/password" {
			t.Errorf("GET %s before the change: %d to %q, want /password", path, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	for _, path := range []string{"/api/ports", "/ws/port/1"} {
		if resp, _ := f.get(t, path); resp.StatusCode != http.StatusForbidden {
			t.Errorf("GET %s before the change: %d, want 403", path, resp.StatusCode)
		}
	}
	resp, body = f.get(t, "/password")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "new password") {
		t.Fatalf("the password page: %d: %s", resp.StatusCode, body)
	}

	change := func(current, n1, n2 string) (*http.Response, string) {
		return f.post(t, "/password", url.Values{"current": {current}, "new": {n1}, "again": {n2}}, f.ts.URL)
	}
	for _, c := range []struct{ current, n1, n2, why string }{
		{"admin", "long enough 1", "long enough 2", "the two differ"},
		{"admin", "short", "short", "too short"},
		{"admin", "admin", "admin", "the same as before"},
		{"wrong", "long enough 1", "long enough 1", "the current one is wrong"},
	} {
		if resp, _ := change(c.current, c.n1, c.n2); in(resp) {
			t.Errorf("a change accepted when %s", c.why)
		}
	}
	if resp, _ := f.post(t, "/password", url.Values{"current": {"admin"}, "new": {"long enough 1"}, "again": {"long enough 1"}}, ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a change without our Origin: %d, want 403", resp.StatusCode)
	}
	if u, _ := f.srv.Users.Lookup("admin"); !u.MustChange {
		t.Fatal("a refused change cleared the mark")
	}
	resp, body = change("admin", "long enough 1", "long enough 1")
	if next(resp, body) != "/" {
		t.Fatalf("a good change: %d to %q: %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	if resp, body := f.get(t, "/"); resp.StatusCode != http.StatusOK || next(resp, body) != "" {
		t.Errorf("GET / after the change: %d", resp.StatusCode)
	}
	if _, ok := f.srv.Users.Check("admin", "long enough 1"); !ok {
		t.Error("the new password does not work")
	}
}

// Any user may change their own password; the ports page links to it.
func TestChangeOwnPassword(t *testing.T) {
	f := setup(t)
	f.login(t)
	if _, body := f.get(t, "/"); !strings.Contains(body, `href="/password"`) {
		t.Error("the ports page has no link to the password page")
	}
	resp, _ := f.post(t, "/password", url.Values{"current": {"the right password"}, "new": {"another one"}, "again": {"another one"}}, f.ts.URL)
	if !in(resp) {
		t.Fatalf("change: %d", resp.StatusCode)
	}
	if _, ok := f.srv.Users.Check("admin", "another one"); !ok {
		t.Error("the new password does not work")
	}
	f.client.Jar, _ = cookiejar.New(nil)
	if resp, body := f.get(t, "/password"); next(resp, body) != "/login" {
		t.Errorf("the password page without a login: %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// put sends a PUT with a JSON body.
func (f *fixture) put(t *testing.T, path, body, origin string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("PUT", f.ts.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

const fastLine = `{"name":"rtr-a","off":false,"line":{"baud":115200,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":false}}`

func TestPortsAPIFields(t *testing.T) {
	f := setup(t)
	f.login(t)
	_, body := f.get(t, "/api/ports")
	var ports []map[string]any
	if err := json.Unmarshal([]byte(body), &ports); err != nil || len(ports) != 16 {
		t.Fatalf("/api/ports: %v: %s", err, body)
	}
	for _, k := range []string{"n", "name", "label", "off", "state", "settings", "line", "cts", "dsr", "attached",
		"bytes_in", "bytes_out", "idle_s"} {
		if _, ok := ports[0][k]; !ok {
			t.Errorf("port 1 has no %q: %v", k, ports[0])
		}
	}
	if ports[0]["label"] != "port 1" || ports[0]["line"] != "9600 8N1" || ports[0]["name"] != "" {
		t.Errorf("port 1: %v", ports[0])
	}
	if idle, _ := ports[0]["idle_s"].(float64); idle < 0 { // the simulated device greets at once
		t.Errorf("port 1 idle_s %v; the device has sent its banner", ports[0]["idle_s"])
	}
	_, body = f.get(t, "/api/me")
	var me map[string]any
	if err := json.Unmarshal([]byte(body), &me); err != nil || me["user"] != "admin" || me["role"] != "admin" ||
		me["host"] != "test-unit" || me["ports"] != float64(16) {
		t.Errorf("/api/me: %v %s", err, body)
	}
}

func TestPutPortAsAdmin(t *testing.T) {
	f := setup(t)
	f.login(t)
	resp, body := f.put(t, "/api/ports/3", fastLine, f.ts.URL)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT: %d %s", resp.StatusCode, body)
	}
	var p map[string]any
	json.Unmarshal([]byte(body), &p)
	if p["label"] != "rtr-a" || p["line"] != "115200 8N1" || p["n"] != float64(3) {
		t.Errorf("the answer: %s", body)
	}
	if f.sims[2].Settings().Baud != 115200 {
		t.Errorf("the device has %v", f.sims[2].Settings())
	}
	_, body = f.get(t, "/api/ports")
	if !strings.Contains(body, `"label":"rtr-a"`) {
		t.Errorf("GET after PUT: %s", body)
	}
}

func TestPutPortRefused(t *testing.T) {
	f := setup(t)
	f.login(t)
	for _, c := range []struct {
		path, body, origin string
		want               int
	}{
		{"/api/ports/3", fastLine, "", http.StatusForbidden},
		{"/api/ports/3", fastLine, "https://elsewhere.example", http.StatusForbidden},
		{"/api/ports/3", `{"name":"x","line":{"baud":9601,"data_bits":8,"parity":"N","stop_bits":1}}`, "self", http.StatusBadRequest},
		{"/api/ports/3", `{"name":"<b>","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}}`, "self", http.StatusBadRequest},
		{"/api/ports/3", `{"name":"x","what":1,"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}}`, "self", http.StatusBadRequest},
		{"/api/ports/3", `not json`, "self", http.StatusBadRequest},
		{"/api/ports/3", `{"name":"` + strings.Repeat("x", 5000) + `"}`, "self", http.StatusRequestEntityTooLarge},
		{"/api/ports/17", fastLine, "self", http.StatusNotFound},
		{"/api/ports/0", fastLine, "self", http.StatusNotFound},
	} {
		origin := c.origin
		if origin == "self" {
			origin = f.ts.URL
		}
		if resp, body := f.put(t, c.path, c.body, origin); resp.StatusCode != c.want {
			t.Errorf("PUT %s %.40s (origin %q): %d, want %d: %s", c.path, c.body, c.origin, resp.StatusCode, c.want, body)
		}
	}
	if f.sims[2].Settings().Baud != 9600 {
		t.Errorf("a refused PUT changed the device: %v", f.sims[2].Settings())
	}
	// A duplicate name.
	if resp, _ := f.put(t, "/api/ports/3", fastLine, f.ts.URL); resp.StatusCode != http.StatusOK {
		t.Fatal(resp.StatusCode)
	}
	if resp, body := f.put(t, "/api/ports/4", fastLine, f.ts.URL); resp.StatusCode != http.StatusBadRequest ||
		!strings.Contains(body, "rtr-a") {
		t.Errorf("a second port named rtr-a: %d %s", resp.StatusCode, body)
	}
	// An ordinary user may look, not change.
	if err := f.srv.Users.SetPassword("bob", "bob's password", auth.RoleUser); err != nil {
		t.Fatal(err)
	}
	f.client.Jar, _ = cookiejar.New(nil)
	if resp, _ := f.post(t, "/login", url.Values{"name": {"bob"}, "password": {"bob's password"}}, f.ts.URL); !in(resp) {
		t.Fatal("bob could not log in")
	}
	if resp, _ := f.put(t, "/api/ports/5", fastLine, f.ts.URL); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an ordinary user's PUT: %d", resp.StatusCode)
	}
	if _, body := f.get(t, "/api/me"); !strings.Contains(body, `"role":"user"`) {
		t.Errorf("/api/me for bob: %s", body)
	}
	// Not logged in at all.
	f.client.Jar, _ = cookiejar.New(nil)
	if resp, _ := f.put(t, "/api/ports/5", fastLine, f.ts.URL); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a PUT without a login: %d", resp.StatusCode)
	}
}

func TestTerminalRefusedWhileOff(t *testing.T) {
	f := setup(t)
	f.login(t)
	a, ctx, err := f.dial(t, 2, f.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer a.CloseNow()
	wsUntil(t, ctx, a, "dev> ")
	off := `{"name":"","off":true,"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}}`
	if resp, body := f.put(t, "/api/ports/2", off, f.ts.URL); resp.StatusCode != http.StatusOK {
		t.Fatalf("turning off: %d %s", resp.StatusCode, body)
	}
	// The open terminal is told, then ends.
	var got bytes.Buffer
	for {
		_, data, err := a.Read(ctx)
		if err != nil {
			break
		}
		got.Write(data)
	}
	if !strings.Contains(got.String(), "[port turned off by admin]") {
		t.Errorf("the open terminal saw %q", got.String())
	}
	// A new one is refused, with the reason.
	b, ctxb, err := f.dial(t, 2, f.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer b.CloseNow()
	_, _, err = b.Read(ctxb)
	if err == nil || !strings.Contains(err.Error(), "this port is turned off") {
		t.Errorf("a terminal on a port that is off: %v", err)
	}
	if _, body := f.get(t, "/api/ports"); !strings.Contains(body, `"state":"off"`) {
		t.Errorf("the list does not show port 2 off: %.300s", body)
	}
}

// A login made before a password change does not outlive it: not the other sessions of
// the same name (someone who logged in with the default password first and waited), and
// not after a change made by the root command (another process, the same file).
func TestPasswordChangeEndsOtherSessions(t *testing.T) {
	f := setupWith(t, func(s *auth.Store) {
		if _, err := s.MakeDefault(); err != nil {
			t.Fatal(err)
		}
	})
	other := *f.client
	other.Jar, _ = cookiejar.New(nil)
	login := func(c *http.Client, pw string) {
		t.Helper()
		req, _ := http.NewRequest("POST", f.ts.URL+"/login", strings.NewReader(url.Values{"name": {"admin"}, "password": {pw}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", f.ts.URL)
		resp, err := c.Do(req)
		if err != nil || !in(resp) {
			t.Fatalf("login: %v %v", err, resp)
		}
		resp.Body.Close()
	}
	status := func(c *http.Client, path string) int {
		t.Helper()
		resp, err := c.Get(f.ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	login(&other, "admin") // the first comer, who waits
	login(f.client, "admin")
	resp, body := f.post(t, "/password", url.Values{"current": {"admin"}, "new": {"the owner's own"}, "again": {"the owner's own"}}, f.ts.URL)
	if !in(resp) {
		t.Fatalf("change: %d %s", resp.StatusCode, body)
	}
	if got := status(&other, "/api/ports"); got != http.StatusUnauthorized {
		t.Errorf("the other session after the change: %d, want 401", got)
	}
	if got := status(f.client, "/api/ports"); got != http.StatusOK {
		t.Errorf("the session that made the change: %d, want 200", got)
	}
	// The root command sets a new password: every web session of that user ends.
	root, err := auth.OpenStore(f.srv.Users.Path())
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond) // a new file stamp even on a filesystem with whole seconds
	if err := root.SetPassword("admin", "set by root", ""); err != nil {
		t.Fatal(err)
	}
	if got := status(f.client, "/api/ports"); got != http.StatusUnauthorized {
		t.Errorf("after the root command: %d, want 401", got)
	}
}

// A removed user's open terminal ends.
func TestRemovedUserLosesTerminal(t *testing.T) {
	f := setup(t)
	if err := f.srv.Users.SetPassword("bob", "bob's password", auth.RoleUser); err != nil {
		t.Fatal(err)
	}
	if resp, _ := f.post(t, "/login", url.Values{"name": {"bob"}, "password": {"bob's password"}}, f.ts.URL); !in(resp) {
		t.Fatal("bob could not log in")
	}
	a, ctx, err := f.dial(t, 1, f.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer a.CloseNow()
	wsUntil(t, ctx, a, "dev> ")
	if err := f.srv.Users.Delete("bob"); err != nil {
		t.Fatal(err)
	}
	for {
		if _, _, err := a.Read(ctx); err != nil {
			if ctx.Err() != nil {
				t.Fatal("the removed user's terminal is still open")
			}
			break
		}
	}
}

// The console page: the strip, the tabs, the panes and the settings panel are drawn by its
// scripts from the API; the page itself has no script of its own (the CSP allows none).
func TestConsolePage(t *testing.T) {
	f := setup(t)
	f.login(t)
	resp, body := f.get(t, "/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /: %d", resp.StatusCode)
	}
	body = unversioned(t, body)
	// The terminal's library is loaded by console.js when a port opens, not with the page
	// (most of the page's bytes); first.js asks for the ports as the page starts.
	for _, notWant := range []string{"xterm.js", "xterm.css", "addon-fit.js", "termtools.js"} {
		if strings.Contains(body, notWant) {
			t.Errorf("the page loads %s with itself", notWant)
		}
	}
	for _, want := range []string{`src="/static/term/logic.js"`, `src="/static/console.js"`, `<script src="/static/first.js" async></script>`,
		`data-assets="` + static.Version() + `"`,
		`id="strip"`, `id="tabs"`, `id="panes"`, `id="panel"`, `test-unit`, `href="/password"`, `id="logs"`, `name="log"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	if regexp.MustCompile(`<script(?:\s[^>]*)?>\s*[^<\s]`).MatchString(body) || strings.Contains(body, " on") && regexp.MustCompile(`\son[a-z]+=`).MatchString(body) {
		t.Error("the page has inline script")
	}
	for _, path := range []string{"/static/console.js", "/static/term/logic.js"} {
		if resp, _ := f.get(t, path); resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s: %d", path, resp.StatusCode)
		}
	}
	// The pop-out page of one port shows the port's name.
	f.put(t, "/api/ports/2", fastLine, f.ts.URL)
	if _, body := f.get(t, "/port/2"); !strings.Contains(body, "rtr-a") {
		t.Error("the pop-out page does not show the port's name")
	}
}

// unversioned is a page without the static files' version, which it must give every file it
// names (internal/assets): "/static/app.css?v=VERSION" becomes "/static/app.css".
func unversioned(t *testing.T, page string) string {
	t.Helper()
	for _, m := range regexp.MustCompile(`(?:src|href)="(/static/[^"]*)"`).FindAllStringSubmatch(page, -1) {
		if !strings.HasSuffix(m[1], "?v="+static.Version()) {
			t.Errorf("%s is named without the files' version", m[1])
		}
	}
	return strings.ReplaceAll(page, "?v="+static.Version(), "")
}

// loginAs logs this fixture's browser in as another user (a new cookie jar).
func (f *fixture) loginAs(t *testing.T, name, password string) {
	t.Helper()
	f.client.Jar, _ = cookiejar.New(nil)
	resp, body := f.post(t, "/login", url.Values{"name": {name}, "password": {password}}, f.ts.URL)
	if !in(resp) {
		t.Fatalf("login as %s: %d %s", name, resp.StatusCode, body)
	}
}

func TestPortsOfAUser(t *testing.T) {
	f := setup(t)
	if err := f.srv.Users.Create("bob", "bob's password", auth.RoleUser, []int{2, 5}, nil, false); err != nil {
		t.Fatal(err)
	}
	f.loginAs(t, "bob", "bob's password")
	_, body := f.get(t, "/api/ports")
	var ports []struct{ N int }
	if err := json.Unmarshal([]byte(body), &ports); err != nil || len(ports) != 2 || ports[0].N != 2 || ports[1].N != 5 {
		t.Errorf("bob's port list: %v %s", err, body)
	}
	if resp, _ := f.get(t, "/port/3"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("bob's /port/3: %d, want 404", resp.StatusCode)
	}
	if c, _, err := f.dial(t, 3, f.ts.URL); err == nil {
		c.CloseNow()
		t.Error("bob opened a terminal on port 3")
	}
	c, ctx, err := f.dial(t, 2, f.ts.URL)
	if err != nil {
		t.Fatalf("bob's terminal on port 2: %v", err)
	}
	defer c.CloseNow()
	wsUntil(t, ctx, c, "dev> ")
	// The administrator sees every port.
	f.login(t)
	if _, body := f.get(t, "/api/ports"); strings.Count(body, `"n":`) != 16 {
		t.Errorf("the administrator's list: %d ports", strings.Count(body, `"n":`))
	}
}

func TestTerminalEndsWhenPortTakenAway(t *testing.T) {
	f := setup(t)
	if err := f.srv.Users.Create("bob", "bob's password", auth.RoleUser, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	f.loginAs(t, "bob", "bob's password")
	c, ctx, err := f.dial(t, 4, f.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	wsUntil(t, ctx, c, "dev> ")
	if err := f.srv.Users.SetPorts("bob", []int{1}); err != nil {
		t.Fatal(err)
	}
	for {
		if _, _, err := c.Read(ctx); err != nil {
			if ctx.Err() != nil {
				t.Fatal("the terminal stayed open after its port was taken away")
			}
			if !strings.Contains(err.Error(), "no longer use this port") {
				t.Errorf("ended with %v", err)
			}
			break
		}
	}
}

// send makes a request with a JSON body (or none) from our own pages.
func (f *fixture) send(t *testing.T, method, path, body string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(method, f.ts.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", f.ts.URL)
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if path == "/api/network" && strings.Contains(string(b), `"kept":true`) && !f.noRoot {
		f.rootKeeps(t)
	}
	return resp, string(b)
}

// rootKeeps does root's part (console-sync) for a network change that is kept at once.
func (f *fixture) rootKeeps(t *testing.T) {
	t.Helper()
	c, err := netcfg.Load(filepath.Join(f.srv.NetDir, "network.json"))
	if err == nil {
		err = netcfg.Save(f.srv.NetGood, c)
	}
	if err == nil {
		err = os.WriteFile(filepath.Join(filepath.Dir(f.srv.NetTrial), "net-taken"), []byte(c.Trial+"\n"), 0o644)
	}
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(f.srv.NetDir, "network.confirm"))
}

const testKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh me@desk"

func TestUsersAPI(t *testing.T) {
	f := setup(t)
	f.login(t)
	resp, body := f.send(t, "POST", "/api/users", `{"name":"bob","password":"bob's first","role":"user","ports":[2,5],"keys":["`+testKey+`"]}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %s", resp.StatusCode, body)
	}
	u, ok := f.srv.Users.Check("bob", "bob's first")
	if !ok || u.Role != auth.RoleUser || !u.MustChange || len(u.Keys) != 1 || !u.MayUse(5) || u.MayUse(3) {
		t.Errorf("bob after create: %+v %v", u, ok)
	}
	_, body = f.get(t, "/api/users")
	var list []map[string]any
	if err := json.Unmarshal([]byte(body), &list); err != nil || len(list) != 2 {
		t.Fatalf("list: %v %s", err, body)
	}
	for _, k := range []string{"name", "role", "ports", "keys", "must_change"} {
		if _, ok := list[1][k]; !ok {
			t.Errorf("a listed user has no %q: %v", k, list[1])
		}
	}
	if strings.Contains(body, "hash") || strings.Contains(body, "$6$") {
		t.Error("the list shows password hashes")
	}
	// Each field on its own; absent fields stay.
	if resp, body := f.send(t, "PUT", "/api/users/bob", `{"ports":null}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("ports all: %d %s", resp.StatusCode, body)
	}
	if u, _ := f.srv.Users.Lookup("bob"); u.Ports != nil || len(u.Keys) != 1 {
		t.Errorf("after ports null: %+v", u)
	}
	f.send(t, "PUT", "/api/users/bob", `{"ports":[]}`)
	if u, _ := f.srv.Users.Lookup("bob"); u.Ports == nil || u.MayUse(1) {
		t.Errorf("after ports []: %+v", u.Ports)
	}
	f.send(t, "PUT", "/api/users/bob", `{"keys":[]}`)
	if u, _ := f.srv.Users.Lookup("bob"); len(u.Keys) != 0 {
		t.Errorf("after keys []: %v", u.Keys)
	}
	f.send(t, "PUT", "/api/users/bob", `{"role":"admin"}`)
	if u, _ := f.srv.Users.Lookup("bob"); u.Role != auth.RoleAdmin {
		t.Errorf("after role admin: %v", u.Role)
	}
	f.srv.Users.SetPassword("bob", "bob changed it", "")
	if resp, body := f.send(t, "PUT", "/api/users/bob", `{"password":"reset by admin"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("reset: %d %s", resp.StatusCode, body)
	}
	if u, ok := f.srv.Users.Check("bob", "reset by admin"); !ok || !u.MustChange {
		t.Errorf("after a reset: %+v %v", u, ok)
	}
	if resp, _ := f.send(t, "DELETE", "/api/users/bob", ""); resp.StatusCode != http.StatusNoContent {
		t.Errorf("delete: %d", resp.StatusCode)
	}
	if _, ok := f.srv.Users.Lookup("bob"); ok {
		t.Error("bob is still there")
	}
}

func TestUsersAPIRefused(t *testing.T) {
	f := setup(t)
	f.login(t)
	f.srv.Users.Create("bob", "bob's password", auth.RoleUser, nil, nil, false)
	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{"POST", "/api/users", `{"name":"carl","password":"short","role":"user"}`, http.StatusBadRequest},
		{"POST", "/api/users", `{"name":"Carl!","password":"long enough","role":"user"}`, http.StatusBadRequest},
		{"POST", "/api/users", `{"name":"carl","password":"long enough","role":"boss"}`, http.StatusBadRequest},
		{"POST", "/api/users", `{"name":"carl","password":"long enough","role":"user","keys":["ssh-rsa AAAA"]}`, http.StatusBadRequest},
		{"POST", "/api/users", `{"name":"carl","password":"long enough","role":"user","ports":[0]}`, http.StatusBadRequest},
		{"POST", "/api/users", `{"name":"carl","password":"long enough","role":"user","extra":1}`, http.StatusBadRequest},
		{"POST", "/api/users", `{"name":"bob","password":"long enough","role":"user"}`, http.StatusConflict},
		{"POST", "/api/users", `{"name":"root","password":"long enough","role":"user"}`, http.StatusBadRequest},
		{"POST", "/api/users", `{"name":"carl","password":"` + strings.Repeat("x", 17000) + `","role":"user"}`, http.StatusRequestEntityTooLarge},
		{"PUT", "/api/users/admin", `{"role":"user"}`, http.StatusBadRequest},
		{"PUT", "/api/users/admin", `{"password":"my own new one"}`, http.StatusBadRequest},
		{"PUT", "/api/users/bob", `{"password":"short"}`, http.StatusBadRequest},
		{"PUT", "/api/users/nobody", `{"role":"user"}`, http.StatusNotFound},
		{"DELETE", "/api/users/admin", ``, http.StatusBadRequest},
		{"DELETE", "/api/users/nobody", ``, http.StatusNotFound},
	} {
		if resp, body := f.send(t, c.method, c.path, c.body); resp.StatusCode != c.want {
			t.Errorf("%s %s %.50s: %d, want %d: %s", c.method, c.path, c.body, resp.StatusCode, c.want, body)
		}
	}
	if _, ok := f.srv.Users.Lookup("carl"); ok {
		t.Error("carl was made by a refused request")
	}
	// Cross-origin.
	req, _ := http.NewRequest("DELETE", f.ts.URL+"/api/users/bob", nil)
	req.Header.Set("Origin", "https://elsewhere.example")
	if resp, err := f.client.Do(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("a cross-origin delete: %v %v", err, resp)
	}
	// Not an administrator.
	f.loginAs(t, "bob", "bob's password")
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/api/users", ""}, {"POST", "/api/users", `{"name":"carl","password":"long enough","role":"admin"}`},
		{"PUT", "/api/users/bob", `{"role":"admin"}`}, {"DELETE", "/api/users/admin", ""},
	} {
		if resp, _ := f.send(t, c.method, c.path, c.body); resp.StatusCode != http.StatusForbidden {
			t.Errorf("bob's %s %s: %d, want 403", c.method, c.path, resp.StatusCode)
		}
	}
	if u, _ := f.srv.Users.Lookup("bob"); u.Role != auth.RoleUser {
		t.Error("bob became an administrator by the own doing")
	}
}

// The users panel and its gear are on an administrator's page, not on a user's.
func TestUsersPanelOnlyForAdmins(t *testing.T) {
	f := setup(t)
	f.login(t)
	_, body := f.get(t, "/")
	for _, want := range []string{`id="users"`, `id="users-open"`, `id="user-form"`, `id="activity"`, `id="activity-open"`, `id="setup"`, `id="settings-open"`, `id="status"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the administrator's page lacks %s", want)
		}
	}
	f.srv.Users.Create("bob", "bob's password", auth.RoleUser, nil, nil, false)
	f.loginAs(t, "bob", "bob's password")
	_, body = f.get(t, "/")
	if strings.Contains(body, `id="users-open"`) || strings.Contains(body, `id="users"`) || strings.Contains(body, `id="activity"`) {
		t.Error("an ordinary user's page has the users panel")
	}
	if strings.Contains(body, `id="setup"`) || strings.Contains(body, `id="settings-open"`) {
		t.Error("an ordinary user's page has the settings panel")
	}
	if !strings.Contains(body, `id="status"`) {
		t.Error("an ordinary user's page has no status line")
	}
}

func TestPutPortSSH(t *testing.T) {
	f := setup(t)
	f.login(t)
	line := `"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":false}`
	if resp, body := f.put(t, "/api/ports/3", `{"name":"","off":false,`+line+`,"ssh_off":false,"ssh_port":3099}`, f.ts.URL); resp.StatusCode != http.StatusOK ||
		!strings.Contains(body, `"ssh_port":3099`) || !strings.Contains(body, `"ssh_off":false`) {
		t.Fatalf("SSH at 3099: %d %s", resp.StatusCode, body)
	}
	if _, body := f.get(t, "/api/ports"); !strings.Contains(body, `"ssh_port":3004`) {
		t.Errorf("port 4's SSH is not shown at its default 3004")
	}
	for _, bad := range []string{`"ssh_port":22`, `"ssh_port":443`, `"ssh_port":3002`, `"ssh_port":70000`} {
		if resp, body := f.put(t, "/api/ports/3", `{"name":"",`+line+`,`+bad+`}`, f.ts.URL); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d %s", bad, resp.StatusCode, body)
		}
	}
	if resp, body := f.put(t, "/api/ports/3", `{"name":"",`+line+`,"ssh_off":true}`, f.ts.URL); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"ssh_off":true`) {
		t.Errorf("SSH off: %d %s", resp.StatusCode, body)
	}
}

func TestNetworkAPI(t *testing.T) {
	f := setup(t)
	f.login(t)
	_, body := f.get(t, "/api/network")
	var got struct {
		Wanted netcfg.Config  `json:"wanted"`
		Good   *netcfg.Config `json:"good"`
		Trial  *struct {
			ID          string `json:"id"`
			SecondsLeft int    `json:"seconds_left"`
		} `json:"trial"`
		Addresses map[string][]string `json:"addresses"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil || got.Wanted.Eth0.Mode != "dhcp" || got.Good != nil || got.Trial != nil {
		t.Fatalf("before any change: %v %s", err, body)
	}
	if _, ok := got.Addresses["eth0"]; !ok {
		t.Errorf("no addresses for eth0: %s", body)
	}
	set := `{"hostname":"core-rack","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.5.2/24"},"dns":[]}`
	resp, body := f.send(t, "PUT", "/api/network", set)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT: %d %s", resp.StatusCode, body)
	}
	c, err := netcfg.Load(filepath.Join(f.srv.NetDir, "network.json"))
	if err != nil || c.Hostname != "core-rack" || c.Eth1.Address != "192.168.5.2/24" || c.Trial == "" {
		t.Fatalf("network.json: %+v %v", c, err)
	}
	if !strings.Contains(body, c.Trial) {
		t.Errorf("the answer does not give the trial's id: %s", body)
	}
	// Root put it on trial.
	// Root writes the deadline on the uptime clock (a stepped wall clock cannot move it).
	os.WriteFile(f.srv.NetTrial, []byte(fmt.Sprintf("%s %d\n", c.Trial, netcfg.Uptime()+100)), 0o644)
	_, body = f.get(t, "/api/network")
	got.Trial = nil
	json.Unmarshal([]byte(body), &got)
	if got.Trial == nil || got.Trial.ID != c.Trial || got.Trial.SecondsLeft < 90 || got.Trial.SecondsLeft > 100 {
		t.Errorf("the trial: %s", body)
	}
	if resp, _ := f.send(t, "POST", "/api/network/confirm", `{"id":"0000"}`); resp.StatusCode != http.StatusConflict {
		t.Errorf("confirming another id: %d", resp.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(f.srv.NetDir, "network.confirm")); err == nil {
		t.Error("a wrong id was written as confirmed")
	}
	if resp, body := f.send(t, "POST", "/api/network/confirm", `{"id":"`+c.Trial+`"}`); resp.StatusCode != http.StatusOK {
		t.Errorf("confirming: %d %s", resp.StatusCode, body)
	}
	if b, _ := os.ReadFile(filepath.Join(f.srv.NetDir, "network.confirm")); strings.TrimSpace(string(b)) != c.Trial {
		t.Errorf("network.confirm: %q", b)
	}
	// Root kept it: the good settings are root's copy; nothing on trial.
	os.Remove(f.srv.NetTrial)
	good := c
	netcfg.Save(f.srv.NetGood, good)
	_, body = f.get(t, "/api/network")
	if !strings.Contains(body, `"undone":false`) || !strings.Contains(body, `"hostname":"core-rack"`) {
		t.Errorf("after confirming: %s", body)
	}
	// A later change that root undid (its trial ended unconfirmed): said so.
	f.send(t, "PUT", "/api/network", `{"hostname":"other","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`)
	c, _ = netcfg.Load(filepath.Join(f.srv.NetDir, "network.json"))
	if _, body = f.get(t, "/api/network"); !strings.Contains(body, `"undone":false`) || !strings.Contains(body, `"hostname":"other"`) {
		t.Errorf("a change root has not taken up yet: %s", body)
	}
	os.WriteFile(filepath.Join(filepath.Dir(f.srv.NetTrial), "net-taken"), []byte(c.Trial+"\n"), 0o644)
	// Its rollback is running: a confirmation comes too late, and says so.
	os.Remove(filepath.Join(f.srv.NetDir, "network.confirm"))
	os.WriteFile(f.srv.NetTrial, []byte(c.Trial+" 0\n"), 0o644)
	if resp, body := f.send(t, "POST", "/api/network/confirm", `{"id":"`+c.Trial+`"}`); resp.StatusCode != http.StatusConflict || !strings.Contains(body, "undone, not confirmed") {
		t.Errorf("confirming too late: %d %s", resp.StatusCode, body)
	}
	if _, err := os.Stat(filepath.Join(f.srv.NetDir, "network.confirm")); err == nil {
		t.Error("too late, and written as confirmed")
	}
	os.Remove(f.srv.NetTrial)
	_, body = f.get(t, "/api/network")
	if !strings.Contains(body, `"undone":true`) {
		t.Errorf("an undone change is not said to be undone: %s", body)
	}
	// What is wanted now is what runs: a next change starts from it, not from the undone one.
	var after struct {
		Wanted netcfg.Config `json:"wanted"`
	}
	json.Unmarshal([]byte(body), &after)
	if after.Wanted.Hostname != "core-rack" {
		t.Errorf("after an undo, wanted is %q, want the settings in force (core-rack)", after.Wanted.Hostname)
	}
}

// The rollback time goes through the network API and shows in the form: a menu of 2 to 10
// minutes in steps of 2 (Settings, Network, General).
func TestNetworkRollbackSetting(t *testing.T) {
	f := setup(t)
	f.login(t)
	set := `{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"rollback_minutes":6}`
	if resp, body := f.send(t, "PUT", "/api/network", set); resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT: %d %s", resp.StatusCode, body)
	}
	c, err := netcfg.Load(filepath.Join(f.srv.NetDir, "network.json"))
	if err != nil || c.RollbackMinutes != 6 {
		t.Fatalf("network.json: %+v %v", c, err)
	}
	if _, body := f.get(t, "/api/network"); !strings.Contains(body, `"rollback_minutes":6`) {
		t.Errorf("the API does not give it: %s", body)
	}
	for _, m := range []string{"1", "3", "12", "-2"} {
		bad := `{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"rollback_minutes":` + m + `}`
		if resp, _ := f.send(t, "PUT", "/api/network", bad); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s minutes: %d", m, resp.StatusCode)
		}
	}
	_, page := f.get(t, "/")
	i := strings.Index(page, `name="rollback_minutes"`)
	if i < 0 {
		t.Fatal("the form has no rollback time")
	}
	menu := page[i : i+strings.Index(page[i:], "</select>")]
	for _, v := range []string{`value="2"`, `value="4"`, `value="6"`, `value="8"`, `value="10"`} {
		if !strings.Contains(menu, v) {
			t.Errorf("the menu lacks %s", v)
		}
	}
	if strings.Count(menu, "<option") != 5 {
		t.Errorf("the menu has other choices than 2, 4, 6, 8, 10: %s", menu)
	}
	if strings.Contains(page, "after 2 minutes") || strings.Contains(page, "within 2 minutes") {
		t.Error("the page still says 2 minutes")
	}
	_, js := f.get(t, "/static/console.js")
	if strings.Contains(js, "within 2 minutes") {
		t.Error("the script still says 2 minutes")
	}
}

func TestNetworkAPIRefused(t *testing.T) {
	f := setup(t)
	f.login(t)
	for _, body := range []string{
		`{"hostname":"x","eth0":{"mode":"off"},"eth1":{"mode":"off"}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"extra":1}`,
		`{"hostname":"x","eth0":{"mode":"static","address":"10.0.0.0/24"},"eth1":{"mode":"off"}}`,
		`not json`,
	} {
		if resp, _ := f.send(t, "PUT", "/api/network", body); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%.40s: %d, want 400", body, resp.StatusCode)
		}
	}
	if _, err := os.Stat(filepath.Join(f.srv.NetDir, "network.json")); err == nil {
		t.Error("a refused change was written")
	}
	if resp, _ := f.send(t, "POST", "/api/network/confirm", `{"id":"x"}`); resp.StatusCode != http.StatusConflict {
		t.Errorf("confirming with nothing on trial: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("PUT", f.ts.URL+"/api/network", strings.NewReader(`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`))
	req.Header.Set("Origin", "https://elsewhere.example")
	if resp, err := f.client.Do(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("a cross-origin PUT: %v %v", err, resp)
	}
	f.srv.Users.Create("bob", "bob's password", auth.RoleUser, nil, nil, false)
	f.loginAs(t, "bob", "bob's password")
	for _, c := range []struct{ method, path, body string }{{"GET", "/api/network", ""},
		{"PUT", "/api/network", `{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`}, {"POST", "/api/network/confirm", `{"id":"x"}`}} {
		if resp, _ := f.send(t, c.method, c.path, c.body); resp.StatusCode != http.StatusForbidden {
			t.Errorf("bob's %s %s: %d", c.method, c.path, resp.StatusCode)
		}
	}
}

func TestNetworkPanelOnlyForAdmins(t *testing.T) {
	f := setup(t)
	f.login(t)
	_, body := f.get(t, "/")
	for _, want := range []string{`id="network"`, `id="net-form"`, `id="trial"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the administrator's page lacks %s", want)
		}
	}
	f.srv.Users.Create("bob", "bob's password", auth.RoleUser, nil, nil, false)
	f.loginAs(t, "bob", "bob's password")
	if _, body := f.get(t, "/"); strings.Contains(body, `id="network"`) || strings.Contains(body, `id="net-form"`) {
		t.Error("an ordinary user's page has the network panel")
	}
}

// The header has Settings but not Network or Crypto; the Settings panel has the tabs Network,
// Crypto and Backup, in that order.
func TestSettingsTabs(t *testing.T) {
	f := setup(t)
	f.login(t)
	_, body := f.get(t, "/")
	for _, gone := range []string{`id="network-open"`, `id="crypto-open"`, `id="backup-open"`} {
		if strings.Contains(body, gone) {
			t.Errorf("the header still has %s", gone)
		}
	}
	if !strings.Contains(body, `id="settings-open"`) {
		t.Fatal("the header has no Settings button")
	}
	i := strings.Index(body, `<aside id="setup"`)
	if i < 0 {
		t.Fatal("no Settings panel")
	}
	panel := body[i:]
	at := -1
	for _, tab := range []string{`data-tab="network"`, `data-tab="crypto"`, `data-tab="backup"`} {
		j := strings.Index(panel, tab)
		if j < 0 || j < at {
			t.Fatalf("the Settings panel's tab %s is missing or out of order", tab)
		}
		at = j
	}
	for _, old := range []string{`<aside id="network"`, `<aside id="crypto"`, `<aside id="backup"`} {
		if strings.Contains(body, old) {
			t.Errorf("the page still has %s", old)
		}
	}
}

func TestPortLogsAPI(t *testing.T) {
	f := setup(t)
	f.login(t)
	// No log storage: said so, nothing listed.
	if _, body := f.get(t, "/api/ports/2/logs"); !strings.Contains(body, `"enabled":false`) || !strings.Contains(body, `"days":[]`) {
		t.Errorf("no storage: %s", body)
	}
	dir := t.TempDir()
	f.srv.Ports.Logs(dir)
	t.Cleanup(f.srv.Ports.Close)
	os.MkdirAll(filepath.Join(dir, "port-02"), 0o750)
	os.WriteFile(filepath.Join(dir, "port-02", "2026-12-01.log"), []byte("10:00:00 show version\n10:00:01 Cisco IOS\n"), 0o640)
	_, body := f.get(t, "/api/ports/2/logs")
	if !strings.Contains(body, `"enabled":true`) || !strings.Contains(body, `"day":"2026-12-01"`) {
		t.Errorf("the days: %s", body)
	}
	resp, body := f.get(t, "/api/ports/2/logs/2026-12-01")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Cisco IOS") || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Errorf("a day: %d %q %s", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	if _, body := f.get(t, "/api/ports/2/logs/2026-12-01?q=cisco"); body != "10:00:01 Cisco IOS\n" {
		t.Errorf("a search: %q", body)
	}
	for _, bad := range []string{"/api/ports/2/logs/2026-12-1", "/api/ports/2/logs/..%2f..%2fusers.json", "/api/ports/2/logs/2026-11-30"} {
		if resp, _ := f.get(t, bad); resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: %d", bad, resp.StatusCode)
		}
	}
	if _, body := f.get(t, "/api/ports"); !strings.Contains(body, `"log_off":false`) {
		t.Error("the port list does not say whether a port is logged")
	}
	// A user may read only the logs of the ports they may use.
	f.srv.Users.Create("bob", "bob's password", auth.RoleUser, []int{3}, nil, false)
	f.loginAs(t, "bob", "bob's password")
	for _, p := range []string{"/api/ports/2/logs", "/api/ports/2/logs/2026-12-01"} {
		if resp, _ := f.get(t, p); resp.StatusCode != http.StatusForbidden {
			t.Errorf("bob's GET %s: %d, want 403", p, resp.StatusCode)
		}
	}
}

func TestAuditRecords(t *testing.T) {
	f := setup(t)
	f.post(t, "/login", url.Values{"name": {"admin"}, "password": {"wrong one"}}, f.ts.URL)
	f.login(t)
	f.put(t, "/api/ports/3", fastLine, f.ts.URL)
	f.send(t, "POST", "/api/users", `{"name":"bob","password":"bob's first","role":"user"}`)
	f.send(t, "PUT", "/api/users/bob", `{"ports":[2]}`)
	f.send(t, "PUT", "/api/network", `{"hostname":"core-rack","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`)
	a, ctx, err := f.dial(t, 2, f.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	wsUntil(t, ctx, a, "dev> ")
	a.CloseNow()
	_, body := f.get(t, "/api/audit")
	for _, want := range []string{"admin 127.0.0.1 web login refused", "admin 127.0.0.1 web login", "port 3 settings", "rtr-a",
		"user bob created", "user bob changed", "network change", "core-rack", "terminal on port 2"} {
		if !strings.Contains(body, want) {
			t.Errorf("the record lacks %q:\n%s", want, body)
		}
	}
	if _, body := f.get(t, "/api/audit?q=refused"); strings.Count(body, "\n") != 1 {
		t.Errorf("a search: %q", body)
	}
	f.srv.Users.Create("cal", "cal's password", auth.RoleUser, nil, nil, false)
	f.loginAs(t, "cal", "cal's password")
	if resp, _ := f.get(t, "/api/audit"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an ordinary user's GET /api/audit: %d", resp.StatusCode)
	}
}

// A refused login's name goes into the record only if it could be a user's name: not a
// password typed in the wrong field, and nothing that reads like another record line.
func TestRefusedNamesRecordedSafely(t *testing.T) {
	f := setup(t)
	f.post(t, "/login", url.Values{"name": {"admin 203.0.113.5 web login"}, "password": {"x"}}, f.ts.URL)
	f.post(t, "/login", url.Values{"name": {"MySecret!Pass"}, "password": {"x"}}, f.ts.URL)
	f.post(t, "/login", url.Values{"name": {"hunter2xyz"}, "password": {"x"}}, f.ts.URL)
	f.srv.Users.Create("bob", "bob's password", auth.RoleUser, nil, nil, false)
	f.post(t, "/login", url.Values{"name": {"bob"}, "password": {"x"}}, f.ts.URL)
	got, _ := audit.Tail(f.srv.AuditPath, 10, "")
	if strings.Contains(got, "203.0.113.5") || strings.Contains(got, "MySecret") || strings.Contains(got, "hunter2xyz") {
		t.Errorf("a typed name was kept as it was:\n%s", got)
	}
	if !strings.Contains(got, "bob 127.0.0.1 web login refused") || strings.Count(got, "? 127.0.0.1 web login refused") != 3 {
		t.Errorf("the record:\n%s", got)
	}
}

// The header does not repeat the brand when the unit's name is the default.
func TestHeaderLeavesOutTheDefaultName(t *testing.T) {
	f := setup(t)
	f.srv.Host = "con-ng"
	f.login(t)
	if _, body := f.get(t, "/"); strings.Contains(body, `id="host">con-ng<`) {
		t.Error("the header says con-ng con-ng")
	}
	f.srv.Host = "core-rack"
	if _, body := f.get(t, "/"); !strings.Contains(body, `id="host">core-rack<`) {
		t.Error("the header does not give the unit's own name")
	}
}

func TestSSHPasswordsSwitch(t *testing.T) {
	f := setup(t)
	f.login(t)
	if _, body := f.get(t, "/api/ssh"); !strings.Contains(body, `"passwords":true`) {
		t.Errorf("by default: %s", body)
	}
	if resp, body := f.send(t, "PUT", "/api/ssh", `{"passwords":false}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("off: %d %s", resp.StatusCode, body)
	}
	if f.srv.Users.SSHPasswords() {
		t.Error("the switch did not reach the store")
	}
	if got, _ := audit.Tail(f.srv.AuditPath, 5, ""); !strings.Contains(got, "passwords for SSH to the ports: off") {
		t.Errorf("not recorded: %s", got)
	}
	if resp, _ := f.send(t, "PUT", "/api/ssh", `{"passwords":"yes"}`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a bad value: %d", resp.StatusCode)
	}
	f.srv.Users.Create("bob", "bob's password", auth.RoleUser, nil, nil, false)
	f.loginAs(t, "bob", "bob's password")
	if resp, _ := f.send(t, "PUT", "/api/ssh", `{"passwords":true}`); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an ordinary user's PUT: %d", resp.StatusCode)
	}
}

// At most two password checks at once (each costs about a second on the unit): more wait
// with 429 rather than pile up.
func TestLoginBusy(t *testing.T) {
	f := setup(t)
	f.srv.busy(2) // two checks already running
	resp, _ := f.post(t, "/login", url.Values{"name": {"admin"}, "password": {"the right password"}}, f.ts.URL)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("a login with two checks running: %d, want 429", resp.StatusCode)
	}
	f.srv.busy(-2)
	f.login(t)
}

// The places are one server's: what the handlers of another that has ended still check (over
// HTTP/2 its Close does not wait for them) takes none of them.
func TestLoginPlacesAreTheServers(t *testing.T) {
	old := setup(t)
	old.srv.busy(hashSlots)
	defer old.srv.busy(-hashSlots)
	setup(t).login(t)
}

// The login notice: on the login page before anyone logs in (also after a refused login),
// read and changed by administrators only, checked, and recorded.
func TestLoginNotice(t *testing.T) {
	f := setup(t)
	if _, body := f.get(t, "/login"); !strings.Contains(body, "authorized users only") {
		t.Errorf("the login page lacks the default notice:\n%s", body)
	}
	f.login(t)
	if _, body := f.get(t, "/api/notice"); !strings.Contains(body, "authorized users only") {
		t.Errorf("GET: %s", body)
	}
	if resp, body := f.send(t, "PUT", "/api/notice", `{"text":"Property of <Example>.\r\nKeep out."}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT: %d %s", resp.StatusCode, body)
	}
	if got, _ := audit.Tail(f.srv.AuditPath, 5, ""); !strings.Contains(got, "login notice changed") {
		t.Errorf("not recorded: %s", got)
	}
	if resp, _ := f.send(t, "PUT", "/api/notice", `{"text":"bad \u001b[2J"}`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("an escape: %d", resp.StatusCode)
	}
	if resp, _ := f.send(t, "PUT", "/api/notice", `{}`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("no text: %d", resp.StatusCode)
	}
	f.post(t, "/logout", url.Values{}, f.ts.URL)
	_, body := f.get(t, "/login")
	if !strings.Contains(body, "Property of &lt;Example&gt;.\nKeep out.") {
		t.Errorf("the login page does not show the new notice (escaped):\n%s", body)
	}
	_, body = f.post(t, "/login", url.Values{"name": {"admin"}, "password": {"wrong"}}, f.ts.URL)
	if !strings.Contains(body, "Keep out.") {
		t.Errorf("a refused login's page lacks the notice:\n%s", body)
	}
	f.srv.Users.Create("bob", "bob's password", auth.RoleUser, nil, nil, false)
	f.loginAs(t, "bob", "bob's password")
	if resp, _ := f.send(t, "GET", "/api/notice", ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an ordinary user's GET: %d", resp.StatusCode)
	}
	if resp, _ := f.send(t, "PUT", "/api/notice", `{"text":"mine"}`); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an ordinary user's PUT: %d", resp.StatusCode)
	}
}

// The settings backup: administrators download it, and restore one (checked whole first);
// a restore writes the files, puts the network settings on a trial of their own, and has
// the service start again; anything wrong changes nothing.
// A restore of the users drops the rights the login servers gave: they are of the users as
// they were.
func TestRestoreForgetsServerRights(t *testing.T) {
	f := setup(t)
	f.srv.NetDir = filepath.Dir(f.srv.Users.Path())
	f.login(t)
	backup := func() string {
		var b bytes.Buffer
		if err := settings.Backup(f.srv.NetDir, "unit", time.Now(), &b); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	restore := func(body string) {
		t.Helper()
		if resp, b := f.send(t, "POST", "/api/settings/restore", body); resp.StatusCode != http.StatusOK {
			t.Fatalf("restore: %d %s", resp.StatusCode, b)
		}
	}
	before := backup()
	f.srv.Users.SetRule(&auth.Rule{On: true, Admin: true, Level: "use", Ports: "all", Except: []string{"admin"}})
	f.srv.Users.Create("bob", "bob's password", auth.RoleUser, []int{}, nil, false)
	if err := f.srv.Users.GiveRights("bob", auth.Rights{Admin: true}); err != nil || !f.srv.Users.HasRights() {
		t.Fatal(err)
	}
	restore(before)
	if _, err := os.Stat(filepath.Join(f.srv.NetDir, auth.RightsFile)); err == nil || f.srv.Users.HasRights() {
		t.Error("the servers' rights are still kept")
	}
	f.srv.Users.Create("bob", "bob's password", auth.RoleUser, []int{}, nil, false)
	if u, _ := f.srv.Users.Lookup("bob"); u.Role != auth.RoleUser {
		t.Error("a user made again has the rights of the one before")
	}
	// Without users in the backup they stay.
	f.srv.Users.GiveRights("bob", auth.Rights{Use: []int{1}})
	os.Rename(f.srv.Users.Path(), f.srv.Users.Path()+".aside")
	os.WriteFile(filepath.Join(f.srv.NetDir, "notice.txt"), []byte("Hello.\n"), 0o600)
	other := backup()
	os.Rename(f.srv.Users.Path()+".aside", f.srv.Users.Path())
	restore(other)
	if !f.srv.Users.HasRights() {
		t.Error("a restore without users dropped the servers' rights")
	}
}

// A notice of any length that is taken is shown, can be saved again, and comes back from a
// backup.
func TestNoticeLength(t *testing.T) {
	f := setup(t)
	f.srv.Restart = func() {}
	f.login(t)
	file := filepath.Join(f.srv.NetDir, notice.File)
	put := func(text string) (int, string) {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"text": text})
		resp, body := f.send(t, "PUT", "/api/notice", string(b))
		return resp.StatusCode, body
	}
	restore := func(text string) (int, string) {
		t.Helper()
		defer f.srv.freeze(false) // as started again
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, notice.File), []byte(text), 0o600)
		var buf bytes.Buffer
		if err := settings.Backup(dir, "x", time.Now(), &buf); err != nil {
			t.Fatal(err)
		}
		resp, body := f.send(t, "POST", "/api/settings/restore", buf.String())
		return resp.StatusCode, body
	}
	for n := notice.MaxLen - 1; n <= notice.MaxLen+1; n++ {
		text := strings.Repeat("n", n)
		wide := strings.Repeat("n", n%2) + strings.Repeat("é", n/2)
		for how, save := range map[string]func(string) (int, string){"web": put, "restore": restore} {
			os.WriteFile(file, []byte("Before.\n"), 0o600)
			if code, body := save(wide); code != http.StatusBadRequest {
				t.Errorf("%s, %d bytes with é: %d %s", how, n, code, body)
			}
			code, body := save(text)
			if n > notice.MaxLen {
				if b, _ := os.ReadFile(file); code != http.StatusBadRequest || string(b) != "Before.\n" {
					t.Errorf("%s, %d bytes: %d %s", how, n, code, body)
				}
				continue
			}
			if code != http.StatusOK {
				t.Errorf("%s, %d bytes: %d %s", how, n, code, body)
				continue
			}
			if _, page := f.get(t, "/api/notice"); !strings.Contains(page, text) {
				t.Errorf("%s, %d bytes: not shown", how, n)
			}
			if code, body := save(text + "\n"); code != http.StatusOK {
				t.Errorf("%s, %d bytes, as kept: %d %s", how, n, code, body)
			}
		}
	}
}

func TestSettingsBackupRestore(t *testing.T) {
	f := setup(t)
	restarted := make(chan struct{}, 1)
	f.srv.Restart = func() { restarted <- struct{}{} }
	f.login(t)
	os.WriteFile(filepath.Join(f.srv.NetDir, "notice.txt"), []byte("Before.\n"), 0o600)
	req, _ := http.NewRequest("GET", f.ts.URL+"/api/settings/backup", nil)
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	backup, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Disposition"), "attachment") {
		t.Fatalf("backup: %d %v", resp.StatusCode, resp.Header)
	}
	os.WriteFile(filepath.Join(f.srv.NetDir, "notice.txt"), []byte("Changed since.\n"), 0o600)
	restore := func(body []byte) (*http.Response, string) {
		req, _ := http.NewRequest("POST", f.ts.URL+"/api/settings/restore", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/gzip")
		req.Header.Set("Origin", f.ts.URL)
		resp, err := f.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}
	if resp, body := restore([]byte("not a backup")); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a bad file: %d %s", resp.StatusCode, body)
	}
	if b, _ := os.ReadFile(filepath.Join(f.srv.NetDir, "notice.txt")); string(b) != "Changed since.\n" {
		t.Error("a bad file changed something")
	}
	if resp, body := restore(backup); resp.StatusCode != http.StatusOK {
		t.Fatalf("restore: %d %s", resp.StatusCode, body)
	}
	if b, _ := os.ReadFile(filepath.Join(f.srv.NetDir, "notice.txt")); string(b) != "Before.\n" {
		t.Errorf("not restored: %q", b)
	}
	select {
	case <-restarted:
	case <-time.After(5 * time.Second):
		t.Error("the service was not started again after the restore")
	}
	if got, _ := audit.Tail(f.srv.AuditPath, 5, ""); !strings.Contains(got, "settings restored") || !strings.Contains(got, "settings backup downloaded") {
		t.Errorf("not recorded: %s", got)
	}
	f.srv.freeze(false) // as started again
	f.srv.Users.Create("bob", "bob's password", auth.RoleUser, nil, nil, false)
	f.loginAs(t, "bob", "bob's password")
	if resp, _ := f.send(t, "GET", "/api/settings/backup", ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an ordinary user's download: %d", resp.StatusCode)
	}
	if resp, _ := restore(backup); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an ordinary user's restore: %d", resp.StatusCode)
	}
}

// The header's status: the bank the unit started, its uptime, the board's temperature, how
// much memory is in use, and the log card's free space; for anyone logged in.
func TestStatus(t *testing.T) {
	f := setup(t)
	root := t.TempDir()
	for p, text := range map[string]string{
		"proc/cmdline":                       "x15.bank=1 console=ttyS1,9600\n",
		"proc/uptime":                        "273600.52 1000.00\n",
		"proc/meminfo":                       "MemTotal:  125000 kB\nMemFree:   20000 kB\nMemAvailable:  75000 kB\n",
		"sys/class/hwmon/hwmon0/name":        "ad7414\n",
		"sys/class/hwmon/hwmon0/temp1_input": "41500\n",
	} {
		os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
		os.WriteFile(filepath.Join(root, p), []byte(text), 0o644)
	}
	f.srv.SysRoot = root
	f.srv.LogDir = t.TempDir()
	if resp, _ := f.send(t, "GET", "/api/status", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("without a login: %d", resp.StatusCode)
	}
	f.login(t)
	resp, body := f.send(t, "GET", "/api/status", "")
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	var st struct {
		Bank    int     `json:"bank"`
		Uptime  string  `json:"uptime"`
		Temp    float64 `json:"temp_c"`
		MemUsed int     `json:"mem_used_pct"`
		Card    *struct {
			FreePct int `json:"free_pct"`
		} `json:"logcard"`
	}
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body, "supplies") {
		t.Errorf("a unit without the supplies' status, still reported: %s", body)
	}
	if st.Bank != 1 || st.Uptime != "3d 4h" || st.Temp != 41.5 || st.MemUsed != 40 || st.Card == nil {
		t.Errorf("status: %s", body)
	}
	f.srv.LogDir = ""
	if _, body := f.send(t, "GET", "/api/status", ""); strings.Contains(body, "logcard") {
		t.Errorf("no log card, still reported: %s", body)
	}
	// Nor silently: the status says that the ports are not logged, or not yet.
	if _, body := f.send(t, "GET", "/api/status", ""); !strings.Contains(body, `"logs":"off"`) {
		t.Errorf("no log storage: not said: %s", body)
	}
	f.srv.Ports.LogsWait()
	if _, body := f.send(t, "GET", "/api/status", ""); !strings.Contains(body, `"logs":"checking"`) {
		t.Errorf("the log card being checked: not said: %s", body)
	}
	f.srv.Supplies = func() *supply.Status { return nil }
	if _, body := f.send(t, "GET", "/api/status", ""); strings.Contains(body, "supplies") {
		t.Errorf("no supplies' status, still reported: %s", body)
	}
	f.srv.Supplies = func() *supply.Status {
		return &supply.Status{Kind: "ac", Monitored: true, Text: "supply A ok", List: []supply.Supply{{Name: "supply A", State: supply.OK}}}
	}
	if _, body := f.send(t, "GET", "/api/status", ""); !strings.Contains(body, `"supplies":{"kind":"ac","monitored":true,"text":"supply A ok","list":[{"name":"supply A","state":"ok"}]}`) {
		t.Errorf("supplies: %s", body)
	}
	// An ACM7000 has volumes, no banks.
	os.MkdirAll(filepath.Join(root, "dev"), 0o755)
	os.WriteFile(filepath.Join(root, "dev/con-ng-flash"), []byte("5\n"), 0o644)
	if _, body := f.send(t, "GET", "/api/status", ""); !strings.Contains(body, `"volume":5`) || strings.Contains(body, `"bank"`) {
		t.Errorf("an ACM7000: %s", body)
	}
}

// The Keys menu is on both terminal pages: its script (with the page logic it uses) is
// loaded, and the pop-out window has its button.
func TestKeysMenuLoaded(t *testing.T) {
	f := setup(t)
	f.login(t)
	_, main := f.get(t, "/")
	_, pop := f.get(t, "/port/1")
	main, pop = unversioned(t, main), unversioned(t, pop)
	for page, body := range map[string]string{"the main page": main, "the pop-out window": pop} {
		for _, want := range []string{`src="/static/term/logic.js"`, `src="/static/term/keys.js"`} {
			if !strings.Contains(body, want) {
				t.Errorf("%s does not load %s", page, want)
			}
		}
	}
	if !strings.Contains(pop, `id="keys"`) {
		t.Error("the pop-out window has no Keys button")
	}
	if resp, body := f.get(t, "/static/term/keys.js"); resp.StatusCode != 200 || !strings.Contains(body, "SLCKeys") {
		t.Errorf("keys.js: %d", resp.StatusCode)
	}
}

// The terminal's files come from the webterm package, the same bytes mothership's web UI
// serves; the old paths are gone, and the page hands the script its own WebSocket URL.
func TestTerminalFilesFromWebterm(t *testing.T) {
	f := setup(t)
	f.login(t)
	for _, name := range []string{"terminal.js", "termtools.js", "keys.js", "logic.js", "term.css", "vendor/xterm.js", "vendor/xterm.css", "vendor/addon-fit.js"} {
		want, err := fs.ReadFile(webterm.Files(), name)
		if err != nil {
			t.Fatal(err)
		}
		resp, body := f.get(t, "/static/term/"+name)
		if resp.StatusCode != 200 || body != string(want) {
			t.Errorf("GET /static/term/%s: %d, %d bytes (webterm has %d)", name, resp.StatusCode, len(body), len(want))
		}
		if resp.Header.Get("Content-Security-Policy") == "" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("/static/term/%s lacks the unit's security headers", name)
		}
		if resp.Header.Get("Cache-Control") == "no-store" {
			t.Errorf("/static/term/%s is not cached like the other static files", name)
		}
	}
	for _, old := range []string{"terminal.js", "termtools.js", "keys.js", "logic.js", "vendor/xterm.js"} {
		if resp, _ := f.get(t, "/static/"+old); resp.StatusCode != 404 {
			t.Errorf("GET /static/%s: %d, want 404 (moved to /static/term/)", old, resp.StatusCode)
		}
	}
	_, page := f.get(t, "/port/1")
	for _, want := range []string{`data-ws="/ws/port/1"`, `/static/term/terminal.js`, `/static/term/term.css`, `data-buttons="break watch view keys dtr"`} {
		if !strings.Contains(page, want) {
			t.Errorf("/port/1 lacks %s", want)
		}
	}
	if strings.Contains(page, "/static/terminal.js") || strings.Contains(page, "/static/vendor/") {
		t.Error("/port/1 still names a file's old path")
	}
	_, js := f.get(t, "/static/term/terminal.js")
	if strings.Contains(js, "/ws/port/") || strings.Contains(js, "/api/ports") {
		t.Error("terminal.js carries the unit's URLs; they belong in the page's data attributes")
	}
}

const allOffersText = "aaa accept-ra alerts backup bank con-crypto crypto devices dhcp-server dhcp-server-eth1 doas findspeed fips fpga ldap logcard mothership mship-systems neighbours network offbox-backup panel password-policy port-syslog power proxy recovery-tftp snapshots snmp-traps systems telnet temperature update ups usb-consoles"

func TestOffersInPage(t *testing.T) {
	f := setup(t)
	hasOffers := strings.Replace(allOffersText, "ldap ", "", 1) // (no LDAP in this one's image)
	f.login(t)
	if strings.Join(AllOffers, " ") != allOffersText {
		t.Errorf("AllOffers = %v", AllOffers)
	}
	// A Server with no Offers (nil) offers everything; the SLC sets AllOffers all the same.
	_, page := f.get(t, "/")
	if !strings.Contains(page, `data-offers="`+hasOffers+`"`) {
		t.Errorf("console page lacks data-offers: %.600s", page)
	}
	if !strings.Contains(page, `data-text-without-doas="administrator (all ports, settings, users; may become the superuser, root)"`) {
		t.Errorf("the role option lacks its text without doas")
	}
	_, body := f.get(t, "/api/me")
	var me struct {
		Offers []string `json:"offers"`
	}
	if err := json.Unmarshal([]byte(body), &me); err != nil || strings.Join(me.Offers, " ") != hasOffers {
		t.Errorf("/api/me offers: %v %s", err, body)
	}
	// Keys sorted: encoding/json sorts a map's keys.
	if !strings.HasPrefix(body, `{"host":`) || !strings.Contains(body, `"offers":["aaa",`) {
		t.Errorf("/api/me: %s", body)
	}
}

// An ACM7004-2's log card is a USB drive: the page's words say so there, and only there.
func TestLogDriveInPage(t *testing.T) {
	f := setup(t)
	f.login(t)
	cards := []string{"(on the log card, or on the internal USB drive)", "The log card put in or released", "Copies are also kept on the log card whenever"}
	drives := []string{"(on the log drive)", "The log drive put in or released", "Copies are also kept on the log drive whenever", "the log drive is not wiped"}
	check := func(there, gone []string) {
		t.Helper()
		_, page := f.get(t, "/")
		for _, w := range there {
			if !strings.Contains(page, w) {
				t.Errorf("the page lacks %q", w)
			}
		}
		for _, w := range gone {
			if strings.Contains(page, w) {
				t.Errorf("the page has %q", w)
			}
		}
	}
	check(cards, drives)
	f.srv.Offers = append(slices.Clone(AllOffers), OfferErase, OfferLogDrive)
	check(drives, cards)
}

func TestOffersExplicit(t *testing.T) {
	f := setup(t)
	f.srv.Offers = []string{}
	f.login(t)
	_, page := f.get(t, "/")
	if !strings.Contains(page, `data-offers=""`) {
		t.Errorf("an empty list must render data-offers=\"\": %.600s", page)
	}
	_, body := f.get(t, "/api/me")
	if !strings.Contains(body, `"offers":[]`) {
		t.Errorf("/api/me with no offers: %s", body)
	}
}

func TestNetworkExtensionsOnlyWhereOffered(t *testing.T) {
	both := `{"hostname":"x","eth0":{"mode":"both","address":"192.168.0.1/24"},"eth1":{"mode":"static","address":"192.168.250.1/24","dhcp_server":{"from":"192.168.250.100","to":"192.168.250.199"}}}`
	f := setup(t) // the SLC: AllOffers, without net-both, its DHCP server on eth1 only
	f.login(t)
	resp, body := f.send(t, "PUT", "/api/network", both)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, `eth0: \"both\" is not dhcp, static or off`) {
		t.Errorf("SLC: %d %s", resp.StatusCode, body)
	}
	for _, o := range AllOffers {
		if o == "net-both" {
			t.Errorf("AllOffers lists %s", o)
		}
	}
	srv := `{"mode":"static","address":"192.168.250.1/24","dhcp_server":{"from":"192.168.250.100","to":"192.168.250.199"}}`
	if resp, body := f.send(t, "PUT", "/api/network", `{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":`+srv+`}`); resp.StatusCode != http.StatusOK {
		t.Errorf("SLC, a DHCP server on eth1: %d %s", resp.StatusCode, body)
	}
	// The API's form keeps the server in the socket; the file does not (netcfg.FileJSON).
	if data, _ := os.ReadFile(filepath.Join(f.srv.NetDir, "network.json")); strings.Contains(string(data), `"dhcp_server"`) || !strings.Contains(string(data), `"dhcp_servers"`) {
		t.Errorf("SLC, the file: %s", data)
	}
	if _, body := f.get(t, "/api/network"); !strings.Contains(body, `"dhcp_server":{"from":"192.168.250.100","to":"192.168.250.199"}`) {
		t.Errorf("SLC, GET: %s", body)
	}
	if resp, body := f.send(t, "PUT", "/api/network", `{"hostname":"x","eth0":`+srv+`,"eth1":{"mode":"off"}}`); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "eth0: a DHCP server only on eth1") {
		t.Errorf("SLC, a DHCP server on eth0: %d %s", resp.StatusCode, body)
	}
	g := setup(t)
	g.srv.Offers = []string{"network", "net-both", "dhcp-server"}
	g.login(t)
	if resp, body := g.send(t, "PUT", "/api/network", both); resp.StatusCode != http.StatusOK {
		t.Fatalf("offered: %d %s", resp.StatusCode, body)
	}
	_, body = g.get(t, "/api/network")
	if !strings.Contains(body, `"dhcp_server":{"from":"192.168.250.100","to":"192.168.250.199"}`) || !strings.Contains(body, `"mode":"both"`) {
		t.Errorf("GET: %s", body)
	}
}

// The page's files (internal/assets) through the whole handler: each script and style has
// its gzip copy; the version the pages name makes a file kept for a year, any other URL is
// asked again each time; the ETag answers 304; gzip only to a browser that takes it; and the
// unit's security headers on all of them.
func TestStaticFiles(t *testing.T) {
	for _, p := range append(assets.Stale(mustSub(staticFS, "static")), assets.Stale(webterm.Files())...) {
		t.Error(p)
	}
	h := (&Server{}).Handler()
	get := func(target string, hdr ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	v := static.Version()
	for _, name := range []string{"/static/console.js", "/static/app.css", "/static/term/logic.js", "/static/term/vendor/xterm.js",
		"/static/term/vendor/xterm.css", "/static/logo.svg"} {
		w := get(name+"?v="+v, "Accept-Encoding", "gzip, deflate, br")
		if w.Code != 200 || w.Header().Get("Cache-Control") != assets.Immutable || w.Header().Get("Content-Encoding") != "gzip" ||
			w.Header().Get("Vary") != "Accept-Encoding" || w.Header().Get("ETag") == "" ||
			w.Header().Get("Content-Security-Policy") == "" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s?v=VERSION, gzip: %d %v", name, w.Code, w.Header())
		}
		if w := get(name + "?v=" + v); w.Header().Get("Content-Encoding") != "" || w.Header().Get("Cache-Control") != assets.Immutable {
			t.Errorf("%s?v=VERSION, no gzip: %v", name, w.Header())
		}
		for _, other := range []string{name, name + "?v=0000000000000000"} {
			if w := get(other); w.Code != 200 || w.Header().Get("Cache-Control") != assets.Revalidate {
				t.Errorf("%s: %d, Cache-Control %q", other, w.Code, w.Header().Get("Cache-Control"))
			}
		}
		etag := w.Header().Get("ETag")
		if w := get(name+"?v="+v, "Accept-Encoding", "gzip", "If-None-Match", etag); w.Code != http.StatusNotModified || w.Body.Len() != 0 {
			t.Errorf("%s with its ETag: %d", name, w.Code)
		}
	}
	// Every page names its files with the version.
	_, page := setup(t).get(t, "/login")
	if !strings.Contains(page, `href="/static/app.css?v=`+v+`"`) {
		t.Errorf("/login does not name app.css with the version %s", v)
	}
}
