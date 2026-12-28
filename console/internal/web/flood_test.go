// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/answers"
	"con-ng/console/internal/answers/answertest"
	"con-ng/console/internal/connlimit"
	"con-ng/console/internal/guard/guardtest"
	"con-ng/console/internal/notice"
)

// Many who take none of their answers, before a login and after one: what waits for them
// stays small, and others get their pages.
func TestFlood(t *testing.T) {
	if !answertest.Exact(t) {
		return
	}
	f := setup(t)
	if err := notice.Write(f.srv.NetDir, longNotice()); err != nil {
		t.Fatal(err)
	}
	line := strings.Repeat("a line of the activity record ", 4) + "\n"
	os.WriteFile(f.srv.AuditPath, []byte(strings.Repeat(line, 256<<10/len(line))), 0o600)
	os.WriteFile(f.srv.AuditPath+".1", []byte(strings.Repeat(line, 256<<10/len(line))), 0o600)
	logs := t.TempDir()
	os.MkdirAll(filepath.Join(logs, "port-01"), 0o700)
	os.WriteFile(filepath.Join(logs, "port-01", "2026-01-02.log"), []byte(strings.Repeat(line, 3<<20/len(line))), 0o600)
	f.srv.Ports.Logs(logs)
	t.Cleanup(f.srv.Ports.Close)
	f.srv.LoggedIn, f.srv.Checking = connlimit.Keep, connlimit.Hold

	ts := httptest.NewUnstartedServer(f.ts.Config.Handler)
	ts.Listener = connlimit.New(ts.Listener, 64, 16) // the unit's
	ts.Config.ConnContext = connlimit.WithConn
	ts.Config.HTTP2 = answers.HTTP2(16)
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	addr := ts.Listener.Addr().String()

	person := func(ip string) *http.Client {
		jar, _ := cookiejar.New(nil)
		tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true,
			DialContext: (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}).DialContext}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: guardtest.Transport{Transport: tr}, Jar: jar, Timeout: 20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	login := func(c *http.Client) int {
		t.Helper()
		r, _ := http.NewRequest("POST", ts.URL+"/login", strings.NewReader(url.Values{"name": {"admin"}, "password": {"the right password"}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", ts.URL)
		resp, err := c.Do(r)
		if err != nil {
			t.Error(err)
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	get := func(c *http.Client, path, want string) {
		t.Helper()
		began := time.Now()
		resp, err := c.Get(ts.URL + path)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			return
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(b), want) {
			t.Errorf("%s: %d, %d bytes, %v", path, resp.StatusCode, len(b), err)
		}
		if d := time.Since(began); d > 15*time.Second {
			t.Errorf("%s: %v", path, d)
		}
	}
	admin := person("127.0.0.9")
	if code := login(admin); code != http.StatusOK {
		t.Fatalf("login: %d", code)
	}
	flooder := person("127.0.0.8")
	login(flooder)
	cookies := flooder.Jar.Cookies(mustURL(ts.URL))
	sources := []string{"127.0.0.2", "127.0.0.3", "127.0.0.4"}

	for _, c := range []struct {
		name    string
		deaf    bool
		cookies []*http.Cookie
		paths   []string
	}{
		{"login page", false, nil, []string{"/login"}},
		{"files", false, nil, []string{"/static/console.js", "/static/term/vendor/xterm.js"}},
		{"small answers", false, nil, []string{"/static/none", "/api/me"}},
		{"nothing read", true, nil, []string{"/static/term/vendor/xterm.js"}},
		{"logged in, a log", false, cookies, []string{"/api/ports/1/logs/2026-01-02"}},
		{"logged in, a search", false, cookies, []string{"/api/ports/1/logs/2026-01-02?q=record"}},
		{"logged in, the activity", false, cookies, []string{"/api/audit"}},
		{"logged in, pages and files", false, cookies, []string{"/", "/api/ports", "/static/console.js", "/api/settings/backup"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			fl := answertest.NewFlood(t, addr, sources, 16, c.deaf, c.cookies, c.paths...)
			grown := answertest.Heap(64<<20, func() {
				fl.Start()
				end := time.After(3 * time.Second)
				for {
					get(admin, "/", "con-ng")
					get(admin, "/static/console.js", "function")
					get(admin, "/api/ports", "[")
					select {
					case <-end:
						return
					case <-time.After(200 * time.Millisecond):
					}
				}
			}, fl.Stop)
			new := person("127.0.0.7") // and someone who comes only now
			get(new, "/login", "password")
			if code := login(new); code != http.StatusOK {
				t.Errorf("login during the flood: %d", code)
			}
			new.CloseIdleConnections()
			fl.Stop()
			t.Logf("%d at once on a connection, %d asked, %d given up: %.1f MiB; counted %v and %v", fl.Streams.Load(), fl.Asked.Load(), fl.Ended.Load(), float64(grown)/(1<<20), most(&f.srv.answers.Strangers), most(&f.srv.answers.People))
			// Measured 5 to 15 MiB on 64 bits, on a busy machine too; without the bounds 126 and up.
			const most = 24
			if grown > most<<20 {
				t.Errorf("%.1f MiB wait for those who take nothing", float64(grown)/(1<<20))
			}
		})
	}
}

// most is the most bytes a pool has counted so far.
func most(p *answers.Pool) int64 { _, n := p.Held(); return n }
