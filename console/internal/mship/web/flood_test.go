// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/answers"
	"con-ng/console/internal/answers/answertest"
	"con-ng/console/internal/connlimit"
	"con-ng/console/internal/guard/guardtest"
	"con-ng/console/internal/notice"
)

// Many who take none of their answers, before a login and after one: what waits for them is
// bounded, and others get their pages.
func TestFlood(t *testing.T) {
	if !answertest.Exact(t) {
		return
	}
	f := newFixture(t)
	f.clk.t = time.Now()
	f.addUser("ann", "ann's password", []string{f.admins}, false)
	for i := range 200 { // a page of some length
		f.branch(fmt.Sprintf("branch %d", i), f.root, nil, nil, nil)
	}
	if _, err := SetNotice(f.db, "test", strings.Repeat(`"`, 900)+strings.Repeat("a", notice.MaxLen-900)); err != nil {
		t.Fatal(err)
	}
	f.srv.LoggedIn, f.srv.Checking = connlimit.Keep, connlimit.Hold
	ts := httptest.NewUnstartedServer(f.srv.Handler())
	ts.Listener = connlimit.New(ts.Listener, 1024, 256) // mothership's
	ts.Config.ConnContext = connlimit.WithConn
	ts.Config.HTTP2 = answers.HTTP2(16)
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	addr := ts.Listener.Addr().String()

	person := func(ip string) *http.Client {
		t.Helper()
		jar, _ := cookiejar.New(nil)
		tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true,
			DialContext: (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}).DialContext}
		t.Cleanup(tr.CloseIdleConnections)
		// A page takes up to 0.3 s meanwhile, but 13 s with -race, and over a minute on a busy machine.
		c := &http.Client{Transport: guardtest.Transport{Transport: tr}, Jar: jar, Timeout: 4 * time.Minute,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		r, _ := http.NewRequest("POST", ts.URL+"/login", strings.NewReader(url.Values{"name": {"ann"}, "password": {"ann's password"}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", ts.URL)
		resp, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("login: %d", resp.StatusCode)
		}
		return c
	}
	get := func(c *http.Client, path, want string) {
		t.Helper()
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
	}
	admin := person("127.0.0.9")
	u, _ := url.Parse(ts.URL)
	cookies := person("127.0.0.8").Jar.Cookies(u)

	for _, c := range []struct {
		name    string
		cookies []*http.Cookie
		most    int64 // MiB; measured about half
		paths   []string
	}{
		{"login page and files", nil, 96, []string{"/login", "/static/home.js", "/none"}},
		{"a login that is none", []*http.Cookie{{Name: cookieName, Value: strings.Repeat("0", 64)}}, 96, []string{"/login", "/static/home.js"}},
		{"logged in", cookies, 160, []string{"/", "/devices", "/api/tree", "/static/term/vendor/xterm.js"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			fl := answertest.NewFlood(t, addr, []string{"127.0.0.2", "127.0.0.3", "127.0.0.4"}, 64, false, c.cookies, c.paths...)
			grown := answertest.Heap(256<<20, func() {
				fl.Start()
				for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
					get(admin, "/", "</html>")
					get(admin, "/static/home.js", "function")
				}
			}, fl.Stop)
			person("127.0.0.7").CloseIdleConnections() // someone who comes only now
			fl.Stop()
			_, s := f.srv.answers.Strangers.Held()
			_, p := f.srv.answers.People.Held()
			t.Logf("%d at once on a connection, %d asked, %d given up: %.1f MiB; counted %d and %d", fl.Streams.Load(), fl.Asked.Load(), fl.Ended.Load(), float64(grown)/(1<<20), s, p)
			if grown > c.most<<20 {
				t.Errorf("%.1f MiB wait for those who take nothing", float64(grown)/(1<<20))
			}
		})
	}
}
