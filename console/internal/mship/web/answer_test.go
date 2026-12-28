// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"con-ng/console/internal/answers"
	"con-ng/console/internal/answers/answertest"
	"con-ng/console/internal/guard/guardtest"
	"con-ng/console/internal/notice"
)

// Clients that take nothing of the answer to a wrong password, a wrong code or a form keep
// neither their connection's place nor the bytes of what they sent.
func TestNoPlaceHeldByAnAnswer(t *testing.T) {
	answertest.Short(t, &answers.Wait, 2*time.Second)
	answertest.Short(t, &answers.WaitKnown, 2*time.Second)
	f := newFixture(t)
	f.clk.t = time.Now() // a cookie's end is by the client's clock
	f.addUser("ann", "ann's password", []string{f.admins}, false)
	f.addUser("tom", "tom's password", nil, true)
	// The login page is more than the 4 KB a handler can write without its client.
	if _, err := SetNotice(f.db, "test", strings.Repeat(`"`, 900)+strings.Repeat("a", notice.MaxLen-900)); err != nil {
		t.Fatal(err)
	}
	var held atomic.Int32
	f.srv.Checking = func(context.Context) func() {
		held.Add(1)
		return func() { held.Add(-1) }
	}
	ts := httptest.NewUnstartedServer(f.srv.Handler())
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	addr := ts.Listener.Addr().String()
	free := func(what string) {
		t.Helper()
		if n := held.Load(); n != 0 {
			t.Errorf("%s: %d connections are held", what, n)
		}
		forms, _ := f.srv.forms.Held()
		bodies, _ := f.srv.bodies.Held()
		if forms+bodies != 0 {
			t.Errorf("%s: %d bytes are held", what, forms+bodies)
		}
	}
	c := answertest.Dial(t, addr)
	id := c.Send("POST", addr, "/login", "name=ann&password=wrong")
	c.Answered(id)
	free("a wrong password")
	c.GivenUp(id)

	login := func(name, password string) []*http.Cookie {
		t.Helper()
		jar, _ := cookiejar.New(nil)
		client := *ts.Client()
		client.Jar = jar
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		r, _ := http.NewRequest("POST", ts.URL+"/login", strings.NewReader(url.Values{"name": {name}, "password": {password}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", ts.URL)
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		guardtest.Note(resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("login: %d", resp.StatusCode)
		}
		return resp.Cookies()
	}
	id = c.Send("POST", addr, "/login/code", "code=000000", login("tom", "tom's password")...)
	c.Answered(id)
	free("a wrong code")
	c.GivenUp(id)

	id = c.Send("POST", addr, "/notice", "notice="+strings.Repeat("a", notice.MaxLen+1), login("ann", "ann's password")...)
	c.Answered(id)
	free("a form")
	c.GivenUp(id)
}
