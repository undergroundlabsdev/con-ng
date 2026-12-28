// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"con-ng/console/internal/answers"
	"con-ng/console/internal/answers/answertest"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/guard/guardtest"
	"con-ng/console/internal/notice"
)

// longNotice makes the login page more than the 4 KB a handler can write without its client.
const quotes = 900

func longNotice() string {
	return strings.Repeat(`"`, quotes) + strings.Repeat("a", notice.MaxLen-quotes)
}

// Clients that take nothing of the answer to a wrong password keep no place of the logins,
// and not their connection's: the next person logs in at once.
func TestNoPlaceHeldByAnAnswer(t *testing.T) {
	answertest.Short(t, &answers.Wait, 3*time.Second)
	answertest.Short(t, &answers.WaitKnown, 3*time.Second)
	f := rightsFixture(t)
	if err := notice.Write(f.srv.NetDir, longNotice()); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Users.SetPolicy(auth.Policy{MinLength: 8, Classes: 1, History: 2}); err != nil {
		t.Fatal(err)
	}
	if n := len(notice.Read(f.srv.NetDir)); n != notice.MaxLen+1 {
		t.Fatalf("the notice is %d bytes", n)
	}
	var held atomic.Int32
	f.srv.Checking = func(context.Context) func() {
		held.Add(1)
		return func() { held.Add(-1) }
	}
	ts := httptest.NewUnstartedServer(f.ts.Config.Handler)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	addr := ts.Listener.Addr().String()
	free := func(what string) {
		t.Helper()
		if n := f.srv.hashing.Load(); n != 0 {
			t.Errorf("%s: %d places are held", what, n)
		}
		if n := held.Load(); n != 0 {
			t.Errorf("%s: %d connections are held", what, n)
		}
		forms, _ := f.srv.forms.Held()
		bodies, _ := f.srv.bodies.Held()
		if forms+bodies != 0 {
			t.Errorf("%s: %d bytes are held", what, forms+bodies)
		}
		if !lookingBack.TryLock() {
			t.Errorf("%s: the look at old passwords is held", what)
		} else {
			lookingBack.Unlock()
		}
	}
	var clients []*answertest.Client
	var ids []uint32
	for range hashSlots {
		c := answertest.Dial(t, addr)
		id := c.Send("POST", addr, "/login", "name=boss&password=wrong")
		c.Answered(id)
		clients, ids = append(clients, c), append(ids, id)
	}
	free("wrong passwords")
	f.ts, f.client = ts, ts.Client()
	f.client.Transport = guardtest.Transport{Transport: f.client.Transport.(*http.Transport)}
	f.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	f.loginAs(t, "admin", "the right password")
	for i, c := range clients {
		c.GivenUp(ids[i])
	}

	// The same for one's own password, and for a page of someone logged in.
	c := answertest.Dial(t, addr)
	cookies := f.client.Jar.Cookies(mustURL(ts.URL))
	form := url.Values{"current": {"wrong"}, "new": {"another password"}, "again": {"another password"}}
	id := c.Send("POST", addr, "/password", form.Encode(), cookies...)
	c.Answered(id)
	free("one's own password")
	c.GivenUp(id)
	id = c.Send("GET", addr, "/", "", cookies...)
	c.Answered(id)
	c.GivenUp(id)
}
