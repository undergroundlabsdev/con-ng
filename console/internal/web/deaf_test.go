// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"con-ng/console/internal/answers"
	"con-ng/console/internal/answers/answertest"
	"con-ng/console/internal/connlimit"
	"con-ng/console/internal/guard"
	"con-ng/console/internal/guard/guardtest"
)

// A connection that takes not a byte ends after the strangers' time, unless it is that of
// someone logged in, who has longer.
func TestDeafConnectionEnds(t *testing.T) {
	answertest.Short(t, &answers.Wait, time.Second)
	answertest.Short(t, &answers.WaitKnown, 6*time.Second)
	f := setup(t)
	f.srv.LoggedIn = connlimit.Keep
	ended := make(chan bool, 1)
	ts := httptest.NewUnstartedServer(f.ts.Config.Handler)
	l := connlimit.New(smallBuffers{ts.Listener}, 64, 16)
	l.Wait = answers.Wait
	ts.Listener = l
	ts.Config.ConnContext = connlimit.WithConn
	ts.Config.HTTP2 = answers.HTTP2(16)
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			ended <- true
		}
	}
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	addr := ts.Listener.Addr().String()
	tok, err := f.srv.Sessions.New("admin", func() string { u, _ := f.srv.Users.Lookup("admin"); return u.Stamp() }())
	if err != nil {
		t.Fatal(err)
	}
	guardtest.Note(&http.Response{Header: http.Header{"Set-Cookie": {cookieName + "=" + tok}, guard.KeyHeader: {f.srv.Guard.Key(tok)}}})
	for _, c := range []struct {
		name        string
		cookies     []*http.Cookie
		least, most time.Duration
	}{
		{"stranger", nil, 0, 4 * time.Second},
		{"logged in, files only", []*http.Cookie{{Name: cookieName, Value: tok}}, 5 * time.Second, 20 * time.Second},
	} {
		k := answertest.DialDeaf(t, addr)
		began := time.Now()
		for range 16 {
			k.Send("GET", addr, "/static/term/vendor/xterm.js", "", c.cookies...)
		}
		select {
		case <-ended:
			if d := time.Since(began); d < c.least || d > c.most {
				t.Errorf("%s: ended after %v", c.name, d)
			}
		case <-time.After(c.most):
			t.Errorf("%s: still open after %v", c.name, c.most)
			<-ended
		}
	}
}
