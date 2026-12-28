// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/answers"
	"con-ng/console/internal/answers/answertest"
	"con-ng/console/internal/connlimit"
	"con-ng/console/internal/notice"
)

// Strangers who flood from the very address of someone who wants to log in (one NAT, one
// IPv6 /64) do not take the login page and its files away.
func TestLoginPageBesideAFlood(t *testing.T) {
	f := setup(t)
	if err := notice.Write(f.srv.NetDir, longNotice()); err != nil {
		t.Fatal(err)
	}
	f.srv.LoggedIn, f.srv.Checking = connlimit.Keep, connlimit.Hold
	ts := httptest.NewUnstartedServer(f.ts.Config.Handler)
	// One more for a source than the unit has: the 17th pushes out the oldest there, whose
	// flooder comes back and pushes out the next, which on a busy machine reaches ours.
	l := connlimit.New(ts.Listener, 64, 17)
	l.Wait = answers.Wait
	ts.Listener = l
	ts.Config.ConnContext = connlimit.WithConn
	ts.Config.HTTP2 = answers.HTTP2(16)
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	const from = "127.0.0.2"
	files := regexp.MustCompile(`"(/static/[^"]*)"`)
	load := func() (failed []string) {
		tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true,
			DialContext: (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}).DialContext}
		defer tr.CloseIdleConnections()
		c := &http.Client{Transport: tr, Timeout: 10 * time.Second}
		var mu sync.Mutex
		get := func(path string) string {
			resp, err := c.Get(ts.URL + path)
			var b []byte
			status := 0
			if err == nil {
				b, err = io.ReadAll(resp.Body)
				resp.Body.Close()
				status = resp.StatusCode
			}
			if err != nil || status != http.StatusOK {
				mu.Lock()
				failed = append(failed, fmt.Sprintf("%s: %d %v", path, status, err))
				mu.Unlock()
			}
			return string(b)
		}
		page := get("/login")
		var wg sync.WaitGroup
		for _, m := range files.FindAllStringSubmatch(page, -1) {
			wg.Go(func() { get(strings.ReplaceAll(m[1], "&amp;", "&")) })
		}
		wg.Wait()
		return failed
	}
	for _, c := range []struct {
		conns int
		path  string
	}{{4, "/login"}, {16, "/login"}, {4, "/static/console.js"}, {16, "/static/console.js"}} {
		t.Run(fmt.Sprintf("%d connections, %s", c.conns, c.path), func(t *testing.T) {
			fl := answertest.NewFlood(t, ts.Listener.Addr().String(), []string{from}, c.conns, false, nil, c.path)
			fl.Start()
			defer fl.Stop()
			time.Sleep(300 * time.Millisecond)
			came := 0
			for range 12 {
				if failed := load(); failed == nil {
					came++
				} else {
					t.Log(failed)
				}
				time.Sleep(50 * time.Millisecond)
			}
			t.Logf("%d of 12, %d asked", came, fl.Asked.Load())
			if came != 12 {
				t.Errorf("the login page and its files came %d times of 12", came)
			}
		})
	}
}
