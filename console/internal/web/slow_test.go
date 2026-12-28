// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/answers"
	"con-ng/console/internal/answers/answertest"
	"con-ng/console/internal/connlimit"
	"con-ng/console/internal/guard/guardtest"
)

// slowLine reads at a rate (bytes a second).
type slowLine struct {
	net.Conn
	rate int
}

func (c slowLine) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p[:min(len(p), 1024)])
	time.Sleep(time.Duration(n) * time.Second / time.Duration(c.rate))
	return n, err
}

// smallBuffers keeps the kernel from taking most of an answer at once.
type smallBuffers struct{ net.Listener }

func (l smallBuffers) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		c.(*net.TCPConn).SetWriteBuffer(16 << 10)
	}
	return c, err
}

// Someone logged in gets all of a page's requests, and a log beside them, over a slow link.
// Ten times as fast as a link of 5 KB/s, with a tenth of the time.
func TestSlowLink(t *testing.T) {
	answertest.Short(t, &answers.Wait, answers.Wait/10)
	answertest.Short(t, &answers.WaitKnown, answers.WaitKnown/10)
	for _, h2 := range []bool{true, false} {
		name, rate := "HTTP/2", 50_000
		if !h2 {
			name, rate = "HTTP/1.1", 50_000/6 // six connections share the link
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := setup(t)
			logs := t.TempDir()
			os.MkdirAll(filepath.Join(logs, "port-01"), 0o700)
			day := strings.Repeat("10:00:00 a line that a switch sent, of usual length\n", 3000)
			os.WriteFile(filepath.Join(logs, "port-01", "2026-01-02.log"), []byte(day), 0o600)
			f.srv.Ports.Logs(logs)
			t.Cleanup(f.srv.Ports.Close)
			os.WriteFile(f.srv.AuditPath, []byte(strings.Repeat("2026-12-01 10:00:00 admin: port 1: speed 9600\n", 3000)), 0o600)
			ts := httptest.NewUnstartedServer(f.ts.Config.Handler)
			l := connlimit.New(smallBuffers{ts.Listener}, 64, 16)
			l.Wait = answers.Wait
			ts.Listener = l
			ts.Config.ConnContext = connlimit.WithConn
			f.srv.LoggedIn, f.srv.WasLoggedIn = connlimit.Keep, connlimit.Kept
			ts.Config.HTTP2 = answers.HTTP2(16)
			ts.EnableHTTP2 = true
			ts.StartTLS()
			t.Cleanup(ts.Close)
			f.ts, f.client = ts, ts.Client()
			f.client.Transport = guardtest.Transport{Transport: f.client.Transport.(*http.Transport)}
			f.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			f.loginAs(t, "admin", "the right password")
			tr := ts.Client().Transport.(guardtest.Transport).Transport.Clone()
			tr.ForceAttemptHTTP2 = h2
			if !h2 {
				p := new(http.Protocols)
				p.SetHTTP1(true)
				tr.Protocols, tr.TLSClientConfig.NextProtos, tr.MaxConnsPerHost = p, nil, 6
			}
			tr.DialContext = nil
			tr.Dial = func(n, a string) (net.Conn, error) {
				c, err := net.Dial(n, a)
				if err != nil {
					return nil, err
				}
				c.(*net.TCPConn).SetReadBuffer(4096)
				return slowLine{c, rate}, nil
			}
			t.Cleanup(tr.CloseIdleConnections)
			cl := &http.Client{Transport: guardtest.Transport{Transport: tr}, Jar: f.client.Jar}
			get := func(p string) {
				resp, err := cl.Get(ts.URL + p)
				if err != nil {
					t.Errorf("%s: %v", p, err)
					return
				}
				defer resp.Body.Close()
				b, err := io.ReadAll(resp.Body)
				if err != nil || resp.StatusCode != http.StatusOK {
					t.Errorf("%s: %d, %d bytes, %v", p, resp.StatusCode, len(b), err)
				}
				if strings.Contains(p, "/logs/") && string(b) != day {
					t.Errorf("%s: %d bytes of %d", p, len(b), len(day))
				}
			}
			get("/")
			var wg sync.WaitGroup
			for _, p := range strings.Fields(`/static/theme.js /static/first.js /static/app.css /static/term/term.css
				/static/term/logic.js /static/ui.js /static/term/keys.js /static/console.js /static/logo.svg
				/static/term/vendor/xterm.js /static/term/terminal.js /static/term/termtools.js /api/ports
				/api/status /api/audit /api/settings/backup /api/ports/1/logs/2026-01-02`) {
				wg.Go(func() { get(p) })
			}
			wg.Wait()
		})
	}
}
