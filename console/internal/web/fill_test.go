// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"io"
	"log"
	"net/http/httptest"
	"testing"
	"time"

	"con-ng/console/internal/answers"
	"con-ng/console/internal/answers/answertest"
	"con-ng/console/internal/connlimit"
	"con-ng/console/internal/notice"
)

// Bodies that are sent and not read, before a login, take little memory.
func TestUnreadBodies(t *testing.T) {
	if !answertest.Exact(t) {
		return
	}
	f := setup(t)
	if err := notice.Write(f.srv.NetDir, longNotice()); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(f.ts.Config.Handler)
	ts.Listener = connlimit.New(ts.Listener, 64, 16)
	ts.Config.ConnContext = connlimit.WithConn
	ts.Config.HTTP2 = answers.HTTP2(16)
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	addr := ts.Listener.Addr().String()
	fill := answertest.NewFill(t, addr, []string{"127.0.0.2", "127.0.0.3", "127.0.0.4"}, 16)
	grown := answertest.Heap(64<<20, func() {
		fill.Start(addr, "/login")
		time.Sleep(3 * time.Second)
	}, fill.Stop)
	fill.Stop()
	t.Logf("%d KB sent: %.1f MiB", fill.Sent.Load()>>10, float64(grown)/(1<<20))
	if grown > 24<<20 { // measured 11 to 13; 47 to 52 with Go's own windows
		t.Errorf("%.1f MiB are held for bodies that nobody reads", float64(grown)/(1<<20))
	}
}
