// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http/httptest"
	"strings"
	"testing"

	"con-ng/console/internal/webterm/screen"
)

// TestScreenFrame: mothership serves the locked frame's files as a unit does (package screen;
// make console-test runs it with the screens' build tags too).
func TestScreenFrame(t *testing.T) {
	f := newFixture(t)
	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "https://"+host+path, nil)
		r.Header.Set("Accept-Encoding", "gzip")
		w := httptest.NewRecorder()
		f.h.ServeHTTP(w, r)
		return w
	}
	files := screen.Files()
	for _, kind := range []string{screen.VNC, screen.RDP, screen.ILO4} {
		url := files.URL(screen.FrameName(kind))
		if url == "" {
			if w := get(screen.Prefix + "0123/" + screen.FrameName(kind)); w.Code != 404 {
				t.Errorf("%s, not in this program: %d", kind, w.Code)
			}
			continue
		}
		w := get(url)
		if p := w.Header()["Content-Security-Policy"]; w.Code != 200 || len(p) != 1 || !strings.HasSuffix(p[0], "; sandbox allow-scripts") {
			t.Errorf("%s: %d %q", kind, w.Code, p)
		}
	}
	if p := get("/login").Header()["Content-Security-Policy"]; len(p) != 1 || !strings.HasPrefix(p[0], "default-src 'self'; ") || !strings.Contains(p[0], "frame-ancestors 'none'") {
		t.Errorf("a page: %q", p)
	}
}
