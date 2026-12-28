// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"con-ng/console/internal/webterm/screen"
)

// TestScreenFrame: the locked frame's files as this program was built (make console-test runs
// it with all the screens' build tags too): with the frame's headers and not the pages', the
// same with and without a login; all else keeps its headers.
func TestScreenFrame(t *testing.T) {
	f := setup(t)
	get := func(path string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", f.ts.URL+path, nil)
		req.Header.Set("Accept-Encoding", "gzip") // (set by hand: it is not unpacked)
		resp, err := f.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp, string(b)
	}
	files := screen.Files()
	out := map[string]string{}
	for _, name := range []string{"port.js", "frame-vnc.html", "frame-rdp.html", "frame-ilo4.html"} {
		url := files.URL(name)
		if url == "" {
			if resp, _ := get(screen.Prefix + "0123/" + name); resp.StatusCode != 404 || resp.Header.Get("Content-Security-Policy") != PagePolicy {
				t.Errorf("%s, not in this program: %d %v", name, resp.StatusCode, resp.Header)
			}
			continue
		}
		resp, body := get(url)
		out[url] = body
		p := resp.Header["Content-Security-Policy"]
		if resp.StatusCode != 200 || len(p) != 1 || !strings.HasPrefix(p[0], "default-src 'none'; script-src https://"+strings.TrimPrefix(f.ts.URL, "https://")+screen.Prefix) ||
			!strings.HasSuffix(p[0], "; sandbox allow-scripts") || strings.Contains(p[0], "wasm") != (name == "frame-rdp.html") {
			t.Errorf("%s: %d %q", name, resp.StatusCode, p)
		}
		if resp.Header.Get("Set-Cookie") != "" || strings.HasSuffix(name, ".html") && resp.Header.Get("X-Frame-Options") != "" || !strings.Contains(resp.Header.Get("Cache-Control"), "immutable") {
			t.Errorf("%s: %v", name, resp.Header)
		}
	}
	if (len(out) > 0) != (len(files.Kinds()) > 0) {
		t.Errorf("%d files, kinds %q", len(out), files.Kinds())
	}
	f.login(t)
	for url, was := range out {
		if _, body := get(url); body != was {
			t.Errorf("%s: another file for a user who is logged in", url)
		}
	}
	for _, path := range []string{"/", "/login", "/static/console.js", "/static/term/logic.js", "/nothing"} {
		resp, _ := get(path)
		if p := resp.Header["Content-Security-Policy"]; len(p) != 1 || p[0] != "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'" {
			t.Errorf("%s: %q", path, p)
		}
		if resp.Header.Get("Access-Control-Allow-Origin") != "" || resp.Header.Get("Cross-Origin-Resource-Policy") != "same-origin" {
			t.Errorf("%s: open to others: %v", path, resp.Header)
		}
	}
}
