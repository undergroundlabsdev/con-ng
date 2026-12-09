// SPDX-License-Identifier: GPL-2.0-only

package webterm

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The vendored xterm files are the ones named in SHA256SUMS, and their licence is with them.
func TestVendoredFiles(t *testing.T) {
	sums, err := fs.ReadFile(Files(), "vendor/SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(sums)), "\n")
	if len(lines) < 3 {
		t.Fatalf("SHA256SUMS has %d lines", len(lines))
	}
	for _, line := range lines {
		fields := strings.Fields(line)
		data, err := fs.ReadFile(Files(), "vendor/"+fields[1])
		if err != nil {
			t.Error(err)
			continue
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != fields[0] {
			t.Errorf("%s does not match SHA256SUMS", fields[1])
		}
	}
	if _, err := fs.Stat(Files(), "vendor/LICENSE.xterm"); err != nil {
		t.Error(err)
	}
}

// Handler serves every file under Prefix with the bytes Files holds, which is what a web UI
// that mounts it gets; mothership's web UI mounts the same handler (its test extends this).
func TestHandlerServesTheFiles(t *testing.T) {
	h := Handler()
	for _, name := range []string{"terminal.js", "termtools.js", "keys.js", "logic.js", "term.css", "vendor/xterm.js", "vendor/addon-fit.js", "vendor/xterm.css"} {
		want, err := fs.ReadFile(Files(), name)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, Prefix+name, nil))
		if rec.Code != 200 || rec.Body.String() != string(want) {
			t.Errorf("%s: %d, %d bytes (want %d)", name, rec.Code, rec.Body.Len(), len(want))
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, Prefix+"nonesuch.js", nil))
	if rec.Code != 404 {
		t.Errorf("a file that is not there: %d", rec.Code)
	}
}

// The script takes what is the host's own from the page, so it names none of the unit's URLs.
func TestTerminalScriptHasNoHostURLs(t *testing.T) {
	for _, name := range []string{"terminal.js", "termtools.js", "keys.js"} {
		data, _ := fs.ReadFile(Files(), name)
		for _, bad := range []string{"/ws/", "/api/", "/login"} {
			if strings.Contains(string(data), bad) {
				t.Errorf("%s names %q", name, bad)
			}
		}
	}
}
