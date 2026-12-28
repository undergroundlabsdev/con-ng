// SPDX-License-Identifier: GPL-2.0-only

package webterm

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"strings"
	"testing"

	"con-ng/console/internal/assets"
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
func TestTheFilesAreThere(t *testing.T) {
	for _, name := range []string{"terminal.js", "termtools.js", "keys.js", "logic.js", "term.css", "vendor/xterm.js", "vendor/addon-fit.js", "vendor/xterm.css"} {
		if data, err := fs.ReadFile(Files(), name); err != nil || len(data) == 0 {
			t.Errorf("%s: %v, %d bytes", name, err, len(data))
		}
	}
}

// Each script and style has its gzip copy, of its present contents (go generate makes them).
func TestGzipCopies(t *testing.T) {
	for _, p := range assets.Stale(Files()) {
		t.Error(p)
	}
}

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
