// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// HEAD of a file, a log or the backup gives the headers alone: nothing is read or made, no
// download is recorded, and nobody waits for the accounts' lock.
func TestHead(t *testing.T) {
	f := setupRecovery(t)
	logs := t.TempDir()
	f.srv.Ports.Logs(logs)
	t.Cleanup(f.srv.Ports.Close)
	os.MkdirAll(filepath.Join(logs, "port-01"), 0o700)
	const size = 40 << 20
	for _, p := range []string{filepath.Join(f.srv.RecoveryStore.Dir, "image.bin"), filepath.Join(logs, "port-01", "2026-01-02.log")} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(p, size); err != nil {
			t.Fatal(err)
		}
	}
	_, release, err := f.srv.Users.Hold()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	f.client.Timeout = 5 * time.Second
	for _, c := range []struct{ path, ctype, length string }{
		{"/api/recovery/files/image.bin", "application/octet-stream", strconv.Itoa(size)},
		{"/api/ports/1/logs/2026-01-02", "text/plain; charset=utf-8", ""},
		{"/api/ports/1/logs/2026-01-02?q=x", "text/plain; charset=utf-8", ""},
		{"/api/settings/backup", "application/gzip", ""},
	} {
		var was, now runtime.MemStats
		runtime.ReadMemStats(&was)
		resp, _ := f.send(t, http.MethodHead, c.path, "")
		runtime.ReadMemStats(&now)
		h := resp.Header
		if resp.StatusCode != http.StatusOK || h.Get("Content-Type") != c.ctype || h.Get("Content-Length") != c.length {
			t.Errorf("%s: %d %v", c.path, resp.StatusCode, h)
		}
		if n := now.TotalAlloc - was.TotalAlloc; n > 700<<10 {
			t.Errorf("%s: %d KB were taken", c.path, n>>10)
		}
	}
	if b, _ := os.ReadFile(f.srv.AuditPath); strings.Contains(string(b), "downloaded") {
		t.Errorf("a download is recorded: %s", b)
	}
	if resp, _ := f.send(t, http.MethodHead, "/api/recovery/files/none", ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a file that is not there: %d", resp.StatusCode)
	}
}
