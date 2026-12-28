// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/auth"
)

// serveLogs is serve with port logs kept in logs.
func serveLogs(t *testing.T, dir, logs string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, config{state: dir, listen: "127.0.0.1:0", attachSocket: filepath.Join(dir, "attach.sock"), sim: true,
			logs: logs, logsMax: 10}, &syncBuffer{}, ready)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("run ended with %v", err)
		}
	})
	select {
	case addr := <-ready:
		return addr
	case err := <-done:
		done <- nil
		t.Fatalf("the service did not start: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the service did not start in 10 s")
	}
	return ""
}

// A system removed takes its log away: the system defined next at its number (NET-A again,
// the first free one), and the user given that one, see none of the former's days on any
// route; the old days are in a folder set aside beside the ports' (I1).
func TestRemovedSystemsLogNotShownToSuccessor(t *testing.T) {
	dir := stateDir(t, true)
	users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := users.Create("bob", "bob's password", auth.RoleUser, []int{}, nil, false); err != nil {
		t.Fatal(err)
	}
	logs := t.TempDir()
	addr := serveLogs(t, dir, logs)
	admin := webAs(t, addr, "admin", "a password")
	if st, body := admin("POST", "/api/systems", `{"name":"core-router","host":"192.0.2.1","username":"netops"}`); st != http.StatusCreated || !strings.Contains(body, `"n":101`) {
		t.Fatalf("define: %d %s", st, body)
	}
	old := filepath.Join(logs, "port-101")
	if err := os.MkdirAll(old, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "2026-12-01.log"), []byte("10:00:00 core-router# show running-config\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if st, body := admin("DELETE", "/api/systems/101", ""); st != http.StatusNoContent {
		t.Fatalf("remove: %d %s", st, body)
	}
	if st, body := admin("POST", "/api/systems", `{"name":"lab-switch","host":"192.0.2.2","username":"netops"}`); st != http.StatusCreated || !strings.Contains(body, `"n":101`) {
		t.Fatalf("define the next: %d %s", st, body)
	}
	if st, body := admin("PUT", "/api/users/bob", `{"systems":{"101":"use"}}`); st != http.StatusOK {
		t.Fatalf("grant: %d %s", st, body)
	}
	bob := webAs(t, addr, "bob", "bob's password")
	if st, body := bob("GET", "/api/ports/101/logs", ""); st != http.StatusOK || !strings.Contains(body, `"days":[]`) {
		t.Errorf("bob's list of NET-A's days: %d %s", st, body)
	}
	for _, who := range []func(string, string, string) (int, string){bob, admin} {
		for _, p := range []string{"/api/ports/101/logs/2026-12-01", "/api/ports/101/logs/2026-12-01?q=core"} {
			if st, body := who("GET", p, ""); st == http.StatusOK || strings.Contains(body, "core-router#") {
				t.Errorf("GET %s: %d %s", p, st, body)
			}
		}
	}
	matches, _ := filepath.Glob(filepath.Join(logs, "port-101.removed-*", "2026-12-01.log"))
	if len(matches) != 1 {
		t.Fatalf("the aside folder: %v", matches)
	}
	if b, _ := os.ReadFile(matches[0]); !strings.Contains(string(b), "core-router#") {
		t.Errorf("the aside day: %q", b)
	}
	rec, _ := os.ReadFile(filepath.Join(dir, "audit.log"))
	if want := "system NET-A removed: its log is kept aside as " + filepath.Base(filepath.Dir(matches[0])); !strings.Contains(string(rec), want) {
		t.Errorf("the activity file lacks %q:\n%s", want, rec)
	}
}
