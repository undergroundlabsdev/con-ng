// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"os"
	"path/filepath"
	"testing"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/systems"
)

// TestScreensWanted: the mark for root's half is there while a system with a screen is.
func TestScreensWanted(t *testing.T) {
	dir := t.TempDir()
	store, err := systems.OpenMarked(dir, func(by, text string, m audit.Mark) {})
	if err != nil {
		t.Fatal(err)
	}
	mark := filepath.Join(dir, "screens")
	os.WriteFile(mark, nil, 0o600) // of the service's last run
	there := func(want bool, what string) {
		t.Helper()
		if _, err := os.Stat(mark); (err == nil) != want {
			t.Errorf("%s: %v", what, err)
		}
	}
	screensWanted(store, mark, t.Logf)
	there(false, "no systems")
	if err := store.Set(systems.Def{N: 101, Name: "router", Host: "192.0.2.1", Username: "admin", TCPPort: 22}, "test"); err != nil {
		t.Fatal(err)
	}
	there(false, "a system by SSH")
	if err := store.Set(systems.Def{N: 102, Name: "desk", Host: "192.0.2.2", TCPPort: 5900, Protocol: systems.VNC, SSHOff: true, Screen: &systems.Screen{}}, "test"); err != nil {
		t.Fatal(err)
	}
	there(true, "a system with a screen")
	if err := store.Remove(102, "test"); err != nil {
		t.Fatal(err)
	}
	there(false, "removed")
}
