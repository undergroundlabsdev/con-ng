// SPDX-License-Identifier: GPL-2.0-only

package mpolicy

import (
	"os"
	"path/filepath"
	"testing"
)

// A damaged switch is as good as off: a restore of the settings, which lowers it, makes it that.
func TestLowerDamagedUsers(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{`{"users":`, `{"users":"administrators"}`, ""} {
		if err := os.WriteFile(filepath.Join(dir, UsersFile), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		b, err := LowerUsers(dir, UsersAdmins)
		if err != nil {
			t.Fatalf("%q: %v", bad, err)
		}
		if err := os.WriteFile(filepath.Join(dir, UsersFile), b, 0o600); err != nil {
			t.Fatal(err)
		}
		if u, err := LoadUsers(dir); u != nil || err != nil {
			t.Errorf("%q: %v %v", bad, u, err)
		}
	}
}
