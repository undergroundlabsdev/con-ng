// SPDX-License-Identifier: GPL-2.0-only

package lowram

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEnough(t *testing.T) {
	for _, c := range []struct {
		name, text string
		want       bool
	}{
		{"the SLC16", "MemTotal:         122924 kB\nMemFree:           50000 kB\n", true},
		{"256 MB", "MemTotal:         250000 kB\n", true},
		{"64 MB", "MemTotal:          59000 kB\n", false},
		{"64 MB and nothing reserved", "MemTotal:          65536 kB\n", false},
		{"just enough", "MemTotal:          98304 kB\n", true},
		{"just not", "MemTotal:          98303 kB\n", false},
		{"no MemTotal", "MemFree:           98304 kB\n", false},
		{"empty", "", false},
		{"not a number", "MemTotal:          lots kB\n", false},
		{"negative", "MemTotal:          -122924 kB\n", false},
		{"no unit", "MemTotal:          122924\n", false},
		{"past any number", "MemTotal: 99999999999999999999999999 kB\n", false},
	} {
		p := filepath.Join(t.TempDir(), "meminfo")
		if err := os.WriteFile(p, []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := Enough(p); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	if Enough(filepath.Join(t.TempDir(), "none")) {
		t.Error("no file: enough")
	}
}
