// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// A time that cannot be read is not 0: a wait would be over at once.
func TestUptimeStays(t *testing.T) {
	p := filepath.Join(t.TempDir(), "uptime")
	up := uptimeOf(p)
	os.WriteFile(p, []byte("1234.56 99.00\n"), 0o644)
	if n := up(); n != 1234 {
		t.Error(n)
	}
	os.WriteFile(p, nil, 0o644)
	if n := up(); n != 1234 {
		t.Error("empty:", n)
	}
	os.Remove(p)
	if n := up(); n != 1234 {
		t.Error("gone:", n)
	}
}
