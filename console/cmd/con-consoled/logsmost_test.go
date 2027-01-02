// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"syscall"
	"testing"
)

// The logs never have all of a small storage, and the limit given on a large one.
func TestLogsMost(t *testing.T) {
	dir := t.TempDir()
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		t.Fatal(err)
	}
	total := int64(st.Blocks) * int64(st.Bsize)
	if got := logsMost(config{logs: dir, logsMax: 1}); got != 1<<20 {
		t.Errorf("a large storage: %d", got)
	}
	if got := logsMost(config{logs: dir, logsMax: int(total>>20) + 1}); got != total/4*3 {
		t.Errorf("a storage of %d, smaller than the limit: %d", total, got)
	}
	if got := logsMost(config{logs: dir + "/none", logsMax: 7}); got != 7<<20 {
		t.Errorf("no storage: %d", got)
	}
}
