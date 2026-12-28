// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"os"
	"path/filepath"

	"con-ng/console/internal/notice"
	"con-ng/console/internal/safefile"
)

// noticeCopy is root's copy of the login notice (console-sync), for SSH's Banner and the
// console port's getty (console-sync escapes it for that): read as a plain file with one name only (no link, no hard link
// to one of root's files, no pipe that would block), checked as the service checks it, and
// written whole, readable by all. Anything wrong gives an empty notice.
func noticeCopy(dir, out string) error {
	text := ""
	if b, err := safefile.ReadAlone(filepath.Join(dir, notice.File)); err == nil {
		if t, err := notice.Check(string(b)); err == nil {
			text = t
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(out), ".notice-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(text); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return safefile.Rename(tmp.Name(), out)
}
