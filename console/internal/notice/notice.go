// SPDX-License-Identifier: GPL-2.0-only

// Package notice is the login notice: the legal text shown wherever someone logs in to the
// unit. The web UI's login page shows it above the form; root's console-sync copies it to
// /run/con-ng/notice, which SSH sends before the password (port 22 and the device ports)
// and the console port's getty shows before its login prompt. Administrators change it in
// the web UI. It is kept in the service's state directory.
//
// It goes to terminals as it is, so only printable ASCII, tabs and newlines are taken:
// nothing in it can move a cursor, clear a screen or change a terminal's settings.
package notice

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"con-ng/console/internal/safefile"
)

// File is the notice's file in the state directory.
const File = "notice.txt"

// MaxLen and MaxLines bound the notice: it must fit a terminal's screen.
const (
	MaxLen   = 2048
	MaxLines = 20
)

// Default is the notice a unit starts with. No site's name or details: the owner sets those.
const Default = `NOTICE: This is a private system, for the use of authorized users only.
Activity on this system is monitored and recorded. By logging in you consent
to this monitoring. Unauthorized access or use is prohibited and may lead to
disciplinary action and to civil and criminal penalties.
`

// Check returns the text as it is kept: line ends made "\n", spaces at the ends of lines
// and blank lines at the end taken off, one newline at the end (none if the text is
// blank). It refuses anything but printable ASCII, tabs and newlines, and a text over
// MaxLen bytes (a newline at the end not counted) or MaxLines lines. What it returns passes
// again.
func Check(text string) (string, error) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	// Without the newline at its end, which a kept notice has beside its MaxLen bytes.
	if n := len(strings.TrimSuffix(text, "\n")); n > MaxLen {
		return "", fmt.Errorf("the notice is %d bytes, at most %d", n, MaxLen)
	}
	for _, c := range []byte(text) {
		if c != '\n' && c != '\t' && (c < 0x20 || c > 0x7e) {
			return "", errors.New("the notice may hold only plain letters, digits, punctuation and spaces (ASCII), tabs and line breaks")
		}
	}
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t")
	}
	out := strings.TrimRight(strings.Join(lines, "\n"), "\n")
	if strings.TrimSpace(out) == "" {
		return "", nil
	}
	if n := strings.Count(out, "\n") + 1; n > MaxLines {
		return "", fmt.Errorf("the notice has %d lines, at most %d", n, MaxLines)
	}
	return out + "\n", nil
}

// Read returns the notice kept in dir: the default if there is none, nothing if the file
// cannot be read safely (a link, not a plain file) or does not pass Check.
func Read(dir string) string {
	b, err := safefile.Read(filepath.Join(dir, File))
	if errors.Is(err, os.ErrNotExist) {
		return Default
	}
	if err != nil {
		return ""
	}
	text, err := Check(string(b))
	if err != nil {
		return ""
	}
	return text
}

// Write keeps a new notice in dir (empty: none), whole or not at all.
func Write(dir, text string) error {
	text, err := Check(text)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".notice-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(text); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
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
	return safefile.Rename(tmp.Name(), filepath.Join(dir, File))
}

// Ensure writes the default notice into dir if none is there, so that root's copy (which
// does not know the default) has one from the first start.
func Ensure(dir string) error {
	if _, err := os.Lstat(filepath.Join(dir, File)); !errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return Write(dir, Default)
}
