// SPDX-License-Identifier: GPL-2.0-only

// Package port1 is the setting of an Opengear ACM7004-2 that makes serial port 1 the unit's own console:
// a login prompt there, and no device port. Off unless an administrator turns it on: a device on
// port 1 would take the prompt as typed input. It is kept in port1.json in the console service's
// state directory. The unit's start (/init, by usr/lib/con-ng/port1) reads it and does it, so a change
// takes effect at the next restart; what this start did is told by Mark.
package port1

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"con-ng/console/internal/safefile"
)

// File is the setting's file in the service's state directory: one of Encode's two texts. The start
// compares the same text.
const File = "port1.json"

// Mark is made at a start that made port 1 the console; flash at one from the unit's own flash. Without
// flash the system runs from RAM (network recovery), where port 1 is the console whatever is set.
const (
	Mark  = "dev/con-ng-port1-console"
	flash = "dev/con-ng-flash"
)

// Speed is the console's line.
const Speed = "115200 8N1"

// ErrRAM: a system in RAM keeps no settings.
var ErrRAM = errors.New("this system runs from RAM (network recovery): port 1 is the unit's console already, and no setting is kept")

// Encode gives File's content.
func Encode(console bool) []byte { return fmt.Appendf(nil, "{\"console\": %t}\n", console) }

// Parse reads it: Encode's texts and nothing else.
func Parse(data []byte) (console bool, err error) {
	switch string(data) {
	case string(Encode(true)):
		return true, nil
	case string(Encode(false)):
		return false, nil
	}
	return false, errors.New("it does not say whether port 1 is the unit's console")
}

// Load reads the setting in the state directory dir. None is off; one that cannot be used is off too,
// with the error.
func Load(dir string) (bool, error) {
	path := filepath.Join(dir, File)
	data, err := safefile.ReadAlone(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	on, err := Parse(data)
	if err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	return on, nil
}

// Now says whether port 1 is the unit's console since this start, by the setting. root is "/", or a test's.
func Now(root string) bool { return there(root, Mark) }

// RAM says whether the system runs from RAM.
func RAM(root string) bool { return !there(root, flash) }

func there(root, name string) bool {
	if root == "" {
		root = "/"
	}
	_, err := os.Lstat(filepath.Join(root, name))
	return err == nil
}

// Word is what port 1 is, in words.
func Word(console bool) string {
	if console {
		return "the unit's own console"
	}
	return "a device port"
}

// Changed is a change in words, for the activity record.
func Changed(console bool) string { return "port 1 from the next restart on: " + Word(console) }
