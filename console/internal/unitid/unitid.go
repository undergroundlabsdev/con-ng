// SPDX-License-Identifier: GPL-2.0-only

// Package unitid is the unit's id, by which a restore knows a backup of this unit from
// another's, and the ids of its systems are marked (package systems): random, made once, of
// nothing the unit is or has. It is not one of the settings (a restore never takes it over; a
// factory reset, which removes everything, has a new one made), and goes nowhere but into the
// manifest of a backup.
package unitid

import (
	"crypto/rand"
	"encoding/hex"
	"path/filepath"
	"strings"

	"con-ng/console/internal/safefile"
)

// File has it, in the service's state directory.
const File = "unit-id"

// Valid is s if it is an id as New makes them, else "".
func Valid(s string) string {
	if b, err := hex.DecodeString(s); err != nil || len(b) != 16 || strings.ToLower(s) != s {
		return ""
	}
	return s
}

// New is an id: 128 random bits, 32 hex digits.
func New() string {
	id := make([]byte, 16)
	rand.Read(id)
	return hex.EncodeToString(id)
}

// Of is the id kept in dir, "" if there is none that can be used.
func Of(dir string) string {
	data, err := safefile.Read(filepath.Join(dir, File))
	if err != nil {
		return ""
	}
	id, ok := strings.CutSuffix(string(data), "\n")
	if !ok {
		return ""
	}
	return Valid(id)
}

// Make makes the unit's id if it has none.
func Make(dir string) error {
	if Of(dir) != "" {
		return nil
	}
	return safefile.Write(filepath.Join(dir, File), []byte(New()+"\n"), 0o600)
}
