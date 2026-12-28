// SPDX-License-Identifier: GPL-2.0-only

// Package recovery is the store of rescue images and saved configurations that attached
// devices read from and write to (TFTP, scp, sftp) and that the web UI and CLI manage: one
// flat directory of plain files.
package recovery

import (
	"errors"
	"strings"
)

// nameMax is the longest file name the store takes.
const nameMax = 128

var errName = errors.New("not a file name the store takes (1 to 128 of A-Z a-z 0-9 . _ + -, not starting with a dot)")

// CleanName turns the name a client gave into a file name in the store: one leading "/" is
// stripped, and what is left must be 1 to 128 of A-Za-z0-9._+- and not start with a dot.
// So it never leaves the store, and never names one of its temporary files.
func CleanName(name string) (string, error) {
	name = strings.TrimPrefix(name, "/")
	if name == "" || len(name) > nameMax || name[0] == '.' {
		return "", errName
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '_', c == '+', c == '-':
		default:
			return "", errName
		}
	}
	return name, nil
}
