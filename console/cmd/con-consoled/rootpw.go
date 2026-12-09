// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/safefile"
)

// cryptHash is the form of a crypt(3) hash: $id$, then no colon or white space.
var cryptHash = regexp.MustCompile(`^\$[0-9a-z]+\$[^:\s]+$`)

// rootHash gives root's (the superuser's) password hash from root's own file at path, and
// what the log should be told (empty if all is well). It never fails: the users must be
// written out whatever happens to root's password.
//
// If there is no file, or it is empty (a power cut at the first start) or does not hold a
// crypt hash, a password of 48 random characters is made, its hash kept there (written
// whole: a temporary file, then a rename) and the password forgotten: nobody is told it
// (owner, 2026-12-03). Administrators become root with doas and their own password;
// console-sync puts root's line back if it is changed. A factory reset removes the file.
// Root may put any crypt hash of its own there.
//
// If path is a link, or anything but a plain file, it is left alone and root gets "*",
// which no password matches.
func rootHash(path string) (string, string) {
	data, err := safefile.Read(path)
	if err == nil {
		if h := strings.TrimSpace(string(data)); cryptHash.MatchString(h) {
			return h, ""
		}
	} else if _, lerr := os.Lstat(path); !errors.Is(lerr, os.ErrNotExist) {
		return "*", fmt.Sprintf("root's password hash %s cannot be used (%v): root takes no password", path, err)
	}
	note := ""
	if err == nil {
		note = fmt.Sprintf("root's password hash %s held no hash: another random password was made", path)
	}
	h, err := newRootHash(path)
	if err != nil {
		return "*", fmt.Sprintf("root's password could not be made (%v): root takes no password", err)
	}
	return h, note
}

// newRootHash makes a random password and keeps only its hash at path.
func newRootHash(path string) (string, error) {
	secret := make([]byte, 36)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	h, err := auth.HashPassword(base64.RawStdEncoding.EncodeToString(secret))
	if err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".root-hash-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	_, werr := tmp.WriteString(h + "\n")
	if err := errors.Join(werr, tmp.Chmod(0o600), tmp.Sync(), tmp.Close()); err != nil {
		return "", err
	}
	if err := safefile.Rename(tmp.Name(), path); err != nil {
		return "", err
	}
	return h, nil
}
