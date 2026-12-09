// SPDX-License-Identifier: GPL-2.0-only

// Package sysacct writes the service's users out as system accounts, which is what
// OpenSSH logs people in against: the unit's own account files (base) with one line per
// user added, and each user's SSH public keys in a file of its own.
//
// Every user gets the primary group named by the caller (the group that may use the
// ports) and the home /var/empty. Administrators whose password is set get the shell
// /bin/sh and are in the group wheel, whose members may become root (the superuser) with
// doas. Everyone else gets PortsShell, which runs SSH's forced command (the port attach)
// and nothing else: their password at the serial console gives them nothing.

package sysacct

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"con-ng/console/internal/auth"
)

// PortsShell is the shell of every account but administrators': it runs SSH's forced
// command (the port attach) and nothing else.
const PortsShell = "/usr/lib/con-ng/ports-shell"

// cryptHash is the form of a crypt(3) hash: $id$, then no colon or white space.
var cryptHash = regexp.MustCompile(`^\$[0-9a-z]+\$[^:\s]+$`)

// Write makes outDir hold passwd, group and shadow (the files in baseDir with users added)
// and keys/NAME for each user that has keys. Everything is checked before anything is
// written; each file is replaced by a rename, so a reader sees an old file or a new one.
//
// For a user whose password must still be changed, shadow holds "*", which no password
// matches and which does not lock the account (its SSH keys still work).
func Write(baseDir, outDir, group string, users []auth.User, o Options) error {
	if o.RootHash != "" && o.RootHash != "*" && !cryptHash.MatchString(o.RootHash) {
		return errors.New("root's password hash is not a crypt hash")
	}
	passwd, err := os.ReadFile(filepath.Join(baseDir, "passwd"))
	if err != nil {
		return err
	}
	groupFile, err := os.ReadFile(filepath.Join(baseDir, "group"))
	if err != nil {
		return err
	}
	shadow, err := os.ReadFile(filepath.Join(baseDir, "shadow"))
	if err != nil {
		return err
	}
	gid, err := gidOf(string(groupFile), group)
	if err != nil {
		return err
	}
	if !wheelLine(string(groupFile)) {
		return errors.New("the unit's group file has no proper wheel line (wheel:x:GID:MEMBERS)")
	}
	names, uids := map[string]bool{}, map[int]bool{}
	for _, f := range records(string(passwd)) {
		names[f[0]] = true
		if len(f) > 2 {
			if uid, err := strconv.Atoi(f[2]); err == nil {
				uids[uid] = true
			}
		}
	}

	var pw, sh strings.Builder
	pw.WriteString(withNewline(string(passwd)))
	sh.WriteString(withRoot(withNewline(string(shadow)), o.RootHash))
	var wheel []string
	keys := map[string]string{}
	for _, u := range users {
		switch {
		case !auth.ValidName(u.Name):
			return fmt.Errorf("%q cannot be a system account name", u.Name)
		case names[u.Name]:
			return fmt.Errorf("user %q has the name of one of the unit's own accounts", u.Name)
		case u.UID < auth.FirstUID:
			return fmt.Errorf("user %q has uid %d, below %d", u.Name, u.UID, auth.FirstUID)
		case uids[u.UID]:
			return fmt.Errorf("user %q has uid %d, which is taken", u.Name, u.UID)
		case strings.ContainsAny(u.Hash, ":\n") || u.Hash == "":
			return fmt.Errorf("user %q has a password hash that cannot go in shadow", u.Name)
		}
		names[u.Name], uids[u.UID] = true, true
		shell := PortsShell
		if u.Role == auth.RoleAdmin && !u.MustChange {
			shell = "/bin/sh"
			wheel = append(wheel, u.Name)
		}
		fmt.Fprintf(&pw, "%s:x:%d:%d:console user:/var/empty:%s\n", u.Name, u.UID, gid, shell)
		hash := u.Hash
		if u.MustChange {
			hash = "*"
		}
		fmt.Fprintf(&sh, "%s:%s::0:99999:7:::\n", u.Name, hash)
		if len(u.Keys) > 0 {
			var k strings.Builder
			for _, line := range u.Keys {
				if strings.ContainsAny(line, "\r\n") {
					return fmt.Errorf("user %q has a key that spans lines", u.Name)
				}
				k.WriteString(line + "\n")
			}
			keys[u.Name] = k.String()
		}
	}

	keyDir := filepath.Join(outDir, "keys")
	if err := os.MkdirAll(keyDir, 0o755); err != nil {
		return err
	}
	for name, text := range keys {
		if err := replace(filepath.Join(keyDir, name), text, 0o644); err != nil {
			return err
		}
	}
	old, err := os.ReadDir(keyDir)
	if err != nil {
		return err
	}
	for _, e := range old {
		if _, keep := keys[e.Name()]; !keep {
			if err := os.Remove(filepath.Join(keyDir, e.Name())); err != nil {
				return err
			}
		}
	}
	if err := replace(filepath.Join(outDir, "shadow"), sh.String(), 0o600); err != nil {
		return err
	}
	flag := "no\n"
	if o.SSHPasswords {
		flag = "yes\n"
	}
	if err := replace(filepath.Join(outDir, "ssh-passwords"), flag, 0o644); err != nil {
		return err
	}
	if err := replace(filepath.Join(outDir, "group"), withWheel(withNewline(string(groupFile)), wheel), 0o644); err != nil {
		return err
	}
	return replace(filepath.Join(outDir, "passwd"), pw.String(), 0o644)
}

// Options are what the accounts hold besides the users.
type Options struct {
	// RootHash is root's (the superuser's) password hash; empty keeps root's line as the
	// base files have it.
	RootHash string
	// SSHPasswords says whether SSH to the device ports takes passwords. It is written to
	// ssh-passwords ("yes" or "no"), which the ports' SSH servers are started by; the
	// hashes stay in shadow either way (the serial console and doas use them).
	SSHPasswords bool
}

// withRoot gives root's line in shadow the hash, if there is one.
func withRoot(shadow, hash string) string {
	if hash == "" {
		return shadow
	}
	lines := strings.SplitAfter(shadow, "\n")
	for i, l := range lines {
		if f := strings.Split(l, ":"); f[0] == "root" && len(f) > 2 {
			f[1] = hash
			lines[i] = strings.Join(f, ":")
		}
	}
	return strings.Join(lines, "")
}

// wheelLine says whether the group file has one wheel line of four fields.
func wheelLine(group string) bool {
	n := 0
	for _, f := range records(group) {
		if f[0] == "wheel" {
			if len(f) != 4 {
				return false
			}
			n++
		}
	}
	return n == 1
}

// withWheel adds the names to the group wheel's members.
func withWheel(group string, names []string) string {
	if len(names) == 0 {
		return group
	}
	lines := strings.SplitAfter(group, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "wheel:") {
			body := strings.TrimSuffix(l, "\n")
			sep := ","
			if strings.HasSuffix(body, ":") {
				sep = ""
			}
			lines[i] = body + sep + strings.Join(names, ",") + "\n"
		}
	}
	return strings.Join(lines, "")
}

// records splits an account file into its lines' fields, skipping empty lines.
func records(text string) [][]string {
	var out [][]string
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		if line := sc.Text(); line != "" {
			out = append(out, strings.Split(line, ":"))
		}
	}
	return out
}

func gidOf(groupFile, name string) (int, error) {
	for _, f := range records(groupFile) {
		if f[0] == name && len(f) > 2 {
			return strconv.Atoi(f[2])
		}
	}
	return 0, fmt.Errorf("the unit has no group %q", name)
}

func withNewline(s string) string {
	if s != "" && !strings.HasSuffix(s, "\n") {
		return s + "\n"
	}
	return s
}

// replace writes path whole through a temporary file beside it and a rename.
func replace(path, text string, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, werr := tmp.WriteString(text)
	err = errors.Join(werr, tmp.Chmod(mode), tmp.Sync(), tmp.Close())
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
