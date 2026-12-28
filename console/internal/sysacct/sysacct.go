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
	"maps"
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

// The recovery store's device account (Options.Recovery): its shell speaks scp and nothing
// else (sftp is sshd's own), and its uid and gid are below the users'.
const (
	RecoveryName  = "recovery"
	recoveryID    = 1990
	recoveryShell = "/bin/con-recovery-shell" // inside its chroot
	// recoveryHome is where sshd puts it after the chroot (the store's root is root's and
	// written by no one else): the store's files, where sftp and scp land.
	recoveryHome = "/files"
)

// RecoveryAccount is the account attached devices reach the recovery store with.
type RecoveryAccount struct {
	Hash string   // a crypt hash; empty: no password matches
	Keys []string // its SSH public keys, one a line
}

// cryptHash is the form of a crypt(3) hash: $id$, then no colon or white space.
var cryptHash = regexp.MustCompile(`^\$[0-9a-z]+\$[^:\s]+$`)

// Write makes outDir hold passwd, group and shadow (the files in baseDir with users added)
// and keys/NAME for each user that has keys (and the recovery account, if o.Recovery is
// set). Everything is checked before anything is
// written; each file is replaced by a rename, so a reader sees an old file or a new one.
//
// For a user whose password must still be changed, shadow holds "*", which no password
// matches and which does not lock the account (its SSH keys still work).
//
// A user with the name of one of the unit's own accounts is left out, whatever else the user
// has (o.LeftOut is told): the service account stays as it is, and everybody else is written.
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
	own := maps.Clone(names) // the unit's: those of users come to names below
	recovery := o.Recovery
	if recovery != nil {
		switch {
		case names[RecoveryName] || uids[recoveryID]:
			return fmt.Errorf("the unit's own accounts already have %q or uid %d", RecoveryName, recoveryID)
		case recovery.Hash != "" && !cryptHash.MatchString(recovery.Hash):
			return errors.New("the recovery account's password hash is not a crypt hash")
		}
		own[RecoveryName], uids[recoveryID] = true, true
		fmt.Fprintf(&pw, "%s:x:%d:%d:recovery TFTP store:%s:%s\n", RecoveryName, recoveryID, recoveryID, recoveryHome, recoveryShell)
		hash := recovery.Hash
		if hash == "" {
			hash = "*"
		}
		fmt.Fprintf(&sh, "%s:%s::0:99999:7:::\n", RecoveryName, hash)
		if len(recovery.Keys) > 0 {
			text, err := keyFile(RecoveryName, recovery.Keys)
			if err != nil {
				return err
			}
			keys[RecoveryName] = text
		}
	}
	for _, u := range users {
		if own[u.Name] {
			if o.LeftOut != nil {
				o.LeftOut(u.Name)
			}
			continue
		}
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
		fmt.Fprintf(&sh, "%s:%s::0:99999:7:::%s\n", u.Name, hash, lastDay(u))
		if len(u.Keys) > 0 {
			text, err := keyFile(u.Name, u.Keys)
			if err != nil {
				return err
			}
			keys[u.Name] = text
		}
	}

	// Those that mothership gave come after all of the unit's own, and whatever is wrong with one
	// leaves out that one: it never keeps the others from being written. ("*" for one without a
	// hash: an empty field would be no password at all.)
	for _, u := range o.Pushed {
		why, hash, text := "", u.Hash, ""
		if hash == "" {
			hash = "*"
		}
		switch {
		case u.PushedID == "" || strings.ContainsFunc(u.PushedID, func(r rune) bool { return !strings.ContainsRune("0123456789abcdef", r) }):
			why = "its id is wrong"
		case !auth.ValidName(u.Name):
			why = "not a user name"
		case own[u.Name] || auth.ReservedName(u.Name):
			why = "the name of one of the unit's own accounts"
		case names[u.Name]:
			why = "the name is taken"
		case u.UID <= auth.PushedUID || u.UID > auth.PushedUID+auth.MostPushedNumber:
			why = "its number is wrong"
		case uids[u.UID]:
			why = "its uid is taken"
		case hash != "*" && !cryptHash.MatchString(hash):
			why = "its password hash cannot go in shadow"
		}
		if why == "" && len(u.Keys) > 0 {
			if text, err = keyFile(u.Name, u.Keys); err != nil {
				why = "a key spans lines"
			}
		}
		if why != "" {
			if o.LeftOutPushed != nil {
				o.LeftOutPushed(u.Name, why)
			}
			continue
		}
		names[u.Name], uids[u.UID] = true, true
		shell := PortsShell
		if u.Role == auth.RoleAdmin {
			shell = "/bin/sh"
			wheel = append(wheel, u.Name)
		}
		fmt.Fprintf(&pw, "%s:x:%d:%d:%s:/var/empty:%s\n", u.Name, u.UID, gid, pushedComment(u.PushedID), shell)
		fmt.Fprintf(&sh, "%s:%s::0:99999:7:::\n", u.Name, hash)
		if text != "" {
			keys[u.Name] = text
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
	groups := withWheel(withNewline(string(groupFile)), wheel)
	if recovery != nil || o.StoreMember != "" {
		groups += fmt.Sprintf("%s:x:%d:%s\n", RecoveryName, recoveryID, o.StoreMember)
	}
	if err := replace(filepath.Join(outDir, "group"), groups, 0o644); err != nil {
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
	// Recovery is the recovery store's device account; nil: there is none.
	Recovery *RecoveryAccount
	// StoreMember is the account the recovery store's group is written with as a member,
	// with or without a device account: the store's files are that group's, and the
	// console service writes there too. Empty: no store (the group comes with Recovery only).
	StoreMember string
	// LeftOut is told of each user left out for having the name of one of the unit's own
	// accounts; nil: nobody is.
	LeftOut func(name string)
	// Pushed are the users that mothership gave (auth.Pushed.Accounts), LeftOutPushed is told of
	// each that is left out, and why.
	Pushed        []auth.User
	LeftOutPushed func(name, why string)
}

// pushedComment is the comment field of a user that mothership gave: with the first digits of the
// permanent id, so that who ends the sessions of those gone (console-sync) sees that a name and uid
// are now somebody else's.
func pushedComment(id string) string { return "mothership user " + id[:min(len(id), 16)] }

// lastDay is the last field of the user's line in shadow: the day the password expires (days
// since 1970), empty if it does not. Nothing reads that field but pam_slc, which goes by it
// while the console service is not there to ask; the serial console takes the password still.
func lastDay(u auth.User) string {
	if u.LastDay <= 0 {
		return ""
	}
	return strconv.FormatInt(u.LastDay, 10)
}

// keyFile is the text of an account's key file.
func keyFile(name string, lines []string) (string, error) {
	var k strings.Builder
	for _, line := range lines {
		if strings.ContainsAny(line, "\r\n") {
			return "", fmt.Errorf("user %q has a key that spans lines", name)
		}
		k.WriteString(line + "\n")
	}
	return k.String(), nil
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
