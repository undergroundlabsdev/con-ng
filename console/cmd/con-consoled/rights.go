// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/auth"
)

// serverRule is what bounds the rights a login server gives (nil: it gives none), from the
// setting in dir; if that cannot be read, the least there is, with the error.
func serverRule(dir string, users *auth.Store) (*auth.Rule, error) {
	c, err := aaa.LoadKept(filepath.Join(dir, aaa.File))
	if err != nil {
		return auth.LeastRule(), fmt.Errorf("the outside password check's setting: %w", err)
	}
	return c.RuleIn(users), nil
}

// openUsers opens the users for a command that changes them, with the rule in force: the
// last administrator it names is kept, as in the web UI.
func openUsers(dir string, msg io.Writer) (*auth.Store, error) {
	users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		return nil, err
	}
	rule, err := serverRule(dir, users)
	if err != nil {
		fmt.Fprintln(msg, err)
	}
	users.SetRule(rule)
	return users, nil
}

// holdUsers is openUsers with the accounts' lock taken before the rule is read: the service
// may just be changing who must stay an administrator.
func holdUsers(dir string, msg io.Writer) (*auth.Store, func(), error) {
	users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		return nil, nil, err
	}
	users, release, err := users.Hold()
	if err != nil {
		return nil, nil, err
	}
	rule, err := serverRule(dir, users)
	if err != nil {
		fmt.Fprintln(msg, err)
	}
	users.SetRule(rule)
	return users, release, nil
}

// inWheel says whether the group file has name in wheel, the administrators' group. A file
// that cannot be read says yes: the caller then refuses a login rather than let it keep
// what it may no longer have.
func inWheel(group, name string) bool {
	b, err := os.ReadFile(group)
	if err != nil {
		return true
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Split(l, ":"); len(f) == 4 && f[0] == "wheel" {
			return slices.Contains(strings.Split(f[3], ","), name)
		}
	}
	return false
}
