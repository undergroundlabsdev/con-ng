// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

// A user can have the name of one of the unit's own accounts all the same: made before the
// account was the unit's, or in a backup from another unit. The system has the service
// account, not that user, who is left out of the system accounts (package sysacct): no login
// by SSH and none at the serial console, while the web UI, which asks the store, goes on. So
// nobody is locked out who could make another user. What counts is this unit's accounts
// (SetAccountsBase), not systemNames: a user "lighttpd" is as any other on an SLC.

// unitAccounts are the names in the unit's own passwd; nil: not known (a mothership, a test).
var unitAccounts atomic.Pointer[map[string]bool]

// SetAccountsBase says where the unit's own account files are (con-consoled's -accounts-base).
// With no passwd to read there, nobody is left out here; the accounts are not written then.
func SetAccountsBase(dir string) {
	names := map[string]bool{}
	if dir != "" {
		data, _ := os.ReadFile(filepath.Join(dir, "passwd"))
		for _, l := range strings.Split(string(data), "\n") {
			if n, _, _ := strings.Cut(l, ":"); n != "" {
				names[n] = true
			}
		}
	}
	unitAccounts.Store(&names)
}

// LeftOut says whether a user called name is left out of the system accounts.
func LeftOut(name string) bool {
	m := unitAccounts.Load()
	return m != nil && (*m)[name]
}

// LeftOutText says so of a user, and what to do, for the log and for administrators.
func LeftOutText(name string) string {
	return fmt.Sprintf("user %q has the name of one of the unit's own accounts and cannot log in by SSH or at the serial console, only to the web UI: make a user with another name in its place, then delete this one", name)
}

// LeftOutUsers are the names of the users left out, sorted.
func (s *Store) LeftOutUsers() (names []string) {
	for _, u := range s.Users() {
		if LeftOut(u.Name) {
			names = append(names, u.Name)
		}
	}
	return names
}
