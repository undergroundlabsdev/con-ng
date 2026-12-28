// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"errors"
	"fmt"
	"io"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/offbox"
	"con-ng/console/internal/snmptrap"
	"con-ng/console/internal/systems"
)

// errUnread: every value is in the form wanted but for some that the unit cannot open. (The
// command's exit status is then 3.)
var errUnread = errors.New("some saved logins cannot be read")

// reform is the command "reform", which root's key-form runs as the service's account, whether
// or not the service runs: the secrets of the state folder in the form wanted (package
// masterkey). What cannot be opened stays as it is and is listed, a line each.
func reform(dir string, out io.Writer) error {
	var errs []error
	for _, r := range []func(string) error{systems.Reform, offbox.Reform, snmptrap.Reform, aaa.Reform} {
		errs = append(errs, r(dir))
	}
	mpolicy.SealUsers(dir) //nolint:errcheck // nothing waits for it: at worst the unit makes a new key (package pushkeep)
	if err := errors.Join(errs...); err != nil {
		return err
	}
	lost := unread(dir)
	for _, l := range lost {
		fmt.Fprintln(out, l)
	}
	stored := masterkey.Look(dir)
	switch {
	case len(lost) > 0:
		return errUnread
	case !masterkey.Wanted() && stored.Any():
		return fmt.Errorf("still encrypted: %v %v", stored.Files, stored.Unread)
	}
	return nil
}

// unread lists the saved logins that the unit's master key does not open.
func unread(dir string) []string {
	lost := systems.Unread(dir)
	if offbox.Unread(dir) {
		lost = append(lost, "the off-box backup's login")
	}
	if snmptrap.Unread(dir) {
		lost = append(lost, "the SNMP traps' keys")
	}
	return append(lost, aaa.Unread(dir)...)
}
