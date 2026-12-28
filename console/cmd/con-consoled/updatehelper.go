// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"fmt"
	"io"

	"con-ng/console/internal/sysupdate"
)

// updateHelper is con-consoled update-helper: root's side of one update asked for by the
// console service (package sysupdate). What it did goes to its standard error, the log.
func updateHelper(log io.Writer) error {
	a, err := lookupAccount(serviceAccount)
	if err != nil {
		return err
	}
	h := &sysupdate.Helper{Root: "/", Run: sysupdate.DefaultRun, Update: "/usr/sbin/con-update", Power: "/usr/sbin/con-power",
		UID: a.uid, Log: func(s string) { fmt.Fprintln(log, s) }}
	return h.Serve()
}
