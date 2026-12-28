// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Limits on the web UI's connections (security review H1): the unit has 128 MB, and a
// handful of connections holding large headers, or thousands left idle, would take it.
const (
	maxHeaderBytes = 8 << 10
	idleTimeout    = 60 * time.Second
	maxConns       = 64 // at once, in all
	maxConnsPerIP  = 16 // at once, from one source
	// maxAtOnce is the requests answered at once on one HTTP/2 connection. A page asks for
	// about 16 when it is opened; a browser sends more than are allowed one after another. A
	// terminal is a connection of its own.
	maxAtOnce   = 16
	memoryLimit = 48 << 20
)

// noNewPrivs sets the kernel's no_new_privs for this process and all it runs: a setuid
// program (BusyBox su, with root's password empty on a development image) cannot give
// them root again (security review H2).
//
// It is set on every thread of the process (it is a per-thread flag, and Go runs on
// several), as Go's own Setuid does.
func noNewPrivs() error {
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); e != 0 {
		return e
	}
	return nil
}
