// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"fmt"
	"runtime/debug"
	"sync/atomic"
)

// A fault inside one system's open, read, login test, host-key fetch or probe must not take
// the service down with its serial ports (ruling E-32): each of those entry points recovers
// a panic, writes it with its stack to the service's log (never to a session or anything
// that leaves the unit), and gives its own fixed answer; the other ports go on. The serial
// ports' code has no such net: its behaviour is as it was.

// The fixed answers.
const (
	couldNotStart  = "the connection could not be started: see the unit's log"
	readFailed     = "connection closed: see the unit's log"
	testFailed     = "the login test failed: see the unit's log"
	fetchFailed    = "the host key could not be fetched: see the unit's log"
	probeFailed    = "the system could not be asked: see the unit's log"
	containedWords = "an internal error, contained"
)

// Test hooks, called at the start of each entry point (nil: none).
var (
	beforeOpen func(n int)
	fetchFault func()
	probeFault func()
)

// logContained writes a recovered panic r of where, with its stack, through logf (nil: the
// package's log, set by a manager's Start).
func logContained(logf func(string), where string, r any) {
	text := fmt.Sprintf("%s: %s: %v\n%s", where, containedWords, r, debug.Stack())
	if logf == nil {
		if f := packageLog.Load(); f != nil {
			logf = *f
		}
	}
	if logf != nil {
		logf(text)
	}
}

// packageLog is the service's log for what has no manager at hand (Probe).
var packageLog atomic.Pointer[func(string)]
