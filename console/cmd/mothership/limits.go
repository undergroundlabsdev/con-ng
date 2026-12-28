// SPDX-License-Identifier: GPL-2.0-only

package main

// Limits on the web UI's connections, as the units have them (connlimit), for a server: each
// open terminal is a connection of its own, and a whole office may come from one address.
// The units' links have their own listener and limits (linkserver).
const (
	maxConns       = 1024 // at once, in all
	maxConnsPerIP  = 256  // at once, from one source
	maxHeaderBytes = 16 << 10
	maxAtOnce      = 16 // requests answered at once on one HTTP/2 connection; a page asks for about 16
)
