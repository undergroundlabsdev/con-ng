// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/events"
	"con-ng/console/internal/portcfg"
)

// ringSize is how many events the unit keeps for mothership.
const ringSize = 2000

// startReasonFile, in the state directory, tells the next start why the service ended
// (written before a restart that the service asks for itself, removed when read).
const startReasonFile = "start-reason"

// startReasonEnv is how S70console tells the service why it was started again.
const startReasonEnv = "CON_NG_START_REASON"

// takeStartReason gives why this start follows another (a file the last run left, else the
// environment), "" when it is not known. The file is removed.
func takeStartReason(state string) string {
	p := filepath.Join(state, startReasonFile)
	b, err := os.ReadFile(p)
	os.Remove(p)
	if r := strings.TrimSpace(string(b)); err == nil && r != "" {
		return r
	}
	return strings.TrimSpace(os.Getenv(startReasonEnv))
}

// unitVersion and unitBank read the system's version and bank as con-uplink does.
func unitVersion(root string) string {
	b, _ := os.ReadFile(filepath.Join(root, "etc/con-ng-root"))
	v, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	return v
}

func unitBank(root string) int {
	b, _ := os.ReadFile(filepath.Join(root, "proc/cmdline"))
	for _, w := range strings.Fields(string(b)) {
		if w == "x15.bank=1" {
			return 1
		}
	}
	return 2
}

// serviceStarted puts the start in the ring: the version, the bank, and why when known.
func serviceStarted(ring *events.Ring, root, reason string) {
	v := unitVersion(root)
	if v == "" {
		v = "unknown version"
	}
	text := fmt.Sprintf("the service started: %s, bank %d", v, unitBank(root))
	if reason != "" {
		text += ", " + reason
	}
	ring.Add(events.Event{Kind: events.Service, Text: text})
}

// wireEvents sends the unit's happenings to the ring: each activity line, each
// acknowledgement (its audit line is written by the caller, without a tap). (Alerts are sent by the function alertFire makes.)
func wireEvents(ring *events.Ring, record *audit.Audit, ports *portcfg.Manager) {
	record.Tap = func(who, from, what string) {
		ring.Add(events.Event{Kind: events.Activity, User: who, From: from, Text: what})
	}
	ports.OnAck = func(n int, by string, count int) {
		ring.Add(events.Event{Kind: events.Ack, Port: n, User: by, Count: count, Text: fmt.Sprintf("acknowledged %d alerts", count)})
	}
}

// alertFire is the function the port manager calls for each alert: the service's log, the
// activity record (without a copy in the ring) and the ring as an alert.
func alertFire(ring *events.Ring, record *audit.Audit, logf func(format string, v ...any)) func(n int, label, text string) {
	return func(n int, label, text string) {
		logf("ALERT port %d (%s): %s", n, label, text)
		record.RecordOnly("-", "", fmt.Sprintf("ALERT port %d (%s): %s", n, label, text))
		ring.Add(events.Event{Kind: events.Alert, Port: n, Text: text})
	}
}
