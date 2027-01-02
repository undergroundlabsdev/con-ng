// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/board"
	"con-ng/console/internal/events"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portset"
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

// unitVersion and unitBank read the system's version and bank (an ACM7000's volume) as con-uplink does.
func unitVersion(root string) string {
	b, _ := os.ReadFile(filepath.Join(root, "etc/con-ng-root"))
	v, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	return v
}

func unitBank(root string) string {
	name, n := board.Running(root)
	if n == 0 {
		return "from RAM"
	}
	return fmt.Sprintf("%s %d", name, n)
}

// coldStart says whether this start of the service is the unit's own start: no reason was
// given for it, and the unit has not been up for long.
func coldStart(root, reason string) bool {
	b, err := os.ReadFile(filepath.Join(root, "proc/uptime"))
	up, _, _ := strings.Cut(string(b), " ")
	s, perr := strconv.ParseFloat(up, 64)
	return reason == "" && err == nil && perr == nil && s < 600
}

// serviceStarted puts the start in the ring: the version, the bank, and why when known.
func serviceStarted(ring *events.Ring, root, reason string) {
	v := unitVersion(root)
	if v == "" {
		v = "unknown version"
	}
	text := fmt.Sprintf("the service started: %s, %s", v, unitBank(root))
	if reason != "" {
		text += ", " + reason
	}
	ring.Add(events.Event{Kind: events.Service, Text: text})
}

// wireEvents sends the unit's happenings to the ring: each activity line, each
// acknowledgement (its audit line is written by the caller, without a tap). (Alerts are sent by the function alertFire makes.)
func wireEvents(ring *events.Ring, record *audit.Audit, ports *portcfg.Manager) {
	// Each line's mark goes with it, for msock to give mothership only what it may see.
	record.TapMarked = func(who, from, what string, m audit.Mark) {
		ring.Add(events.Event{Kind: events.Activity, Port: m.USB, User: who, From: from, Text: what,
			System: m.System, Safe: m.Safe, Plain: m.Plain, UnitOnly: m.UnitOnly})
	}
	ports.OnAck = ackFire(ring)
}

// ackFire is the function a port manager calls for each acknowledgement.
func ackFire(ring *events.Ring) func(n int, by string, count int) {
	return func(n int, by string, count int) {
		text := fmt.Sprintf("acknowledged %d alerts", count)
		m := audit.AboutWith(n, text) // the unit's own words: safe as they are
		ring.Add(events.Event{Kind: events.Ack, Port: n, User: by, Count: count, Text: text, System: m.System, Safe: m.Safe, UnitOnly: m.UnitOnly})
	}
}

// alertFire is the function the port manager calls for each alert: the service's log, the
// activity record (without a copy in the ring) and the ring as an alert.
func alertFire(ring *events.Ring, record *audit.Audit, logf func(format string, v ...any)) func(n int, label, text string) {
	return func(n int, label, text string) {
		logf("ALERT %s (%s): %s", portset.Called(n), label, text)
		record.RecordOnly("-", "", fmt.Sprintf("ALERT %s (%s): %s", portset.Called(n), label, text))
		m := audit.About(n)
		if m.USB != 0 {
			m.Safe = text // as a serial port's: it goes to a mothership that sees the port
		}
		ring.Add(events.Event{Kind: events.Alert, Port: n, Text: text, System: m.System, Safe: m.Safe, UnitOnly: m.UnitOnly})
	}
}

// unitAlert is an alert of the unit's own (no port): the service's log, the activity record
// (without a copy in the ring) and the ring as an alert. detail ("" for none), what the
// alert is about in full (an error's text, which may hold what is in the unit's files: a
// system's host, user name, name, key), goes to the log and the activity record only; the
// ring, and so any mothership, gets text and "see the unit's log".
func unitAlert(ring *events.Ring, record *audit.Audit, logf func(format string, v ...any)) func(text, detail string) {
	alert := unitAlertPlain(ring, record, logf)
	return func(text, detail string) { alert(text, detail, "") }
}

// unitAlertPlain is unitAlert for a text that tells of the defined systems; plain is what a
// mothership not let see them gets in the text's place (audit.Mark's Plain; "": the text).
func unitAlertPlain(ring *events.Ring, record *audit.Audit, logf func(format string, v ...any)) func(text, detail, plain string) {
	return func(text, detail, plain string) {
		full, public := text, text
		if detail != "" {
			full, public = text+": "+detail, text+": see the unit's log"
			if plain != "" {
				plain += ": see the unit's log"
			}
		}
		logf("ALERT: %s", full)
		record.RecordOnly("-", "", "ALERT: "+full)
		ring.Add(events.Event{Kind: events.Alert, Port: 0, Text: public, Plain: plain})
	}
}
