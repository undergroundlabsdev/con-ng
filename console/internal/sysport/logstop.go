// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"fmt"
	"strings"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/portset"
)

// A system's log stops when too much came in a day, or for want of room (portlog.NewSystem).
// Whoever may use the system can bring that about, and nothing of the others' sessions is
// kept then: so it is recorded, with whose sessions were open, and an alert.

// logStop is a log's stop to be recorded; how is portlog.NewSystem's.
type logStop struct {
	s   *system
	how string
}

// logStopped hands on s's log's stop. The log's writer calls it, for which closing the log
// waits: so nothing here waits.
func (m *Manager) logStopped(s *system, how string) {
	select {
	case m.stopQ <- logStop{s, how}:
	default: // never: a log tells at most two a day
	}
}

func (m *Manager) recordStop(l logStop) {
	open := []string{}
	for _, p := range l.s.hub.Info().Attached {
		open = append(open, fmt.Sprintf("%s (%s)", p.User, p.Via))
	}
	who := strings.Join(open, ", ")
	if who == "" {
		who = "none"
	}
	text := "the log of system " + portset.Label(l.s.n) + " stopped" + l.how
	if text += "; sessions open: " + who; m.AuditStop != nil {
		m.AuditStop(l.s.n, text)
	} else {
		m.audit(text, audit.About(l.s.n))
	}
	if m.Alert != nil {
		d, _ := m.Store.Def(l.s.n)
		m.Alert(l.s.n, d.Name, "its log stopped"+l.how)
	}
}

// LogStopped says that system n's log keeps nothing now, since when and why
// (portlog.Log.Stopped); "" if it does, or has none.
func (m *Manager) LogStopped(n int) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.systems[n]; s != nil && s.log != nil {
		return s.log.Stopped()
	}
	return ""
}
