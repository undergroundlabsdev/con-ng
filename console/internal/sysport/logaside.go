// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"fmt"
	"maps"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/portlog"
	"con-ng/console/internal/portset"
)

// A system's log is kept in the log storage as a port's, in the folder of its number. A
// system removed takes its log away with it: the folder is set aside under a name of its own
// (portlog.SetAside), which no port's route reads, for an administrator to keep or delete;
// so a system defined later at the number, and whoever is given it, never sees the former
// one's sessions. When the folder cannot be renamed (a storage that cannot be written, or
// none when the system was removed), the number is held: its log is not shown, nor written,
// until the folder is set aside (tried again at each start, and when a system is defined at
// the number) or an administrator has moved or deleted it by hand. A restore of the settings
// that gives a number to another system holds it too (package settings).

// LogsHeldFile is the LogsHeld file's name in the service's state.
const LogsHeldFile = "system-logs-held.json"

// folder is the name of system n's log folder in the log storage.
func folder(n int) string { return fmt.Sprintf("port-%02d", n) }

// loadHeld reads LogsHeld, and tries again to set aside each number's folder. Called by Start.
func (m *Manager) loadHeld() {
	m.held = map[int]bool{}
	if m.LogsHeld == "" {
		return
	}
	held, err := portlog.LoadHeld(m.LogsHeld, portset.FirstSystem, m.LogDir)
	if err != nil {
		m.logf("the systems' held logs (%s): %v", m.LogsHeld, err)
		m.audit("the list of the systems' held logs is damaged: every log kept at a system's number is taken for a former system's, set aside and not shown there", audit.Mark{UnitOnly: true})
	}
	for _, n := range held {
		if portset.IsSystem(n) {
			m.held[n] = true
		}
	}
	if m.LogDir == "" {
		return
	}
	for _, n := range held {
		if m.held[n] {
			m.setAside(n, fmt.Sprintf("system %s: a former system's log at its number", portset.Label(n)), false)
		}
	}
}

// setAside sets system n's log folder aside, saying so in an activity line that starts with
// what; one that cannot be holds the number (LogHeld). removal: the system is being removed
// (with no log storage now, the storage may come back with its folder: held).
func (m *Manager) setAside(n int, what string, removal bool) {
	if m.LogDir == "" {
		if removal {
			m.hold(n, true)
			return
		}
		m.mu.Lock()
		if m.defined == nil {
			m.defined = map[int]bool{}
		}
		m.defined[n] = true
		m.mu.Unlock()
		return
	}
	name, err := portlog.SetAside(m.LogDir, n, time.Now())
	switch {
	case err != nil:
		m.logf("system %s: its log folder %s could not be set aside: %v", portset.Label(n), folder(n), err)
		m.hold(n, true)
		m.audit(fmt.Sprintf("%s could not be set aside: it is not shown at %s until an administrator moves or deletes the folder %s in the log storage",
			what, portset.Label(n), folder(n)), audit.About(n))
	case name != "":
		m.hold(n, false)
		m.audit(fmt.Sprintf("%s is kept aside as %s", what, name), audit.About(n))
	default:
		m.hold(n, false)
	}
}

// hold holds number n's log (on) or lets it go, and writes LogsHeld when that changed.
func (m *Manager) hold(n int, on bool) {
	m.heldW.Lock() // the file gets the changes in their order
	defer m.heldW.Unlock()
	m.mu.Lock()
	if m.held == nil {
		m.held = map[int]bool{}
	}
	if m.held[n] == on {
		m.mu.Unlock()
		return
	}
	if on {
		m.held[n] = true
	} else {
		delete(m.held, n)
	}
	held := maps.Clone(m.held)
	m.mu.Unlock()
	if m.LogsHeld == "" {
		return
	}
	if err := portlog.WriteHeld(m.LogsHeld, held, n, on); err != nil {
		m.logf("the systems' held logs (%s) could not be written: %v", m.LogsHeld, err)
	}
}

// isHeld says whether number n's log is held (the lock released by defer).
func (m *Manager) isHeld(n int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.held[n]
}

// LogHeld says whether system n's log may hold a former system's sessions, and is not to be
// shown. A held number whose folder an administrator has moved or deleted is let go (and
// its system logged again).
func (m *Manager) LogHeld(n int) bool {
	if !m.isHeld(n) {
		return false
	}
	if dir := m.logDir(); dir == "" || portlog.HasFiles(dir, n) {
		return true
	}
	m.hold(n, false)
	go m.Sync() // the system at n, if any, is logged again
	return false
}
