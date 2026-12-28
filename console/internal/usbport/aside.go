// SPDX-License-Identifier: GPL-2.0-only

package usbport

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"

	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/portlog"
)

// The ports' logs, and what becomes of a forgotten port's: as a removed system's (package
// sysport), its folder is set aside under a name no route reads. While it cannot be, the
// number is held: its log is not shown or written, until the folder is set aside (tried
// again at each start, when the storage is ready, and when a port is set up there) or an
// administrator has moved or deleted it.

func folder(n int) string { return fmt.Sprintf("port-%02d", n) }

// loadHeld reads the held numbers, and tries each folder again. Called by Start.
func (m *Manager) loadHeld() {
	held, err := portlog.LoadHeld(filepath.Join(m.State, LogsHeldFile), portlabel.FirstUSB, m.LogDir)
	if err != nil {
		m.logf("the USB consoles' held logs: %v", err)
		m.event(plain("the list of the USB consoles' held logs is damaged: every log kept at a USB console's number is taken for a former one's, set aside and not shown there"))
	}
	for _, n := range held {
		if portlabel.IsUSB(n) {
			m.held[n] = true
		}
	}
	if m.LogDir == "" {
		return
	}
	for _, n := range held {
		if m.isHeld(n) {
			m.setAside(n, portlabel.Label(n)+": a former log at its number", false)
		}
	}
}

// setAside sets the log folder of number n aside, saying so in a line that starts with what.
// forgotten: its port is, now (with no storage, the storage may come back with the folder).
func (m *Manager) setAside(n int, what string, forgotten bool) {
	dir := m.logDir()
	if dir == "" {
		if forgotten {
			m.hold(n, true)
			return
		}
		m.mu.Lock()
		m.fresh[n] = true
		m.mu.Unlock()
		return
	}
	name, err := portlog.SetAside(dir, n, m.now())
	if err != nil {
		m.logf("%s: the log folder %s could not be set aside: %v", portlabel.Label(n), folder(n), err)
		m.hold(n, true)
		m.event(plain(fmt.Sprintf("%s could not be set aside: it is not shown until an administrator moves or deletes the folder %s in the log storage",
			what, folder(n))))
		return
	}
	m.hold(n, false)
	if name != "" {
		m.event(plain(what + " is kept aside as " + name))
	}
}

// hold holds number n's log (on) or lets it go, and writes the file when that changed.
func (m *Manager) hold(n int, on bool) {
	m.heldW.Lock() // the file gets the changes in their order
	defer m.heldW.Unlock()
	m.mu.Lock()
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
	if err := portlog.WriteHeld(filepath.Join(m.State, LogsHeldFile), held, n, on); err != nil {
		m.logf("the USB consoles' held logs could not be written: %v", err)
	}
}

func (m *Manager) isHeld(n int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.held[n]
}

func (m *Manager) logDir() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.LogDir
}

// LogHeld says whether port n's log may hold a former port's, and is not to be shown. One
// whose folder is gone meanwhile is let go, and logged again.
func (m *Manager) LogHeld(n int) bool {
	if !m.isHeld(n) {
		return false
	}
	if dir := m.logDir(); dir == "" || portlog.HasFiles(dir, n) {
		return true
	}
	m.hold(n, false)
	go m.relog()
	return false
}

// relog makes every port's log as its settings and the storage say. One whose new settings
// wait for its adapter gets it when that is over, and no other waits for that.
func (m *Manager) relog() {
	m.mu.Lock()
	all := m.all()
	m.mu.Unlock()
	for _, c := range all {
		again := func() {
			defer c.op.Unlock()
			if d, ok := m.Def(c.n); ok {
				c.setLog(!d.LogOff)
			}
		}
		if c.op.TryLock() {
			again()
			continue
		}
		go func() { c.op.Lock(); again() }()
	}
}

// SetLogDir gives the log storage once it is ready ("": there is none after all; it may
// still come later).
func (m *Manager) SetLogDir(dir string) {
	if m.Err() != nil {
		return
	}
	m.set.Lock()
	m.mu.Lock()
	m.LogDir, m.LogsWait = dir, false
	var aside []int
	if dir != "" {
		for n := range m.held {
			aside = append(aside, n)
		}
		for n := range m.fresh {
			aside = append(aside, n)
		}
		clear(m.fresh)
	}
	m.mu.Unlock()
	slices.Sort(aside)
	for _, n := range slices.Compact(aside) {
		m.setAside(n, portlabel.Label(n)+": a former log at its number", false)
	}
	m.set.Unlock()
	m.relog()
}

// setLog starts or stops the port's log; none is started for a port that is no more, or
// after the service's end. Called with c.op held, or at that end.
func (c *console) setLog(on bool) {
	m := c.m
	m.mu.Lock()
	d, _ := m.def(c.n)
	old, was := c.log, c.waiting
	on = on && m.ctx.Err() == nil && m.consoles[c.n] == c && !m.held[c.n] && (m.LogDir != "" || m.LogsWait)
	switch {
	case on && old == nil && m.LogDir == "":
		c.log, c.waiting = portlog.NewWaiting(c.n), true
	case on && old == nil:
		c.log = portlog.New(m.LogDir, c.n)
	case on && was && m.LogDir != "":
		old.Ready(m.LogDir) // what was kept is written there
		c.waiting = false
	case !on:
		c.log, c.waiting = nil, false
	}
	now := c.log
	m.mu.Unlock()
	if now == old {
		return
	}
	c.connect(d.Syslog)
	if old == nil {
		return
	}
	if m.ctx.Err() == nil || m.Ending == nil {
		old.Close() // the hub let it go first
	} else {
		m.Ending.End(c.n, old)
	}
}
