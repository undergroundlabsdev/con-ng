// SPDX-License-Identifier: GPL-2.0-only

package usbport

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"con-ng/console/internal/alert"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/snapshot"
	"con-ng/console/internal/unitid"
)

// Port is a port as administrators see it.
type Port struct {
	N       int    `json:"n"`
	Label   string `json:"label"`
	Name    string `json:"name"`
	What    string `json:"what"`
	Cable   bool   `json:"cable"`
	Present bool   `json:"present"`
	By      string `json:"by"`
	State   string `json:"state"`
	Off     bool   `json:"off"`
	ID
}

// New is an adapter that is no port.
type New struct {
	Key      string `json:"key"`
	What     string `json:"what"`
	Cable    bool   `json:"cable"`
	By       string `json:"by"`
	Unsteady bool   `json:"unsteady"`
	ID
}

// View is all of them.
type View struct {
	Max     int    `json:"max"`
	Ignored int    `json:"ignored"`
	Ports   []Port `json:"ports"`
	New     []New  `json:"new"`
}

// View is the ports and the new adapters.
func (m *Manager) View() View {
	m.mu.Lock()
	v := View{Max: Max, Ignored: m.ignored, Ports: []Port{}, New: []New{}}
	defs := slices.Clone(m.defs)
	for _, a := range m.adapters {
		if a.n == 0 {
			v.New = append(v.New, New{Key: a.key, What: a.what, Cable: a.cable, By: knownBy(a, m.defs), Unsteady: a.unsteady, ID: a.id})
		}
	}
	m.mu.Unlock()
	slices.SortFunc(v.New, func(a, b New) int {
		if c := comparePaths(a.Path, b.Path); c != 0 {
			return c
		}
		return comparePaths(a.Iface, b.Iface)
	})
	for _, d := range defs {
		if p, ok := m.Port(d.N); ok {
			v.Ports = append(v.Ports, p)
		}
	}
	return v
}

// comparePaths orders two texts byte by byte.
func comparePaths(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// Port is port n; false if it is not set up.
func (m *Manager) Port(n int) (Port, bool) {
	m.mu.Lock()
	d, ok := m.def(n)
	c := m.consoles[n]
	m.mu.Unlock()
	if !ok || c == nil {
		return Port{}, false
	}
	s, state, ok := m.Status(n, c.hub.State())
	return Port{N: n, Label: portlabel.Label(n), Name: d.Name, What: d.What, Cable: d.Cable, Present: s.Present, By: d.By,
		State: state, Off: d.Off, ID: d.ID}, ok
}

// newAdapter is the adapter with that key, if it is no port yet. Called with m.mu held.
func (m *Manager) newAdapter(key string) (*adapter, error) {
	for i := range m.adapters {
		if a := &m.adapters[i]; a.key == key {
			if a.n != 0 {
				return nil, conflict(fmt.Sprintf("that adapter is %s already", portlabel.Label(a.n)))
			}
			return a, nil
		}
	}
	return nil, conflict("that adapter is not there any more: look again")
}

// Setup makes the adapter with that key a port, on behalf of by, at the lowest free number.
// drop is called with the number before anyone could use it (the rights left there go).
func (m *Manager) Setup(key, name, by string, drop func(n int) error) (int, error) {
	if err := m.Err(); err != nil {
		return 0, err
	}
	m.set.Lock()
	defer m.set.Unlock()
	m.mu.Lock()
	a, err := m.newAdapter(key)
	if err != nil {
		m.mu.Unlock()
		return 0, err
	}
	d := Def{MID: unitid.New(), What: a.what, Cable: a.cable, ID: a.id, By: knownBy(*a, m.defs), Config: portcfg.Default()}
	d.Name = name
	for n := First; n <= Last && d.N == 0; n++ {
		if _, taken := m.def(n); !taken {
			d.N = n
		}
	}
	defs := slices.Clone(m.defs)
	m.mu.Unlock()
	if d.N == 0 {
		return 0, conflict(fmt.Sprintf("%d USB consoles are remembered already: forget one first", Max))
	}
	taken := SSHClash(defs, d.N, d.SSHAt(d.N))
	if taken == nil && m.Clash != nil {
		taken = m.Clash(d.N, d.SSHAt(d.N))
	}
	d.SSHOff = taken != nil // another port has its TCP port: the administrator chooses one
	defs = put(defs, d)
	if err := checkAll(defs); err != nil {
		return 0, err
	}
	if err := drop(d.N); err != nil {
		return 0, err
	}
	if err := m.save(defs); err != nil {
		return 0, fmt.Errorf("the USB console was not kept: %w", err)
	}
	m.setAside(d.N, portlabel.Label(d.N)+": a former log at its number", false)
	m.take(key, d.N, defs)
	m.add(d)
	m.change(by, portlabel.Label(d.N)+" set up: "+describe(d.What, d.ID))
	return d.N, nil
}

// put is defs, by number, with d in it.
func put(defs []Def, d Def) []Def {
	out := slices.DeleteFunc(slices.Clone(defs), func(o Def) bool { return o.N == d.N })
	out = append(out, d)
	slices.SortFunc(out, func(a, b Def) int { return a.N - b.N })
	return out
}

// take makes defs the ports, and the adapter with that key port n's.
func (m *Manager) take(key string, n int, defs []Def) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.defs = defs
	for i := range m.adapters {
		if a := &m.adapters[i]; a.key == key {
			a.n = n
		}
	}
	if c := m.consoles[n]; c != nil {
		c.leaves()
		c.sees()
	}
}

// Assign gives the adapter with that key port n's settings, rights and log, on behalf of by:
// for a port whose own adapter is away.
func (m *Manager) Assign(n int, key, by string) error {
	if err := m.Err(); err != nil {
		return err
	}
	m.set.Lock()
	defer m.set.Unlock()
	m.mu.Lock()
	d, ok := m.def(n)
	if !ok {
		m.mu.Unlock()
		return ErrNoPort
	}
	if _, there := m.adapterOf(n); there {
		m.mu.Unlock()
		return conflict(portlabel.Label(n) + " is plugged in: only the settings of an unplugged one can be used")
	}
	a, err := m.newAdapter(key)
	if err == nil && m.consoles[n] != nil && !m.consoles[n].busy.IsZero() { // opened, open or being closed
		err = conflict(portlabel.Label(n) + "'s former adapter is still open: try again in a moment")
	}
	if err != nil {
		m.mu.Unlock()
		return err
	}
	others := slices.DeleteFunc(slices.Clone(m.defs), func(o Def) bool { return o.N == n })
	old := d
	d.MID, d.What, d.Cable, d.ID, d.By = unitid.New(), a.what, a.cable, a.id, knownBy(*a, others)
	defs, c := put(others, d), m.consoles[n]
	m.mu.Unlock()
	if err := checkAll(defs); err != nil {
		return err
	}
	if err := m.save(defs); err != nil {
		return fmt.Errorf("the change was not kept: %w", err)
	}
	if c != nil {
		c.hub.ForgetOutput() // before take: from then on the port may open for the new adapter
		m.Snapshots.Adopt(n, owner(d))
		c.snapshots(d)
	}
	m.take(key, n, defs)
	now := describe(d.What, d.ID)
	if c != nil {
		c.logLine("another adapter by " + by + ": " + now)
	}
	m.change(by, portlabel.Label(n)+" uses another adapter: "+now+", before: "+describe(old.What, old.ID))
	return nil
}

// Forget takes port n away, on behalf of by: its settings and, by drop, the rights on it.
// Its log is set aside.
func (m *Manager) Forget(n int, by string, drop func(n int) error) error {
	if err := m.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	c := m.consoles[n]
	m.mu.Unlock()
	if c == nil {
		return ErrNoPort
	}
	if !c.op.TryLock() { // its new settings wait for the adapter: the caller holds more than this
		return conflict(portlabel.Label(n) + "'s settings are being changed: try again in a moment")
	}
	defer c.op.Unlock()
	m.set.Lock()
	defer m.set.Unlock()
	m.mu.Lock()
	d, ok := m.def(n)
	ok = ok && m.consoles[n] == c
	_, there := m.adapterOf(n)
	defs := slices.DeleteFunc(slices.Clone(m.defs), func(o Def) bool { return o.N == n })
	m.mu.Unlock()
	switch {
	case !ok:
		return ErrNoPort
	case there && !d.Off:
		return conflict(portlabel.Label(n) + " is in use: unplug it or turn it off first")
	}
	if err := drop(n); err != nil {
		return err
	}
	if err := m.save(defs); err != nil {
		return fmt.Errorf("the change was not kept: %w", err)
	}
	m.mu.Lock()
	m.defs = defs
	delete(m.consoles, n)
	c.leaves()
	for i := range m.adapters {
		if m.adapters[i].n == n {
			m.adapters[i].n = 0
		}
	}
	m.mu.Unlock()
	m.Ports.Remove(n)
	c.hub.Configure(d.Line, true, portlabel.Label(n)+" was forgotten by "+by)
	c.cancel()
	m.mu.Lock()
	c.watch.Stop()
	m.mu.Unlock()
	c.setLog(false)
	m.Snapshots.Remove(n)
	m.change(by, fmt.Sprintf("%s forgotten: name %q, %s", portlabel.Label(n), d.Name, describe(d.What, d.ID)))
	m.setAside(n, portlabel.Label(n)+": its log", true)
	return nil
}

// ErrTaken is what a refusal of Set is when another port has the name or the TCP port: its text
// names that one.
var ErrTaken = errors.New("another port has it")

type taken struct{ error }

func (taken) Is(target error) bool { return target == ErrTaken }

// Hold takes the lock under which by's right to a change is looked at, and looks at it: an
// error is a refusal, with nothing held. Else what it returns gives the lock back.
type Hold func() (release func(), err error)

// Set gives port n new settings, on behalf of by: what change makes of those it has when its
// turn has come. The port gets them first: if it refuses, nothing is kept. An adapter may take
// long, and hold's lock is not kept for that: the right is looked at before the port is asked,
// and again in the step that keeps the settings. The settings kept are returned; the activity
// record's line is the caller's (portops.SettingsRecord).
func (m *Manager) Set(n int, by string, hold Hold, change func(now portcfg.Config) (portcfg.Config, error)) (portcfg.Config, error) {
	return m.SetOf(n, "", by, hold, change)
}

// SetOf is Set for the port with that id ("": whichever it is): ErrNoPort if it is another by
// the time its settings are kept.
func (m *Manager) SetOf(n int, id, by string, hold Hold, change func(now portcfg.Config) (portcfg.Config, error)) (portcfg.Config, error) {
	var cfg portcfg.Config
	if err := m.Err(); err != nil {
		return cfg, err
	}
	m.mu.Lock()
	c := m.consoles[n]
	m.mu.Unlock()
	if c == nil {
		return cfg, ErrNoPort
	}
	c.op.Lock() // before hold's lock: whoever has that never waits for this one (Forget)
	defer c.op.Unlock()
	with := func() (old Def, defs []Def, err error) {
		m.mu.Lock()
		defer m.mu.Unlock()
		old, ok := m.def(n)
		if !ok || m.consoles[n] != c || id != "" && old.MID != id {
			return old, nil, ErrNoPort
		}
		d := old
		d.Config = cfg
		defs = put(m.defs, d)
		if err := checkAll(defs); err != nil {
			return old, defs, taken{err}
		}
		return old, defs, nil
	}
	check := func() (old Def, defs []Def, err error) {
		if old, defs, err = with(); err == nil && m.Clash != nil {
			if clash := m.Clash(n, cfg.SSHAt(n)); clash != nil {
				err = taken{clash}
			}
		}
		return old, defs, err
	}
	release, err := hold()
	if err != nil {
		return cfg, err
	}
	old, ok := m.Def(n)
	if !ok {
		err = ErrNoPort
	} else if cfg, err = change(old.Config); err == nil {
		if err = cfg.Validate(); err == nil {
			old, _, err = check()
		}
	}
	release()
	if err != nil || cfg.Equal(old.Config) {
		return cfg, err
	}
	notice := ""
	switch {
	case cfg.Off && !old.Off:
		notice = "port turned off by " + by
	case !cfg.Off && cfg.Line != old.Line:
		notice = fmt.Sprintf("port settings: %v, by %s", cfg.Line, by)
	}
	if err := c.hub.Configure(cfg.Line, cfg.Off, notice); err != nil {
		return cfg, fmt.Errorf("the port refused the settings: %w", err)
	}
	keep := func() error {
		release, err := hold()
		if err != nil {
			return err
		}
		defer release()
		m.set.Lock()
		defer m.set.Unlock()
		_, defs, err := check() // what changed meanwhile stays: another port, this one's adapter
		if err != nil {
			return err
		}
		if err := m.save(defs); err != nil {
			return fmt.Errorf("the settings were not kept: %w", err)
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		m.defs = defs
		return nil
	}
	if err := keep(); err != nil {
		c.hub.Restore(old.Line, old.Off)
		return cfg, err
	}
	c.hub.SetIdle(time.Duration(cfg.IdleMin) * time.Minute)
	d := old
	d.Config = cfg
	c.snapshots(d)
	c.setLog(!cfg.LogOff)
	c.watching(d)
	if cfg.Syslog != old.Syslog && m.Syslog != nil {
		m.Syslog.Forget(n)
	}
	return cfg, nil
}

// Pending is port n's alerts nobody has acknowledged.
func (m *Manager) Pending(n int) portcfg.Pending {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c := m.consoles[n]; c != nil {
		return c.pending
	}
	return portcfg.Pending{}
}

// Ack acknowledges port n's alerts, on behalf of by: the first seen of them (0: all).
func (m *Manager) Ack(n int, by string, seen int) {
	had := 0
	m.mu.Lock()
	if c := m.consoles[n]; c != nil {
		if had = c.pending.Count; seen <= 0 || seen >= had {
			c.pending = portcfg.Pending{}
			m.Snapshots.Seen(n)
		} else {
			c.pending.Count -= seen
			had = seen
		}
	}
	m.mu.Unlock()
	if had > 0 && m.OnAck != nil {
		m.OnAck(n, by, had)
	}
}

// SyslogDropped is how many of port n's lines were not sent.
func (m *Manager) SyslogDropped(n int) uint64 {
	if m.Syslog == nil {
		return 0
	}
	return m.Syslog.Dropped(n)
}

// alertFor is an alert on port n: it waits there to be acknowledged, and is told in order.
func (c *console) alertFor(text string) {
	m := c.m
	m.mu.Lock()
	if text != "port reopened" {
		c.pending.Count++
		c.pending.Last, c.pending.At = text, m.now()
	}
	d, _ := m.def(c.n)
	m.mu.Unlock()
	if m.Alert == nil {
		return
	}
	select {
	case m.alertQ <- func() { m.Alert(c.n, d.Label(), text) }:
	default: // a flood of alerts: some are dropped rather than the port waiting
	}
}

// watching gives the port a watch for its alerts, and the hub what it is to tell.
func (c *console) watching(d Def) {
	w := alert.New(d.Alerts, c.alertFor)
	w.Place(c.hub.Pos, func(line uint64, text string) { c.m.Snapshots.Alert(c.n, line, text) })
	c.m.mu.Lock()
	c.watch.Stop()
	c.watch = w
	c.m.mu.Unlock()
	c.connect(d.Syslog)
}

// snapshots tells the snapshots of the port, and whether its output may be kept.
func (c *console) snapshots(d Def) {
	c.hub.Logged(!d.LogOff)
	c.m.Snapshots.Port(c.n, c.hub, snapshot.Title(portlabel.Label(c.n), d.Name, d.Line.String()), owner(d), false)
}

// owner tells one adapter from another, as Load's match does: its socket only if it has no serial
// number.
func owner(d Def) string {
	path := d.ID.Path
	if d.ID.Serial != "" {
		path = ""
	}
	return snapshot.OwnerOf("usb", d.ID.Vendor, d.ID.Product, d.ID.Serial, d.ID.Iface, path)
}

// connect gives the hub its log, its watch and its way to the syslog server.
func (c *console) connect(syslog bool) {
	m := c.m
	m.mu.Lock()
	var t tee
	if c.log != nil {
		t = append(t, c.log)
	}
	if c.watch != nil {
		t = append(t, c.watch)
	}
	m.mu.Unlock()
	if syslog && m.Syslog != nil {
		t = append(t, m.Syslog.Logger(c.n))
	}
	c.hub.SetLogger(t)
}

// logLine puts a line about the port in its log.
func (c *console) logLine(text string) {
	c.m.mu.Lock()
	defer c.m.mu.Unlock()
	if c.log != nil {
		c.log.Event(text) // it does not wait
	}
}

// tee hands a port's bytes and events to several loggers.
type tee []hub.Logger

func (t tee) Data(b []byte) {
	for _, l := range t {
		l.Data(b)
	}
}

func (t tee) Event(s string) {
	for _, l := range t {
		l.Event(s)
	}
}

// Typed and Opened are hub.Typist's.
func (t tee) Typed(b []byte) { hub.TellTyped(b, t...) }
func (t tee) Opened()        { hub.TellOpened(t...) }
