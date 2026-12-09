// SPDX-License-Identifier: GPL-2.0-only

package portcfg

import (
	"fmt"
	"sync"
	"time"

	"con-ng/console/internal/alert"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/portlog"
)

// Manager holds the ports' settings while the service runs: it applies a change to the
// port and keeps it in the file, both or neither.
type Manager struct {
	path   string
	hubs   []*hub.Hub
	log    func(string)
	beyond map[int]Config // ports the file has beyond the hubs: kept as they are

	set  sync.Mutex // one change at a time
	mu   sync.Mutex // cfgs and logs, held only to read or replace them: readers never wait for a change
	cfgs []Config

	logDir string         // the log storage; "" for none
	logs   []*portlog.Log // each port's log, nil while it is not logged

	watches []*alert.Watch // each port's alert watch (nil before Alerts)
	alertQ  chan func()
	fire    func(n int, label, text string)

	// OnAck, if set, is called when alerts were acknowledged: port, who, how many.
	OnAck   func(n int, by string, count int)
	pending []Pending // each port's alerts nobody has acknowledged
}

// Pending is a port's alerts nobody has acknowledged yet.
type Pending struct {
	Count int       `json:"count"`
	Last  string    `json:"last"` // the last one's text
	At    time.Time `json:"at"`   // and when
}

// Pending returns port n's unacknowledged alerts.
func (m *Manager) Pending(n int) Pending {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n < 1 || n > len(m.pending) {
		return Pending{}
	}
	return m.pending[n-1]
}

// Ack acknowledges port n's alerts, on behalf of by: the first seen of them (those the
// person was shown; 0: all). Any that came since stay.
func (m *Manager) Ack(n int, by string, seen int) {
	m.mu.Lock()
	had := 0
	if n >= 1 && n <= len(m.pending) {
		p := &m.pending[n-1]
		if seen <= 0 || seen >= p.Count {
			had = p.Count
			*p = Pending{}
		} else {
			had = seen
			p.Count -= seen
		}
	}
	m.mu.Unlock()
	if had > 0 {
		m.log(fmt.Sprintf("alerts on port %d acknowledged by %s (%d)", n, by, had))
		if m.OnAck != nil {
			m.OnAck(n, by, had)
		}
	}
}

// alertFor is an alert on port n: it waits there to be acknowledged, and goes to the fire
// function (in the alert queue's order). A port coming back is news, not an alert to wait.
func (m *Manager) alertFor(n int, text string) {
	m.mu.Lock()
	q, fire := m.alertQ, m.fire
	label := Label(n, Config{})
	if n >= 1 && n <= len(m.cfgs) {
		label = Label(n, m.cfgs[n-1])
	}
	if text != "port reopened" && n >= 1 && n <= len(m.pending) {
		p := &m.pending[n-1]
		p.Count++
		p.Last, p.At = text, time.Now()
	}
	m.mu.Unlock()
	if q == nil {
		return
	}
	select {
	case q <- func() { fire(n, label, text) }:
	default: // a flood of alerts: some are dropped rather than the port waiting
	}
}

// Logs starts keeping the ports' logs in dir (the log storage), each port whose settings
// do not turn its log off.
func (m *Manager) Logs(dir string) {
	m.set.Lock()
	defer m.set.Unlock()
	m.mu.Lock()
	m.logDir = dir
	m.logs = make([]*portlog.Log, len(m.hubs))
	cfgs := m.cfgs
	m.mu.Unlock()
	for i, c := range cfgs {
		m.logging(i+1, !c.LogOff)
	}
}

// LogDir is the log storage, "" if there is none.
func (m *Manager) LogDir() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.logDir
}

// logging starts or stops port n's log. Called with m.set held.
func (m *Manager) logging(n int, on bool) {
	m.mu.Lock()
	if m.logDir == "" || m.logs == nil {
		m.mu.Unlock()
		return
	}
	cur := m.logs[n-1]
	switch {
	case on && cur == nil:
		m.logs[n-1] = portlog.New(m.logDir, n)
		m.mu.Unlock()
		m.connect(n)
	case !on && cur != nil:
		m.logs[n-1] = nil
		m.mu.Unlock()
		m.connect(n) // the hub lets the log go before it is closed
		cur.Close()
	default:
		m.mu.Unlock()
	}
}

// Alerts starts watching the ports: fire is told each alert (port number, label, what),
// from a goroutine of its own, so that a port never waits for it.
func (m *Manager) Alerts(fire func(n int, label, text string)) {
	m.set.Lock()
	defer m.set.Unlock()
	q := make(chan func(), 64)
	go func() {
		for f := range q {
			f()
		}
	}()
	m.mu.Lock()
	m.alertQ = q
	m.fire = fire
	m.watches = make([]*alert.Watch, len(m.hubs))
	m.pending = make([]Pending, len(m.hubs))
	cfgs := m.cfgs
	m.mu.Unlock()
	for i, c := range cfgs {
		m.watching(i+1, c)
	}
}

// watching gives port n a watch for its alerts. Called with m.set held.
func (m *Manager) watching(n int, c Config) {
	m.mu.Lock()
	if m.watches == nil {
		m.mu.Unlock()
		return
	}
	m.watches[n-1] = alert.New(c.Alerts, func(text string) { m.alertFor(n, text) })
	m.mu.Unlock()
	m.connect(n)
}

// connect gives port n's hub its log and its watch, both, either or neither.
func (m *Manager) connect(n int) {
	m.mu.Lock()
	var t tee
	if m.logs != nil && m.logs[n-1] != nil {
		t = append(t, m.logs[n-1])
	}
	if m.watches != nil && m.watches[n-1] != nil {
		t = append(t, m.watches[n-1])
	}
	m.mu.Unlock()
	if len(t) == 0 {
		m.hubs[n-1].SetLogger(nil)
		return
	}
	m.hubs[n-1].SetLogger(t)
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

// Close stops the logs, writing out what is waiting.
func (m *Manager) Close() {
	m.set.Lock()
	defer m.set.Unlock()
	for n := range m.hubs {
		m.logging(n+1, false)
	}
}

// NewManager gives each hub its settings (before or after it runs) and returns the
// manager of them. cfgs has one entry per hub, as Load gives them.
func NewManager(path string, hubs []*hub.Hub, cfgs []Config, log func(string)) (*Manager, error) {
	if len(cfgs) != len(hubs) {
		return nil, fmt.Errorf("%d settings for %d ports", len(cfgs), len(hubs))
	}
	for i, c := range cfgs {
		if err := hubs[i].Configure(c.Line, c.Off, ""); err != nil {
			return nil, fmt.Errorf("port %d: %w", i+1, err)
		}
		hubs[i].SetIdle(time.Duration(c.IdleMin) * time.Minute)
	}
	_, beyond, err := loadAll(path, len(hubs))
	if err != nil {
		return nil, err
	}
	return &Manager{path: path, hubs: hubs, log: log, beyond: beyond, cfgs: append([]Config(nil), cfgs...)}, nil
}

// Count is the number of ports.
func (m *Manager) Count() int { return len(m.hubs) }

// Get returns the settings of port n, counted from 1.
func (m *Manager) Get(n int) (Config, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n < 1 || n > len(m.cfgs) {
		return Config{}, false
	}
	return m.cfgs[n-1], true
}

// Label is what a port is called: its name, or "port N".
func Label(n int, c Config) string {
	if c.Name != "" {
		return c.Name
	}
	return fmt.Sprintf("port %d", n)
}

// Set gives port n new settings, on behalf of the user by. The port gets them first; if
// it refuses, nothing is kept. If they cannot be kept in the file, the port goes back to
// what it had.
func (m *Manager) Set(n int, c Config, by string) error {
	if err := c.Validate(); err != nil {
		return err
	}
	m.set.Lock()
	defer m.set.Unlock()
	if n < 1 || n > len(m.hubs) {
		return fmt.Errorf("there is no port %d", n)
	}
	m.mu.Lock()
	next := append([]Config(nil), m.cfgs...)
	m.mu.Unlock()
	next[n-1] = c
	all := withBeyond(next, m.beyond)
	if err := CheckUnique(all); err != nil {
		return err
	}
	m.mu.Lock()
	old := m.cfgs[n-1]
	m.mu.Unlock()
	if c.Equal(old) {
		return nil
	}
	notice := ""
	switch {
	case c.Off && !old.Off:
		notice = "port turned off by " + by
	case !c.Off && c.Line != old.Line:
		notice = fmt.Sprintf("port settings: %v, by %s", c.Line, by)
	}
	h := m.hubs[n-1]
	if err := h.Configure(c.Line, c.Off, notice); err != nil {
		return fmt.Errorf("the port refused the settings: %w", err)
	}
	if err := Save(m.path, all); err != nil {
		h.Configure(old.Line, old.Off, "")
		return fmt.Errorf("the settings were not kept: %w", err)
	}
	m.mu.Lock()
	m.cfgs = next
	m.mu.Unlock()
	h.SetIdle(time.Duration(c.IdleMin) * time.Minute)
	m.logging(n, !c.LogOff)
	if c.Alerts != nil || old.Alerts != nil || c.Name != old.Name {
		m.watching(n, c)
	}
	state := "on"
	if c.Off {
		state = "off"
	}
	ssh := "SSH off"
	if p := c.SSHAt(n); p != 0 {
		ssh = fmt.Sprintf("SSH on %d", p)
	}
	m.log(fmt.Sprintf("port %d set by %s: name %q, %v, %s, %s", n, by, c.Name, c.Line, state, ssh))
	return nil
}
