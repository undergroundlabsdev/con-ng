// SPDX-License-Identifier: GPL-2.0-only

// Package ownevents makes mothership's own events and alerts (design 4.4): a unit offline
// more than 5 minutes, refusals running high, failed enrolments, mothership's own
// certificates. Each is stored through a Sink (the events store) and logged.
package ownevents

import (
	"crypto/x509"
	"fmt"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/mship/ca"
)

const (
	// OfflineAfter is how long a unit is offline before it is reported.
	OfflineAfter = 5 * time.Minute

	refusalSpan  = 10 * time.Minute
	refusalLimit = 100 // more than this within refusalSpan is an alert
	refusalQuiet = time.Hour
	maxRefusals  = 10000 // the refusals remembered: a flood does not grow the memory

	enrolSpan  = time.Hour
	enrolLimit = 10 // this many failures within enrolSpan is an alert
	enrolQuiet = time.Hour

	certWarn  = 14 * 24 * time.Hour // a certificate this near its expiry is reported
	certEvery = 24 * time.Hour      // and at most this often

	leftOutQuiet = time.Hour // between two alerts about one unit's list
)

// Sink is where the events go: the events store.
type Sink interface {
	Own(device string, port int, kind, cause, text string, alert bool) (uint64, error)
	CloseKind(device string, port int, cause string) (int, error)
}

// Timer is what After gives: something to stop.
type Timer interface{ Stop() bool }

// Monitor makes the events. The methods may be called on a nil Monitor, which does nothing.
type Monitor struct {
	Sink Sink
	Logf func(string, ...any)
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// After runs f once after d; nil means time.AfterFunc.
	After func(d time.Duration, f func()) Timer
	// Exists says whether the device is still there (a removed device fires nothing); nil
	// means it is.
	Exists func(device string) bool
	// IsOnline says whether the device has a link now, checked before an offline alert so
	// that a timer made stale by a new link does not raise one; nil means it has none.
	IsOnline func(device string) bool

	mu  sync.Mutex // the offline timers, and the sink calls about them
	off map[string]*offline

	rmu        sync.Mutex // the counts below
	refusals   []time.Time
	refAlert   time.Time
	enrols     []time.Time
	enrolAlert time.Time
	certAlert  time.Time

	umu  sync.Mutex
	left map[string]leftOut // by device: UsersLeftOut
	wait map[string]leftOut // by device: UsersWait; n is 1 while it waits
}

type leftOut struct {
	n  int
	at time.Time // the last alert
}

type offline struct {
	since time.Time
	timer Timer
	fired bool
}

func (m *Monitor) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Monitor) logf(format string, args ...any) {
	if m.Logf != nil {
		m.Logf(format, args...)
	}
}

// own stores an event and logs it.
func (m *Monitor) own(device string, port int, kind, cause, text string, alert bool) {
	what := "event"
	if alert {
		what = "alert"
	}
	who := ""
	if device != "" {
		who = " (unit " + device + ")"
	}
	m.logf("%s: %s%s: %s", what, cause, who, text)
	if _, err := m.Sink.Own(device, port, kind, cause, text, alert); err != nil {
		m.logf("events: the %s %s could not be stored: %v", cause, what, err)
	}
}

func (m *Monitor) closeKind(device string, port int, cause string) int {
	n, err := m.Sink.CloseKind(device, port, cause)
	if err != nil {
		m.logf("events: the %s alerts could not be closed: %v", cause, err)
	}
	return n
}

// Offline starts the offline timer of a device whose link is not there, since the given
// time (the end of its link, or mothership's start): it fires once, OfflineAfter after
// since, unless Online comes first.
func (m *Monitor) Offline(device string, since time.Time) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if old := m.off[device]; old != nil {
		old.timer.Stop()
	}
	if m.off == nil {
		m.off = map[string]*offline{}
	}
	e := &offline{since: since}
	m.off[device] = e
	d := max(OfflineAfter-m.now().Sub(since), 0)
	after := m.After
	if after == nil {
		after = func(d time.Duration, f func()) Timer { return time.AfterFunc(d, f) }
	}
	e.timer = after(d, func() { m.fire(device, e) })
}

func (m *Monitor) fire(device string, e *offline) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.off[device] != e {
		return // cancelled or replaced
	}
	if m.Exists != nil && !m.Exists(device) {
		delete(m.off, device)
		return
	}
	if m.IsOnline != nil && m.IsOnline(device) {
		delete(m.off, device)
		return
	}
	e.fired = true
	m.closeKind(device, 0, "offline") // one open at a time, also after mothership's restart
	m.own(device, 0, "alert", "offline", fmt.Sprintf("offline for more than 5 minutes (since %s UTC)", e.since.UTC().Format("15:04")), true)
}

// Stop cancels the offline timers (mothership is ending).
func (m *Monitor) Stop() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, e := range m.off {
		e.timer.Stop()
		delete(m.off, id)
	}
}

// Online says the device is linked: its timer is cancelled and, if it had been reported
// offline, the alert closes and an activity event says it is back.
func (m *Monitor) Online(device string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.off[device]
	delete(m.off, device)
	if e != nil {
		e.timer.Stop()
	}
	n := m.closeKind(device, 0, "offline")
	if e != nil && e.fired {
		mins := int(m.now().Sub(e.since) / time.Minute)
		m.own(device, 0, "activity", "offline", fmt.Sprintf("back online after %d minutes", mins), false)
	} else if n > 0 { // reported before mothership restarted
		m.own(device, 0, "activity", "offline", "back online", false)
	}
}

// Refused counts a refusal of the link listener's limits at now, and says whether the
// refusals are running high (more than 100 within 10 minutes, and no alert within the
// hour before): the caller then gives RefusalAlert the busiest sources.
func (m *Monitor) Refused(now time.Time) (n int, alert bool) {
	if m == nil {
		return 0, false
	}
	m.rmu.Lock()
	defer m.rmu.Unlock()
	i := 0
	for i < len(m.refusals) && now.Sub(m.refusals[i]) >= refusalSpan {
		i++
	}
	m.refusals = append(m.refusals[i:], now)
	if len(m.refusals) > maxRefusals {
		m.refusals = m.refusals[len(m.refusals)-maxRefusals:]
	}
	n = len(m.refusals)
	if n > refusalLimit && (m.refAlert.IsZero() || now.Sub(m.refAlert) >= refusalQuiet) {
		m.refAlert = now
		return n, true
	}
	return n, false
}

// RefusalAlert stores the alert Refused asked for.
func (m *Monitor) RefusalAlert(n int, busiest []string) {
	if m == nil {
		return
	}
	text := fmt.Sprintf("%d link connections refused within 10 minutes", n)
	if len(busiest) > 0 {
		text += "; busiest sources: " + strings.Join(busiest, ", ")
	}
	m.own("", 0, "alert", "refusals", text, true)
}

// EnrolFailed stores a failed enrolment (a wrong, used or expired join code) as an
// activity event, about the device the request named if there is one, and makes an alert
// when ten have failed within an hour (then none for the rest of that hour).
func (m *Monitor) EnrolFailed(device, text string) {
	if m == nil {
		return
	}
	now := m.now()
	m.own(device, 0, "activity", "enrolment", text, false)
	m.rmu.Lock()
	i := 0
	for i < len(m.enrols) && now.Sub(m.enrols[i]) >= enrolSpan {
		i++
	}
	m.enrols = append(m.enrols[i:], now)
	n := len(m.enrols)
	alert := n >= enrolLimit && (m.enrolAlert.IsZero() || now.Sub(m.enrolAlert) >= enrolQuiet)
	if alert {
		m.enrolAlert = now
	}
	m.rmu.Unlock()
	if alert {
		m.own("", 0, "alert", "enrolment", fmt.Sprintf("%d failed joins within an hour", n), true)
	}
}

// Cert is one of mothership's own certificates.
type Cert struct {
	Name string // "web" or "link"
	Leaf *x509.Certificate
}

// Certs looks at mothership's own certificates, after the renewal check: one still past its
// renewal point was not renewed, and one within 14 days of its expiry is nearly out. Either
// makes an alert (at most one a day, the last one closed); when all are fine the alerts close.
func (m *Monitor) Certs(now time.Time, certs ...Cert) {
	if m == nil {
		return
	}
	var bad []string
	for _, c := range certs {
		if c.Leaf == nil {
			continue
		}
		end := c.Leaf.NotAfter.UTC().Format(time.DateOnly)
		switch {
		case !now.Before(c.Leaf.NotAfter):
			bad = append(bad, fmt.Sprintf("the %s certificate expired on %s", c.Name, end))
		case c.Leaf.NotAfter.Sub(now) < certWarn:
			bad = append(bad, fmt.Sprintf("the %s certificate expires on %s", c.Name, end))
		case ca.RenewDue(c.Leaf, now):
			bad = append(bad, fmt.Sprintf("the %s certificate is past its renewal point and was not renewed (expires %s)", c.Name, end))
		}
	}
	m.rmu.Lock()
	defer m.rmu.Unlock()
	if len(bad) == 0 {
		m.closeKind("", 0, "cert")
		m.certAlert = time.Time{}
		return
	}
	if !m.certAlert.IsZero() && now.Sub(m.certAlert) < certEvery-time.Minute {
		return
	}
	m.certAlert = now
	m.closeKind("", 0, "cert")
	m.own("", 0, "alert", "cert", strings.Join(bad, "; "), true)
}

// UsersLeftOut says how many of the people with a right on a unit are not in its list, as it takes
// no more: an alert, closed when all are in it. Told of each list; a unit that changes its limits
// all the time makes one alert an hour. One that was passed over for that is to be told again
// after the time given.
func (m *Monitor) UsersLeftOut(device string, n, of int) (again time.Duration) {
	if m == nil {
		return 0
	}
	now := m.now()
	m.umu.Lock()
	defer m.umu.Unlock()
	was, known := m.left[device]
	if known && was.n == n {
		return 0
	}
	if since := now.Sub(was.at); n > 0 && !was.at.IsZero() && since < leftOutQuiet {
		return leftOutQuiet - since
	}
	if m.left == nil {
		m.left = map[string]leftOut{}
	}
	m.closeKind(device, 0, "users") // also one from before mothership's restart
	if n > 0 {
		was.at = now
		m.own(device, 0, "alert", "users", fmt.Sprintf("%d of %d people with a right on this unit cannot log in there directly: it takes no more", n, of), true)
	}
	was.n = n
	m.left[device] = was
	return 0
}

// UsersWait says that a unit waits for a person before it gets its users, and why; "" that it does
// not. One alert for each unit until it is settled, whatever else it waits for meanwhile; and at most one
// an hour, as whoever holds a unit's link can turn its switch off and on. One that was passed over for that is to
// be told again after the time given.
func (m *Monitor) UsersWait(device, why string) (again time.Duration) {
	if m == nil {
		return 0
	}
	now := m.now()
	m.umu.Lock()
	defer m.umu.Unlock()
	was, known := m.wait[device]
	if known && (was.n > 0) == (why != "") {
		return 0
	}
	if since := now.Sub(was.at); why != "" && !was.at.IsZero() && since < leftOutQuiet {
		return leftOutQuiet - since
	}
	if m.wait == nil {
		m.wait = map[string]leftOut{}
	}
	m.closeKind(device, 0, "users-wait") // also one from before mothership's restart
	was.n = 0
	if why != "" {
		was.n, was.at = 1, now
		m.own(device, 0, "alert", "users-wait", why, true)
	}
	m.wait[device] = was
	return 0
}

// Store says whether mothership's first change of its database after a start could be written: an
// alert if not, closed at the next start with which it could.
func (m *Monitor) Store(err error) {
	if m == nil {
		return
	}
	m.closeKind("", 0, "store")
	if err != nil {
		m.own("", 0, "alert", "store", "the database cannot be written: "+err.Error(), true)
	}
}
