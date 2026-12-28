// SPDX-License-Identifier: GPL-2.0-only

package ownevents

import (
	"crypto/x509"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type rec struct {
	device, kind, cause, text string
	port                      int
	alert                     bool
}

type fakeSink struct {
	mu     sync.Mutex
	events []rec
	open   map[string]int // device|cause → open alerts
}

func (f *fakeSink) Own(device string, port int, kind, cause, text string, alert bool) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, rec{device, kind, cause, text, port, alert})
	if alert {
		if f.open == nil {
			f.open = map[string]int{}
		}
		f.open[device+"|"+cause]++
	}
	return uint64(len(f.events)), nil
}

func (f *fakeSink) CloseKind(device string, port int, cause string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.open[device+"|"+cause]
	delete(f.open, device+"|"+cause)
	return n, nil
}

func (f *fakeSink) list() []rec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]rec(nil), f.events...)
}

type fakeTimer struct {
	at      time.Time
	f       func()
	stopped bool
}

func (t *fakeTimer) Stop() bool { t.stopped = true; return true }

type env struct {
	t      *testing.T
	sink   *fakeSink
	m      *Monitor
	now    time.Time
	timers []*fakeTimer
	gone   map[string]bool
}

func newEnv(t *testing.T) *env {
	e := &env{t: t, sink: &fakeSink{}, now: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC), gone: map[string]bool{}}
	e.m = &Monitor{Sink: e.sink, Now: func() time.Time { return e.now },
		After: func(d time.Duration, f func()) Timer {
			tm := &fakeTimer{at: e.now.Add(d), f: f}
			e.timers = append(e.timers, tm)
			return tm
		},
		Exists: func(d string) bool { return !e.gone[d] }}
	return e
}

// advance moves the clock on and runs the timers that are due.
func (e *env) advance(d time.Duration) {
	e.now = e.now.Add(d)
	for _, tm := range e.timers {
		if !tm.stopped && !tm.at.After(e.now) {
			tm.stopped = true
			tm.f()
		}
	}
}

func TestOfflineAlertAfter5Min(t *testing.T) {
	e := newEnv(t)
	e.m.Offline("d1", e.now)
	e.advance(4*time.Minute + 59*time.Second)
	if n := len(e.sink.list()); n != 0 {
		t.Fatalf("early: %d events", n)
	}
	e.advance(time.Second)
	ev := e.sink.list()
	if len(ev) != 1 || !ev[0].alert || ev[0].cause != "offline" || ev[0].device != "d1" || ev[0].port != 0 ||
		ev[0].text != "offline for more than 5 minutes (since 10:00 UTC)" {
		t.Fatalf("got %+v", ev)
	}
	e.advance(10 * time.Minute)
	if len(e.sink.list()) != 1 {
		t.Fatal("fired twice")
	}
	e.m.Online("d1")
	ev = e.sink.list()
	if len(ev) != 2 || ev[1].kind != "activity" || ev[1].text != "back online after 15 minutes" {
		t.Fatalf("got %+v", ev)
	}
	if e.sink.open["d1|offline"] != 0 {
		t.Fatal("alert still open")
	}
}

func TestOfflineBackWithinFiveMinutes(t *testing.T) {
	e := newEnv(t)
	e.m.Offline("d1", e.now)
	e.advance(2 * time.Minute)
	e.m.Online("d1")
	e.advance(time.Hour)
	if n := len(e.sink.list()); n != 0 {
		t.Fatalf("%d events", n)
	}
}

func TestOfflineFromStart(t *testing.T) {
	e := newEnv(t)
	e.m.Offline("a", e.now)
	e.m.Offline("b", e.now)
	e.advance(time.Minute)
	e.m.Online("b")
	e.advance(5 * time.Minute)
	ev := e.sink.list()
	if len(ev) != 1 || ev[0].device != "a" {
		t.Fatalf("got %+v", ev)
	}
}

func TestOfflineRemovedDeviceFiresNothing(t *testing.T) {
	e := newEnv(t)
	e.m.Offline("d1", e.now)
	e.gone["d1"] = true
	e.advance(6 * time.Minute)
	if n := len(e.sink.list()); n != 0 {
		t.Fatalf("%d events", n)
	}
}

func TestOfflineSinceInThePast(t *testing.T) {
	e := newEnv(t)
	e.m.Offline("d1", e.now.Add(-4*time.Minute))
	e.advance(time.Minute)
	if len(e.sink.list()) != 1 {
		t.Fatal("no alert")
	}
}

func TestOfflineBackAfterRestartOfMothership(t *testing.T) {
	e := newEnv(t)
	e.sink.open = map[string]int{"d1|offline": 1}
	e.m.Online("d1")
	ev := e.sink.list()
	if len(ev) != 1 || ev[0].text != "back online" {
		t.Fatalf("got %+v", ev)
	}
}

func TestRefusalsAlertOncePerHour(t *testing.T) {
	e := newEnv(t)
	alerts := 0
	for i := 0; i < 100; i++ {
		if _, a := e.m.Refused(e.now); a {
			t.Fatal("alert at", i+1)
		}
	}
	n, a := e.m.Refused(e.now)
	if !a || n != 101 {
		t.Fatalf("n=%d alert=%v", n, a)
	}
	e.m.RefusalAlert(n, []string{"1.2.3.4", "5.6.7.8"})
	ev := e.sink.list()
	if len(ev) != 1 || !ev[0].alert || ev[0].cause != "refusals" || ev[0].device != "" ||
		!strings.Contains(ev[0].text, "101") || !strings.Contains(ev[0].text, "1.2.3.4, 5.6.7.8") {
		t.Fatalf("got %+v", ev)
	}
	for i := 0; i < 200; i++ {
		e.now = e.now.Add(time.Second)
		if _, a := e.m.Refused(e.now); a {
			alerts++
		}
	}
	if alerts != 0 {
		t.Fatal("alerted again within the hour")
	}
	e.now = e.now.Add(time.Hour)
	for i := 0; i < 101; i++ {
		if _, a := e.m.Refused(e.now); a {
			alerts++
		}
	}
	if alerts != 1 {
		t.Fatalf("after the hour: %d alerts", alerts)
	}
}

func TestRefusalsSlowAreNoAlert(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 500; i++ {
		e.now = e.now.Add(7 * time.Second) // 85 in 10 minutes
		if _, a := e.m.Refused(e.now); a {
			t.Fatal("alert")
		}
	}
}

func TestEnrolmentFailures(t *testing.T) {
	e := newEnv(t)
	for i := 1; i <= 9; i++ {
		e.now = e.now.Add(time.Minute)
		e.m.EnrolFailed("", fmt.Sprintf("failed %d", i))
	}
	ev := e.sink.list()
	if len(ev) != 9 {
		t.Fatalf("%d events", len(ev))
	}
	for _, r := range ev {
		if r.alert || r.kind != "activity" || r.cause != "enrolment" {
			t.Fatalf("got %+v", r)
		}
	}
	e.m.EnrolFailed("d1", "tenth")
	ev = e.sink.list()
	if len(ev) != 11 || ev[9].device != "d1" || !ev[10].alert || ev[10].device != "" || ev[10].cause != "enrolment" {
		t.Fatalf("got %+v", ev[9:])
	}
	e.m.EnrolFailed("", "eleventh")
	if len(e.sink.list()) != 12 {
		t.Fatal("alerted again in the hour")
	}
}

func TestEnrolmentSlowNoAlert(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 30; i++ {
		e.now = e.now.Add(10 * time.Minute)
		e.m.EnrolFailed("", "x")
	}
	for _, r := range e.sink.list() {
		if r.alert {
			t.Fatal("alert")
		}
	}
}

func cert(now time.Time, before, after time.Duration) *x509.Certificate {
	return &x509.Certificate{NotBefore: now.Add(-before), NotAfter: now.Add(after)}
}

func TestOwnCertAlert(t *testing.T) {
	e := newEnv(t)
	day := 24 * time.Hour
	fine := cert(e.now, 10*day, 355*day)
	e.m.Certs(e.now, Cert{"web", fine}, Cert{"link", fine})
	if len(e.sink.list()) != 0 {
		t.Fatal("alert for good certificates")
	}
	// within 14 days of expiry
	near := cert(e.now, 351*day, 10*day)
	e.m.Certs(e.now, Cert{"web", fine}, Cert{"link", near})
	ev := e.sink.list()
	if len(ev) != 1 || !ev[0].alert || ev[0].cause != "cert" || ev[0].device != "" || !strings.Contains(ev[0].text, "link certificate expires on") {
		t.Fatalf("got %+v", ev)
	}
	// the same day again: none; the next day: one more, the old closed
	e.m.Certs(e.now.Add(time.Hour), Cert{"web", fine}, Cert{"link", near})
	if len(e.sink.list()) != 1 {
		t.Fatal("twice in a day")
	}
	e.now = e.now.Add(day)
	e.m.Certs(e.now, Cert{"web", fine}, Cert{"link", near})
	if len(e.sink.list()) != 2 || e.sink.open["|cert"] != 1 {
		t.Fatalf("got %+v open %v", e.sink.list(), e.sink.open)
	}
	// past its renewal point and not renewed
	late := cert(e.now, 200*day, 165*day)
	e.now = e.now.Add(day)
	e.m.Certs(e.now, Cert{"web", late}, Cert{"link", fine})
	ev = e.sink.list()
	if len(ev) != 3 || !strings.Contains(ev[2].text, "web certificate is past its renewal point") {
		t.Fatalf("got %+v", ev)
	}
	// fine again: closed
	e.now = e.now.Add(day)
	e.m.Certs(e.now, Cert{"web", fine}, Cert{"link", fine})
	if e.sink.open["|cert"] != 0 || len(e.sink.list()) != 3 {
		t.Fatalf("open %v", e.sink.open)
	}
}

func TestNilMonitor(t *testing.T) {
	var m *Monitor
	m.Offline("x", time.Now())
	m.Online("x")
	m.Refused(time.Now())
	m.RefusalAlert(1, nil)
	m.EnrolFailed("", "x")
	m.Certs(time.Now())
}

func TestStaleTimerDoesNotAlertOnlineUnit(t *testing.T) {
	e := newEnv(t)
	online := map[string]bool{}
	e.m.IsOnline = func(d string) bool { return online[d] }
	e.m.Offline("d1", e.now)
	online["d1"] = true // a new link came up, and its Online call has not reached the monitor
	e.advance(OfflineAfter)
	if n := len(e.sink.list()); n != 0 {
		t.Fatalf("%d events for a unit that is online", n)
	}
}

func TestUsersLeftOut(t *testing.T) {
	e := newEnv(t)
	e.sink.open = map[string]int{"u|users": 1} // from before mothership's restart
	open := func() int { return e.sink.open["u|users"] }
	e.m.UsersLeftOut("u", 0, 5)
	if open() != 0 || len(e.sink.list()) != 0 {
		t.Fatalf("all fit: %d open, %v", open(), e.sink.list())
	}
	for i := range 10 { // other limits all the time
		e.m.UsersLeftOut("u", 1+i%2, 5)
		e.m.UsersLeftOut("u", 0, 5)
	}
	if n := len(e.sink.list()); n != 1 || open() != 0 {
		t.Fatalf("%d alerts within an hour, %d open", n, open())
	}
	// passed over within the hour: the caller is told when to say it again
	e.now = e.now.Add(40 * time.Minute)
	if d := e.m.UsersLeftOut("u", 2, 5); d != 20*time.Minute {
		t.Errorf("again in %v", d)
	}
	e.now = e.now.Add(20 * time.Minute)
	if d := e.m.UsersLeftOut("u", 2, 5) + e.m.UsersLeftOut("u", 2, 5); d != 0 {
		t.Errorf("again in %v", d)
	}
	if n := len(e.sink.list()); n != 2 || open() != 1 {
		t.Fatalf("%d alerts, %d open", n, open())
	}
	var none *Monitor
	none.UsersLeftOut("u", 2, 5)
}

// One alert for each unit until it is settled, and one an hour whatever its link says.
func TestUsersWait(t *testing.T) {
	e := newEnv(t)
	e.sink.open = map[string]int{"u|users-wait": 1} // from before mothership's restart
	open := func() int { return e.sink.open["u|users-wait"] }
	e.m.UsersWait("u", "its key")
	e.m.UsersWait("u", "another key")
	if n := len(e.sink.list()); n != 1 || open() != 1 {
		t.Fatalf("%d alerts, %d open", n, open())
	}
	for range 10 {
		e.m.UsersWait("u", "")
		if open() != 0 {
			t.Fatal("settled, and open")
		}
		if d := e.m.UsersWait("u", "its key"); d != time.Hour {
			t.Fatalf("again in %v", d)
		}
	}
	e.m.UsersWait("v", "its key") // each by itself
	e.now = e.now.Add(time.Hour)
	if d := e.m.UsersWait("u", "its key"); d != 0 || open() != 1 || len(e.sink.list()) != 3 {
		t.Errorf("again in %v, %d open, %d alerts", d, open(), len(e.sink.list()))
	}
	var none *Monitor
	none.UsersWait("u", "x")
}
