// SPDX-License-Identifier: GPL-2.0-only

package linkserver

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/mship/ownevents"
	"con-ng/console/internal/mship/store"
)

type ownRec struct {
	device, kind, cause, text string
	alert                     bool
}

// ownSink is a fake events store for the monitor.
type ownSink struct {
	mu   sync.Mutex
	got  []ownRec
	open map[string]int
}

func (f *ownSink) Own(device string, port int, kind, cause, text string, alert bool) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, ownRec{device, kind, cause, text, alert})
	if alert {
		if f.open == nil {
			f.open = map[string]int{}
		}
		f.open[device+"|"+cause]++
	}
	return 1, nil
}

func (f *ownSink) CloseKind(device string, port int, cause string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.open[device+"|"+cause]
	delete(f.open, device+"|"+cause)
	return n, nil
}

func (f *ownSink) list() []ownRec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ownRec(nil), f.got...)
}

// manualTimers runs the timers the monitor starts when the test says so.
type manualTimers struct {
	mu sync.Mutex
	ts []*manualTimer
}

type manualTimer struct {
	d       time.Duration
	f       func()
	stopped bool
}

func (t *manualTimer) Stop() bool { t.stopped = true; return true }

func (m *manualTimers) after(d time.Duration, f func()) ownevents.Timer {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := &manualTimer{d: d, f: f}
	m.ts = append(m.ts, t)
	return t
}

func (m *manualTimers) last() *manualTimer {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.ts) == 0 {
		return nil
	}
	return m.ts[len(m.ts)-1]
}

func (e *env) withOwn() (*ownSink, *manualTimers) {
	sink, tm := &ownSink{}, &manualTimers{}
	mon := &ownevents.Monitor{Sink: sink, Logf: e.logf, After: tm.after,
		Exists: func(id string) bool {
			ok := false
			e.db.View(func(v *store.View) { _, ok = v.Device(id) })
			return ok
		}}
	e.restart(func(s *Server) { s.Own = mon })
	return sink, tm
}

func TestOfflineAlertFromTheLink(t *testing.T) {
	e := setup(t, true, 0)
	cert := e.enrol("unit-1")
	id := e.deviceID("unit-1")
	sink, tm := e.withOwn()
	u, _ := e.linkUp(cert, "b1")
	eventually(t, "online", func() bool { return e.reg.Live(id).Online })
	if tm.last() != nil {
		t.Fatal("a timer while linked")
	}
	u.tc.Close()
	eventually(t, "the offline timer", func() bool { return tm.last() != nil })
	if d := tm.last().d; d < 4*time.Minute+50*time.Second || d > 5*time.Minute {
		t.Fatalf("timer %v", d)
	}
	tm.last().f()
	if got := sink.list(); len(got) != 1 || !got[0].alert || got[0].cause != "offline" || got[0].device != id {
		t.Fatalf("got %+v", got)
	}
	u2, _ := e.linkUp(cert, "b1")
	_ = u2
	eventually(t, "back", func() bool {
		g := sink.list()
		return len(g) == 2 && g[1].kind == "activity" && strings.HasPrefix(g[1].text, "back online after ")
	})
}

func TestReplacedLinkIsNotOffline(t *testing.T) {
	e := setup(t, true, 0)
	cert := e.enrol("unit-1")
	id := e.deviceID("unit-1")
	_, tm := e.withOwn()
	e.linkUp(cert, "b1")
	eventually(t, "online", func() bool { return e.reg.Live(id).Online })
	e.linkUp(cert, "b2") // the first is replaced
	time.Sleep(300 * time.Millisecond)
	if tm.last() != nil && !tm.last().stopped {
		t.Fatal("a live timer for a device that is linked")
	}
}

func TestRefusalsAlertOncePerHour(t *testing.T) {
	e := setup(t, true, 0)
	sink, _ := e.withOwn()
	for i := 0; i < 101; i++ {
		src := fmt.Sprintf("10.0.0.%d", i%20)
		if i < 50 {
			src = "10.9.9.9" // the busiest
		}
		e.srv.refuse(refusedRenewRate, src)
	}
	eventually(t, "the alert", func() bool { return len(sink.list()) == 1 })
	a := sink.list()[0]
	if !a.alert || a.cause != "refusals" || a.device != "" || !strings.Contains(a.text, "101") || !strings.Contains(a.text, "10.9.9.9") {
		t.Fatalf("got %+v", a)
	}
	for i := 0; i < 300; i++ {
		e.srv.refuse(refusedRenewRate, "10.9.9.9")
	}
	time.Sleep(200 * time.Millisecond)
	if len(sink.list()) != 1 {
		t.Fatalf("got %+v", sink.list())
	}
}

func TestEnrolmentFailures(t *testing.T) {
	e := setup(t, true, 0)
	sink, _ := e.withOwn()
	if _, err := e.reg.AddDevice("admin", "unit-1", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	id := e.deviceID("unit-1")
	_, csr := newCSR(t, "unit-1")
	rep := e.enrolRaw("unit-1", "0000-0000-0000-0000", csr)
	if rep.Error == "" {
		t.Fatal("enrolled")
	}
	rep = e.enrolRaw("nobody", "0000-0000-0000-0000", csr)
	got := sink.list()
	if len(got) != 2 || got[0].device != id || got[0].kind != "activity" || got[0].cause != "enrolment" ||
		got[1].device != "" || got[1].cause != "enrolment" || got[1].alert {
		t.Fatalf("got %+v", got)
	}
}
