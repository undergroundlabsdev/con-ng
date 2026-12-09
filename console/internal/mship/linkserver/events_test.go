// SPDX-License-Identifier: GPL-2.0-only

package linkserver

import (
	"encoding/json"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

	uev "con-ng/console/internal/events"
	"con-ng/console/internal/mship/events"
	"con-ng/console/internal/mship/link"
)

// evUnit is a unit that speaks the events stream: handle is given each events stream's
// header and its stream (already answered ok, unless refuse gives a reason).
type evUnit struct {
	u       *unit
	id      string
	headers chan link.Header
}

func (e *env) withEvents(reopen time.Duration) *events.Store {
	e.t.Helper()
	st, err := events.Open(e.t.TempDir(), time.Now)
	if err != nil {
		e.t.Fatal(err)
	}
	e.srv.Events = st
	e.srv.EventsReopen = reopen
	return st
}

// eventUnit links a unit with can, accepting events streams: refuse gives the reason to
// refuse the n-th (from 1), "" to accept; handle is then run with the stream.
func (e *env) eventUnit(name string, can []string, refuse func(n int) string, handle func(n int, h link.Header, c net.Conn)) *evUnit {
	e.t.Helper()
	u := e.connect(e.enrol(name))
	eu := &evUnit{u: u, headers: make(chan link.Header, 32)}
	go func() {
		n := 0
		for {
			c, h, err := link.Accept(u.sess)
			if err != nil {
				return
			}
			if h.Type != "events" {
				link.Answer(c, "unknown stream type")
				continue
			}
			n++
			eu.headers <- h
			if why := refuse(n); why != "" {
				link.Answer(c, why)
				continue
			}
			link.Answer(c, "")
			go handle(n, h, c)
		}
	}()
	u.msgs()
	h := hello("SLC16", "b1")
	h.Hello.Can = can
	u.send(h)
	eu.id = e.deviceID(name)
	eventually(e.t, "online", func() bool { return e.reg.Live(eu.id).Online })
	return eu
}

var evCan = []string{"control", "events"}

func noRefusal(int) string { return "" }

func (eu *evUnit) header(t *testing.T) link.Header {
	t.Helper()
	select {
	case h := <-eu.headers:
		return h
	case <-time.After(wait):
		t.Fatal("mothership opened no events stream")
	}
	return link.Header{}
}

func writeJSON(c net.Conn, v any) {
	b, _ := json.Marshal(v)
	c.Write(append(b, '\n'))
}

func ev(seq uint64, text string) uev.Event {
	return uev.Event{Seq: seq, Time: time.Now().UTC(), Kind: uev.Activity, Text: text}
}

// texts are the texts stored for a device, oldest first.
func texts(st *events.Store, id string) []string {
	got, _ := st.Search(events.Query{Devices: map[string]bool{id: true}})
	var out []string
	for i := len(got) - 1; i >= 0; i-- {
		out = append(out, got[i].Text)
	}
	return out
}

func eqTexts(t *testing.T, st *events.Store, id string, want ...string) {
	t.Helper()
	eventually(t, "stored events", func() bool {
		got := texts(st, id)
		if len(got) != len(want) {
			return false
		}
		for i := range got {
			if got[i] != want[i] {
				return false
			}
		}
		return true
	})
}

func TestEventsOpenedForCapableUnit(t *testing.T) {
	e := setup(t, true, 0)
	e.withEvents(time.Hour)
	eu := e.eventUnit("capable", evCan, noRefusal, func(int, link.Header, net.Conn) {})
	h := eu.header(t)
	if h.Type != "events" || h.Run != "" || h.From != 1 {
		t.Fatalf("header %+v, want events from 1 with no run", h)
	}
}

func TestEventsNotOpenedForOlderUnit(t *testing.T) {
	e := setup(t, true, 0)
	e.withEvents(10 * time.Millisecond)
	eu := e.eventUnit("older", []string{"control", "db"}, noRefusal, func(int, link.Header, net.Conn) {})
	select {
	case h := <-eu.headers:
		t.Fatalf("an events stream was opened for a unit that cannot: %+v", h)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestEventsNotOpenedWithoutStore(t *testing.T) {
	e := setup(t, true, 0)
	eu := e.eventUnit("nostore", evCan, noRefusal, func(int, link.Header, net.Conn) {})
	select {
	case h := <-eu.headers:
		t.Fatalf("an events stream was opened with no store: %+v", h)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestEventsStoredLive(t *testing.T) {
	e := setup(t, true, 0)
	st := e.withEvents(time.Hour)
	eu := e.eventUnit("live", evCan, noRefusal, func(_ int, _ link.Header, c net.Conn) {
		writeJSON(c, uev.First{Run: "a1", First: 1, Next: 3})
		writeJSON(c, ev(1, "one"))
		writeJSON(c, ev(2, "two"))
		time.Sleep(50 * time.Millisecond)
		writeJSON(c, ev(3, "three"))
	})
	eu.header(t)
	eqTexts(t, st, eu.id, "one", "two", "three")
	if run, next := st.Cursor(eu.id); run != "a1" || next != 4 {
		t.Fatalf("cursor %q %d, want r1 4", run, next)
	}
}

func TestEventsReplayAfterCut(t *testing.T) {
	e := setup(t, true, 0)
	st := e.withEvents(20 * time.Millisecond)
	eu := e.eventUnit("cut", evCan, noRefusal, func(n int, h link.Header, c net.Conn) {
		defer c.Close()
		if n == 1 {
			writeJSON(c, uev.First{Run: "a1", First: 1, Next: 3})
			writeJSON(c, ev(1, "one"))
			writeJSON(c, ev(2, "two"))
			return // cut
		}
		writeJSON(c, uev.First{Run: "a1", First: 1, Next: 4})
		writeJSON(c, ev(h.From, "x")) // asked for from the cursor
		writeJSON(c, ev(h.From+1, "four"))
		time.Sleep(time.Second)
	})
	eu.header(t)
	h := eu.header(t)
	if h.Run != "a1" || h.From != 3 {
		t.Fatalf("second header %+v, want run r1 from 3", h)
	}
	eqTexts(t, st, eu.id, "one", "two", "x", "four")
}

func TestEventsGapAfterLongOutage(t *testing.T) {
	e := setup(t, true, 0)
	st := e.withEvents(20 * time.Millisecond)
	eu := e.eventUnit("gap", evCan, noRefusal, func(n int, h link.Header, c net.Conn) {
		defer c.Close()
		if n == 1 {
			writeJSON(c, uev.First{Run: "a1", First: 1, Next: 3})
			writeJSON(c, ev(1, "one"))
			writeJSON(c, ev(2, "two"))
			return
		}
		writeJSON(c, uev.First{Run: "a1", First: 7, Next: 9})
		writeJSON(c, ev(7, "seven"))
		writeJSON(c, ev(8, "eight"))
		time.Sleep(time.Second)
	})
	eu.header(t)
	eu.header(t)
	eqTexts(t, st, eu.id, "one", "two", "events 3 to 6 were lost while mothership was away", "seven", "eight")
}

func TestEventsNewRunKeepsOpenAlerts(t *testing.T) {
	e := setup(t, true, 0)
	st := e.withEvents(20 * time.Millisecond)
	eu := e.eventUnit("newrun", evCan, noRefusal, func(n int, h link.Header, c net.Conn) {
		defer c.Close()
		if n == 1 {
			writeJSON(c, uev.First{Run: "a1", First: 1, Next: 2})
			writeJSON(c, uev.Event{Seq: 1, Time: time.Now().UTC(), Kind: uev.Alert, Port: 2, Text: "too hot", Count: 1})
			return
		}
		writeJSON(c, uev.First{Run: "a2", First: 1, Next: 2})
		writeJSON(c, ev(1, "again"))
		time.Sleep(time.Second)
	})
	eu.header(t)
	h := eu.header(t)
	if h.Run != "a1" || h.From != 2 {
		t.Fatalf("second header %+v, want run r1 from 2", h)
	}
	eqTexts(t, st, eu.id, "too hot", "the unit's console service started again", "again")
	if n := len(st.OpenAlerts()); n != 1 {
		t.Fatalf("%d open alerts, want the unit's alert kept", n)
	}
}

func TestEventsDuplicateSkipped(t *testing.T) {
	e := setup(t, true, 0)
	st := e.withEvents(time.Hour)
	eu := e.eventUnit("dup", evCan, noRefusal, func(_ int, _ link.Header, c net.Conn) {
		writeJSON(c, uev.First{Run: "a1", First: 1, Next: 3})
		writeJSON(c, ev(1, "one"))
		writeJSON(c, ev(2, "two"))
		writeJSON(c, ev(2, "two"))
		writeJSON(c, ev(1, "one"))
		writeJSON(c, ev(3, "three"))
	})
	eu.header(t)
	eqTexts(t, st, eu.id, "one", "two", "three")
}

func TestEventsReopenAfter5s(t *testing.T) {
	e := setup(t, true, 0)
	e.withEvents(0) // the default
	if e.srv.EventsReopen != 0 || durationOr(e.srv.EventsReopen, defaultEventsReopen) != 5*time.Second {
		t.Fatal("the default wait is not 5 s")
	}
	e.srv.EventsReopen = 300 * time.Millisecond // the same logic, shortened
	var mu sync.Mutex
	var at []time.Time
	eu := e.eventUnit("reopen", evCan, func(n int) string {
		mu.Lock()
		at = append(at, time.Now())
		mu.Unlock()
		if n == 1 {
			return "busy"
		}
		return ""
	}, func(int, link.Header, net.Conn) {})
	eu.header(t)
	eu.header(t)
	mu.Lock()
	defer mu.Unlock()
	if d := at[1].Sub(at[0]); d < 300*time.Millisecond || d > 2*time.Second {
		t.Fatalf("reopened after %v, want about the wait", d)
	}
}

func TestEventsBadLinesEndTheStream(t *testing.T) {
	cases := map[string]func(c net.Conn){
		"not json":    func(c net.Conn) { c.Write([]byte("nonsense\n")) },
		"too long":    func(c net.Conn) { c.Write(append(make([]byte, 5000), '\n')) },
		"bad first":   func(c net.Conn) { writeJSON(c, map[string]any{"run": ""}) },
		"event seq 0": func(c net.Conn) { writeJSON(c, uev.Event{Kind: "activity"}) },
		"bad port":    func(c net.Conn) { writeJSON(c, uev.Event{Seq: 2, Kind: "alert", Port: 9999, Text: "x"}) },
		"bad kind":    func(c net.Conn) { writeJSON(c, uev.Event{Seq: 2, Kind: "bogus"}) },
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			e := setup(t, true, 0)
			st := e.withEvents(20 * time.Millisecond)
			eu := e.eventUnit("bad", evCan, noRefusal, func(n int, _ link.Header, c net.Conn) {
				if n == 1 {
					if name != "bad first" {
						writeJSON(c, uev.First{Run: "a1", First: 1, Next: 2})
						writeJSON(c, ev(1, "one"))
					}
					bad(c)
					return
				}
				writeJSON(c, uev.First{Run: "a1", First: 1, Next: 3})
				writeJSON(c, ev(2, "two"))
				time.Sleep(time.Second)
			})
			eu.header(t)
			eu.header(t) // reopened
			want := []string{"two"}
			if name != "bad first" {
				want = []string{"one", "two"}
			}
			eqTexts(t, st, eu.id, want...)
		})
	}
}

// failingStore fails every Put.
type failingStore struct{ EventStore }

func (failingStore) Put(string, string, uev.Event) error { return errTest }

type testErr struct{}

func (testErr) Error() string { return "disk full" }

var errTest = testErr{}

func TestEventsStoreErrorEndsTheStream(t *testing.T) {
	e := setup(t, true, 0)
	st := e.withEvents(20 * time.Millisecond)
	e.srv.Events = failingStore{st}
	eu := e.eventUnit("full", evCan, noRefusal, func(_ int, _ link.Header, c net.Conn) {
		writeJSON(c, uev.First{Run: "a1", First: 1, Next: 2})
		writeJSON(c, ev(1, "one"))
		time.Sleep(time.Second)
	})
	eu.header(t)
	eu.header(t) // reopened: nothing was acknowledged
	eventually(t, "logged", func() bool { return e.logged("disk full") })
}

func TestEventsReaderEndsWithTheLink(t *testing.T) {
	e := setup(t, true, 0)
	e.withEvents(time.Hour)
	before := runtime.NumGoroutine()
	eu := e.eventUnit("ends", evCan, noRefusal, func(_ int, _ link.Header, c net.Conn) {
		writeJSON(c, uev.First{Run: "a1", First: 1, Next: 1})
		time.Sleep(time.Minute) // a quiet stream
	})
	eu.header(t)
	eu.u.sess.Close()
	eventually(t, "offline", func() bool { return !e.reg.Live(eu.id).Online })
	e.stop() // Serve waits for every link's goroutines, the events reader's too
	eventually(t, "no goroutine left", func() bool { return runtime.NumGoroutine() <= before+8 })
}
