// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/events"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portcfg"
)

// all gives every event the ring holds.
func all(t *testing.T, r *events.Ring) []events.Event {
	t.Helper()
	rd, f := r.Follow("", 0)
	var out []events.Event
	for i := f.First; i < f.Next; i++ {
		e, err := rd.Next(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

// eventPorts makes n running simulated ports with their manager.
func eventPorts(t *testing.T, n int) (*portcfg.Manager, []*port.Sim) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	hubs := make([]*hub.Hub, n)
	sims := make([]*port.Sim, n)
	for i := range hubs {
		s := port.NewSim("dev")
		sims[i] = s
		hubs[i] = hub.New("dev", func() (port.Port, error) { s.Reopen(); return s, nil })
		wg.Add(1)
		go func(h *hub.Hub) { h.Run(ctx); wg.Done() }(hubs[i])
	}
	t.Cleanup(func() { cancel(); wg.Wait() })
	path := filepath.Join(t.TempDir(), "ports.json")
	cfgs, _ := portcfg.Load(path, n)
	m, err := portcfg.NewManager(path, hubs, cfgs, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	return m, sims
}

func TestAlertIsOneEvent(t *testing.T) {
	ring := events.NewRing(50)
	dir := t.TempDir()
	record := audit.New(filepath.Join(dir, "audit.log"), 1<<20)
	m, sims := eventPorts(t, 1)
	wireEvents(ring, record, m)
	m.Alerts(alertFire(ring, record, func(string, ...any) {}))
	c := portcfg.Default()
	c.Alerts = []string{"%SYS-2-"}
	if err := m.Set(1, c, "admin"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	sims[0].Emit("%SYS-2-MALLOCFAIL: no memory\r\n")
	var evs []events.Event
	for i := 0; i < 200; i++ {
		evs = all(t, ring)
		n := 0
		for _, e := range evs {
			if e.Kind == events.Alert {
				n++
			}
		}
		if n > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	evs = all(t, ring)
	alerts := 0
	for _, e := range evs {
		switch e.Kind {
		case events.Alert:
			alerts++
			if e.Port != 1 || !strings.Contains(e.Text, "MALLOCFAIL") {
				t.Errorf("alert %+v", e)
			}
		case events.Activity:
			if strings.Contains(e.Text, "ALERT") {
				t.Errorf("an activity copy of the alert: %+v", e)
			}
		}
	}
	if alerts != 1 {
		t.Fatalf("%d alert events: %+v", alerts, evs)
	}
	text, _ := audit.Tail(filepath.Join(dir, "audit.log"), 10, "ALERT port 1")
	if !strings.Contains(text, "MALLOCFAIL") {
		t.Errorf("the audit file lost the alert: %q", text)
	}
}

// An alert on a defined system names it by its label: "ALERT NET-A (core-sw): ...".
func TestAlertNamesASystemByItsLabel(t *testing.T) {
	ring := events.NewRing(50)
	dir := t.TempDir()
	record := audit.New(filepath.Join(dir, "audit.log"), 1<<20)
	var logged []string
	fire := alertFire(ring, record, func(f string, v ...any) { logged = append(logged, fmt.Sprintf(f, v...)) })
	fire(101, "core-sw", "%SYS-2-MALLOCFAIL")
	fire(3, "rtr-a", "%SYS-2-X")
	text, _ := audit.Tail(filepath.Join(dir, "audit.log"), 10, "")
	for _, want := range []string{"ALERT NET-A (core-sw): %SYS-2-MALLOCFAIL", "ALERT port 3 (rtr-a): %SYS-2-X"} {
		if !strings.Contains(text, want) {
			t.Errorf("the record lacks %q:\n%s", want, text)
		}
		if !strings.Contains(strings.Join(logged, "\n"), want) {
			t.Errorf("the log lacks %q: %q", want, logged)
		}
	}
}

func TestAckEventCount(t *testing.T) {
	ring := events.NewRing(50)
	record := audit.New(filepath.Join(t.TempDir(), "audit.log"), 1<<20)
	m, sims := eventPorts(t, 1)
	wireEvents(ring, record, m)
	m.Alerts(alertFire(ring, record, func(string, ...any) {}))
	c := portcfg.Default()
	c.Alerts = []string{"BOOM 0", "BOOM 1", "BOOM 2"}
	if err := m.Set(1, c, "admin"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	for i := 0; i < 3; i++ {
		sims[0].Emit(fmt.Sprintf("BOOM %d\r\n", i))
		time.Sleep(50 * time.Millisecond)
	}
	for i := 0; i < 200 && m.Pending(1).Count < 3; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if m.Pending(1).Count != 3 {
		t.Fatalf("pending %+v", m.Pending(1))
	}
	m.Ack(1, "alice via mothership", 2)
	var ack *events.Event
	for _, e := range all(t, ring) {
		if e.Kind == events.Ack {
			e := e
			ack = &e
		}
	}
	if ack == nil || ack.Count != 2 || ack.User != "alice via mothership" || ack.Port != 1 || ack.Text != "acknowledged 2 alerts" {
		t.Fatalf("ack event %+v", ack)
	}
}

// fakeHwmon is a board's sensor behind another chip's, which is hot and has limits of its own.
func fakeHwmon(t *testing.T, root string, files map[string]string) {
	t.Helper()
	put := func(name, v string) {
		p := filepath.Join(root, "sys/class/hwmon", name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, v := range map[string]string{"name": "phy", "temp1_input": "95000", "temp1_max": "20000", "temp1_crit": "30000"} {
		put("hwmon0/"+name, v)
	}
	put("hwmon1/name", "lm75")
	for name, v := range files {
		put("hwmon1/"+name, v)
	}
}

func TestTempCrossings(t *testing.T) {
	root := t.TempDir()
	ring := events.NewRing(50)
	path := filepath.Join(t.TempDir(), "audit.log")
	record := audit.New(path, 1<<20)
	defer record.Close()
	var logged []string
	w := &tempWatch{root: root, ring: ring, alert: unitAlert(ring, record, func(f string, v ...any) { logged = append(logged, fmt.Sprintf(f, v...)) })}
	step := func(milli string, want ...string) {
		t.Helper()
		before := len(all(t, ring))
		fakeHwmon(t, root, map[string]string{"temp1_input": milli})
		w.check()
		var got []string
		for _, e := range all(t, ring)[before:] {
			s := e.Kind + ":" + e.Level
			if e.Kind == events.Alert {
				if e.Port != 0 {
					t.Errorf("alert on port %d", e.Port)
				}
				// How mothership tells it from the unit's other alerts (tempAlertText there).
				if !strings.HasPrefix(e.Text, "the board's temperature is ") {
					t.Errorf("the alert's text: %q", e.Text)
				}
				s = e.Kind
			}
			got = append(got, s)
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("at %s: events %v, want %v", milli, got, want)
		}
	}
	step("60000")
	step("72000", "temp:high")
	step("73000")
	// Back means 5 C under the limit (65), so 66 is not yet back.
	step("66000")
	step("64000", "temp:ok")
	step("72000", "temp:high")
	step("86000", "temp:crit", "alert")
	step("86500") // no repeat
	step("84000")
	step("79000", "temp:high")
	step("66000")
	step("60000", "temp:ok")
	// The critical one, and only that, is in the service's log and the activity record too.
	const want = "ALERT: the board's temperature is 86 C, over its critical limit 85 C"
	if len(logged) != 1 || logged[0] != want {
		t.Errorf("the log: %q", logged)
	}
	if b, _ := os.ReadFile(path); strings.Count(string(b), "ALERT") != 1 || !strings.Contains(string(b), want) {
		t.Errorf("the activity record: %q", b)
	}
}

func TestTempLimitsFromDriver(t *testing.T) {
	root := t.TempDir()
	ring := events.NewRing(10)
	w := &tempWatch{root: root, ring: ring}
	fakeHwmon(t, root, map[string]string{"temp1_input": "62000", "temp1_max": "60000", "temp1_crit": "90000"})
	w.check()
	evs := all(t, ring)
	if len(evs) != 1 || evs[0].Kind != events.Temp || evs[0].Level != "high" {
		t.Fatalf("with temp1_max 60: %+v", evs)
	}
	// No sensor at all: nothing happens.
	(&tempWatch{root: t.TempDir(), ring: ring}).check()
	if len(all(t, ring)) != 1 {
		t.Error("an event without a sensor")
	}
}

func TestServiceStartEvent(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	os.MkdirAll(filepath.Join(root, "proc"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/con-ng-root"), []byte("abc1234\nmore\n"), 0o644)
	os.WriteFile(filepath.Join(root, "proc/cmdline"), []byte("console=ttyS0 x15.bank=1\n"), 0o644)
	ring := events.NewRing(10)
	serviceStarted(ring, root, "")
	serviceStarted(ring, root, "after a settings restore")
	evs := all(t, ring)
	if len(evs) != 2 || evs[0].Kind != events.Service || evs[0].Text != "the service started: abc1234, bank 1" ||
		evs[1].Text != "the service started: abc1234, bank 1, after a settings restore" {
		t.Fatalf("%+v", evs)
	}
	// An ACM7000 has volumes of its flash, or runs from RAM.
	os.WriteFile(filepath.Join(root, "etc/con-ng-board"), []byte("model=ACM7004-2\n"), 0o644)
	serviceStarted(ring, root, "")
	os.Mkdir(filepath.Join(root, "dev"), 0o755)
	os.WriteFile(filepath.Join(root, "dev/con-ng-flash"), []byte("3\n"), 0o644)
	serviceStarted(ring, root, "")
	if evs := all(t, ring); len(evs) != 4 || evs[2].Text != "the service started: abc1234, from RAM" || evs[3].Text != "the service started: abc1234, volume 3" {
		t.Fatalf("an ACM7000: %+v", evs)
	}
}

func TestTakeStartReason(t *testing.T) {
	state := t.TempDir()
	t.Setenv(startReasonEnv, "the log card was released")
	if got := takeStartReason(state); got != "the log card was released" {
		t.Errorf("from the environment: %q", got)
	}
	os.WriteFile(filepath.Join(state, startReasonFile), []byte("after a settings restore\n"), 0o600)
	if got := takeStartReason(state); got != "after a settings restore" {
		t.Errorf("from the file: %q", got)
	}
	if _, err := os.Stat(filepath.Join(state, startReasonFile)); err == nil {
		t.Error("the file was not removed")
	}
	t.Setenv(startReasonEnv, "")
	if got := takeStartReason(state); got != "" {
		t.Errorf("no reason: %q", got)
	}
}

// A fall under the critical limit reports the band the board is in: high, then ok.
func TestTempLeavesCritToHigh(t *testing.T) {
	root := t.TempDir()
	ring := events.NewRing(50)
	w := &tempWatch{root: root, ring: ring, alert: func(text, _ string) { ring.Add(events.Event{Kind: events.Alert, Text: text}) }}
	step := func(milli string, want ...string) {
		t.Helper()
		before := len(all(t, ring))
		fakeHwmon(t, root, map[string]string{"temp1_input": milli})
		w.check()
		var got []string
		for _, e := range all(t, ring)[before:] {
			s := e.Kind + ":" + e.Level
			if e.Kind == events.Alert {
				s = e.Kind
			}
			got = append(got, s)
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("at %s: events %v, want %v", milli, got, want)
		}
	}
	step("66000")
	step("86000", "temp:crit", "alert")
	step("79000", "temp:high")
	step("75000")
	step("64000", "temp:ok")
	step("86000", "temp:crit", "alert")
	step("60000", "temp:ok")
}

// A record line's mark reaches the ring with it (the events of a system, their safe text,
// a line that never leaves the unit); an alert or an acknowledgement of a system is marked
// at its source too.
func TestMarksReachTheRing(t *testing.T) {
	ring := events.NewRing(50)
	record := audit.New(filepath.Join(t.TempDir(), "audit.log"), 1<<20)
	m, _ := eventPorts(t, 1)
	wireEvents(ring, record, m)
	record.RecordMarked(audit.AdminChange, "alice", "", "system NET-A defined: rtr, rtr.example, admin", audit.AboutWith(101, "system NET-A defined: rtr"))
	record.RecordMarked(audit.AdminChange, "alice", "", "key k1 removed", audit.UnitOnly)
	record.RecordMarked(audit.AdminChange, "alice", "", "user bob changed: systems NET-A use", audit.Mark{Plain: "user bob changed"})
	record.Record(audit.AdminChange, "alice", "", "terminal on port 1")
	alertFire(ring, record, func(string, ...any) {})(102, "sw", "%LINK-DOWN")
	alertFire(ring, record, func(string, ...any) {})(1, "rtr", "%X")
	m.OnAck(103, "bob", 2)
	got := all(t, ring)
	want := []events.Event{
		{Kind: events.Activity, User: "alice", Text: "system NET-A defined: rtr, rtr.example, admin", System: 101, Safe: "system NET-A defined: rtr"},
		{Kind: events.Activity, User: "alice", Text: "key k1 removed", UnitOnly: true},
		{Kind: events.Activity, User: "alice", Text: "user bob changed: systems NET-A use", Plain: "user bob changed"},
		{Kind: events.Activity, User: "alice", Text: "terminal on port 1"},
		{Kind: events.Alert, Port: 102, Text: "%LINK-DOWN", System: 102},
		{Kind: events.Alert, Port: 1, Text: "%X"},
		{Kind: events.Ack, Port: 103, User: "bob", Count: 2, Text: "acknowledged 2 alerts", System: 103, Safe: "acknowledged 2 alerts"},
	}
	if len(got) != len(want) {
		t.Fatalf("%d events: %+v", len(got), got)
	}
	for i := range want {
		g := got[i]
		g.Seq, g.Time = 0, time.Time{}
		if g != want[i] {
			t.Errorf("event %d: %+v, want %+v", i, g, want[i])
		}
	}
}

func TestColdStart(t *testing.T) {
	root := t.TempDir()
	if coldStart(root, "") {
		t.Error("no uptime")
	}
	os.Mkdir(filepath.Join(root, "proc"), 0o755)
	up := func(s string) { os.WriteFile(filepath.Join(root, "proc/uptime"), []byte(s), 0o644) }
	if up("95.20 12.00\n"); !coldStart(root, "") || coldStart(root, "the log card was released") {
		t.Error("95 s up")
	}
	if up("4000.00 12.00\n"); coldStart(root, "") {
		t.Error("an hour up")
	}
}
