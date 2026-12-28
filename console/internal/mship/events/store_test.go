// SPDX-License-Identifier: GPL-2.0-only

package events

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	unit "con-ng/console/internal/events"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newStore(t *testing.T) (*Store, *clock, string) {
	t.Helper()
	dir := t.TempDir()
	ck := &clock{t: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)}
	s, err := Open(dir, ck.now)
	if err != nil {
		t.Fatal(err)
	}
	return s, ck, dir
}

func reopen(t *testing.T, dir string, ck *clock) *Store {
	t.Helper()
	s, err := Open(dir, ck.now)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func ev(seq uint64, kind string, port int, text string) unit.Event {
	return unit.Event{Seq: seq, Time: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC), Kind: kind, Port: port, Text: text}
}

func begin(t *testing.T, s *Store, dev, run string, first, next uint64) {
	t.Helper()
	if err := s.Begin(dev, unit.First{Run: run, First: first, Next: next}); err != nil {
		t.Fatal(err)
	}
}

func put(t *testing.T, s *Store, dev, run string, e unit.Event) {
	t.Helper()
	if err := s.Put(dev, run, e); err != nil {
		t.Fatal(err)
	}
}

func all(s *Store, devs ...string) []Stored {
	m := map[string]bool{}
	for _, d := range devs {
		m[d] = true
	}
	r, _ := s.Search(Query{Devices: m, Limit: 1000})
	return r
}

func TestDayFiles(t *testing.T) {
	s, ck, dir := newStore(t)
	begin(t, s, "d1", "a1", 1, 1)
	ck.t = time.Date(2026, 12, 8, 23, 59, 59, 0, time.UTC)
	put(t, s, "d1", "a1", ev(1, unit.Activity, 0, "a"))
	ck.t = time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	put(t, s, "d1", "a1", ev(2, unit.Activity, 0, "b"))
	for _, n := range []string{"2026-12-08.jsonl", "2026-12-09.jsonl"} {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(b), "\n") != 1 {
			t.Errorf("%s: %q", n, b)
		}
	}
	r := all(s, "d1")
	if len(r) != 2 || r[0].Text != "b" || r[1].Text != "a" {
		t.Fatalf("newest first: %+v", r)
	}
}

func TestCursorAfterSync(t *testing.T) {
	s, ck, dir := newStore(t)
	begin(t, s, "d1", "a1", 1, 1)
	put(t, s, "d1", "a1", ev(1, unit.Activity, 0, "one"))
	// A crash between the append and the cursor: put the old cursor back.
	old, _ := os.ReadFile(filepath.Join(dir, "cursor.json"))
	put(t, s, "d1", "a1", ev(2, unit.Activity, 0, "two"))
	if err := os.WriteFile(filepath.Join(dir, "cursor.json"), old, 0o600); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, dir, ck)
	if run, next := s.Cursor("d1"); run != "a1" || next != 3 {
		t.Fatalf("cursor %q %d", run, next)
	}
	put(t, s, "d1", "a1", ev(2, unit.Activity, 0, "two"))
	put(t, s, "d1", "a1", ev(3, unit.Activity, 0, "three"))
	if r := all(s, "d1"); len(r) != 3 {
		t.Fatalf("%+v", r)
	}
}

func TestIDsUnique(t *testing.T) {
	s, ck, dir := newStore(t)
	begin(t, s, "d1", "a1", 1, 1)
	begin(t, s, "d2", "a2", 1, 1)
	put(t, s, "d1", "a1", ev(1, unit.Activity, 0, "a"))
	put(t, s, "d2", "a2", ev(1, unit.Activity, 0, "b"))
	s = reopen(t, dir, ck)
	put(t, s, "d1", "a1", ev(2, unit.Activity, 0, "c"))
	if _, err := s.Own("", 0, unit.Activity, "x", "own", false); err != nil {
		t.Fatal(err)
	}
	seen := map[uint64]bool{}
	for _, e := range all(s, "d1", "d2", "") {
		if seen[e.ID] || e.ID == 0 {
			t.Fatalf("id %d repeated or zero", e.ID)
		}
		seen[e.ID] = true
	}
	if len(seen) != 4 {
		t.Fatalf("%d", len(seen))
	}
}

func TestPrune90Days(t *testing.T) {
	s, ck, dir := newStore(t)
	for _, d := range []string{"2026-09-08", "2026-09-09", "2026-12-07"} {
		os.WriteFile(filepath.Join(dir, d+".jsonl"), []byte("{}\n"), 0o600)
	}
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600)
	// 2026-12-08 minus 90 days is 2026-09-09: that day is kept, the one before goes.
	if err := s.Prune(); err != nil {
		t.Fatal(err)
	}
	for d, want := range map[string]bool{"2026-09-08.jsonl": false, "2026-09-09.jsonl": true, "2026-12-07.jsonl": true, "notes.txt": true} {
		_, err := os.Stat(filepath.Join(dir, d))
		if (err == nil) != want {
			t.Errorf("%s present=%v want %v", d, err == nil, want)
		}
	}
	os.WriteFile(filepath.Join(dir, "2026-01-01.jsonl"), []byte("{}\n"), 0o600)
	reopen(t, dir, ck)
	if _, err := os.Stat(filepath.Join(dir, "2026-01-01.jsonl")); err == nil {
		t.Error("Open must prune")
	}
}

func TestDayFileCap(t *testing.T) {
	s, _, _ := newStore(t)
	s.SetDayCap(300)
	begin(t, s, "d1", "a1", 1, 1)
	for i := uint64(1); i <= 10; i++ {
		put(t, s, "d1", "a1", ev(i, unit.Activity, 0, "filling the file up with text"))
	}
	r := all(s, "d1", "")
	var full int
	for _, e := range r {
		if strings.Contains(e.Text, "full") {
			full++
		}
	}
	if full != 1 {
		t.Fatalf("%d full lines in %+v", full, r)
	}
	if len(r) >= 10 {
		t.Fatalf("cap ignored: %d", len(r))
	}
	if _, next := s.Cursor("d1"); next != 11 {
		t.Errorf("cursor still advances: %d", next)
	}
}

func TestOpenAndUnitAck(t *testing.T) {
	s, _, _ := newStore(t)
	begin(t, s, "d1", "aa01", 1, 1)
	put(t, s, "d1", "aa01", ev(1, unit.Alert, 3, "old alert"))
	begin(t, s, "d1", "aa02", 1, 1)
	put(t, s, "d1", "aa02", ev(1, unit.Alert, 3, "a1"))
	put(t, s, "d1", "aa02", ev(2, unit.Alert, 3, "a2"))
	put(t, s, "d1", "aa02", ev(3, unit.Alert, 3, "a3"))
	put(t, s, "d1", "aa02", ev(4, unit.Alert, 4, "other port"))
	if n := len(s.OpenAlerts()); n != 5 {
		t.Fatalf("%d open", n)
	}
	ack := ev(5, unit.Ack, 3, "acknowledged 2 alerts")
	ack.Count = 2
	put(t, s, "d1", "aa02", ack)
	var texts []string
	for _, a := range s.OpenAlerts() {
		texts = append(texts, a.Text)
	}
	got := strings.Join(texts, ",")
	for _, w := range []string{"old alert", "a3", "other port"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q missing from %q", w, got)
		}
	}
	if len(texts) != 3 {
		t.Errorf("open: %q", got)
	}
}

func TestPortReopenedNotOpened(t *testing.T) {
	s, _, _ := newStore(t)
	begin(t, s, "d1", "a", 1, 1)
	put(t, s, "d1", "a", ev(1, unit.Alert, 2, "port reopened"))
	if len(s.OpenAlerts()) != 0 {
		t.Fatal("opened")
	}
	if len(all(s, "d1")) != 1 {
		t.Fatal("must stay in the history")
	}
}

func TestOpenCap(t *testing.T) {
	s, _, dir := newStore(t)
	begin(t, s, "d1", "a", 1, 1)
	for i := uint64(1); i <= 51; i++ {
		put(t, s, "d1", "a", ev(i, unit.Alert, 1, "alert "+string(rune('A'+i%26))+string(rune('a'+i/26))))
	}
	o := s.OpenAlerts()
	if len(o) != 50 || s.Dropped("d1", 1) != 1 {
		t.Fatalf("%d open, dropped %d", len(o), s.Dropped("d1", 1))
	}
	for _, a := range o {
		if a.ID == 1 {
			t.Fatal("oldest must go")
		}
	}
	if s2 := reopen(t, dir, &clock{t: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)}); len(s2.OpenAlerts()) != 50 || s2.Dropped("d1", 1) != 1 {
		t.Fatal("not kept over a restart")
	}
}

// criticalText is the temperature's alert as every unit since the event ring sends it.
const criticalText = "the board's temperature is 86 C, over its critical limit 85 C"

func TestTempClosesItself(t *testing.T) {
	s, _, _ := newStore(t)
	begin(t, s, "d1", "a", 1, 1)
	put(t, s, "d1", "a", ev(1, unit.Alert, 0, criticalText))
	put(t, s, "d1", "a", ev(2, unit.Alert, 5, "port alert"))
	if _, err := s.Own("d1", 0, unit.Alert, "offline", "unit offline", true); err != nil {
		t.Fatal(err)
	}
	t1 := ev(3, unit.Temp, 0, "still critical")
	t1.Level = "crit"
	put(t, s, "d1", "a", t1)
	if len(s.OpenAlerts()) != 3 {
		t.Fatal("crit must not close")
	}
	t2 := ev(4, unit.Temp, 0, "back")
	t2.Level = "high"
	put(t, s, "d1", "a", t2)
	o := s.OpenAlerts()
	if len(o) != 2 {
		t.Fatalf("%+v", o)
	}
	for _, a := range o {
		if a.Text == criticalText {
			t.Fatal("still open")
		}
	}
}

// A temperature event closes the temperature's alerts and nothing else about the unit: not a
// supply's, not a system's, whatever its level; also those kept from before a restart of
// mothership (open.json holds texts, no kinds).
func TestTempLeavesOtherAlerts(t *testing.T) {
	for _, level := range []string{"high", "ok"} {
		s, ck, dir := newStore(t)
		begin(t, s, "d1", "a", 1, 1)
		put(t, s, "d1", "a", ev(1, unit.Alert, 0, "power supply A has failed or has no input power"))
		put(t, s, "d1", "a", ev(2, unit.Alert, 0, criticalText))
		put(t, s, "d1", "a", ev(3, unit.Alert, 0, "the defined systems could not be loaded: see the unit's log"))
		s = reopen(t, dir, ck)
		e := ev(4, unit.Temp, 0, "back")
		e.Level = level
		put(t, s, "d1", "a", e)
		o := s.OpenAlerts()
		if len(o) != 2 || o[0].ID != 3 || o[1].ID != 1 {
			t.Errorf("after %s: %+v", level, o)
		}
	}
}

// The unit's own alerts (port 0) are acknowledged on mothership only: an ack event for port 0,
// which no unit sends, closes none of them.
func TestUnitAckOfPort0(t *testing.T) {
	s, _, _ := newStore(t)
	begin(t, s, "d1", "a", 1, 1)
	put(t, s, "d1", "a", ev(1, unit.Alert, 0, "power supply A has failed or has no input power"))
	e := ev(2, unit.Ack, 0, "acknowledged 1 alerts")
	e.Count = 1
	put(t, s, "d1", "a", e)
	if len(s.OpenAlerts()) != 1 {
		t.Error("closed")
	}
}

// Past 50 on port 0 the oldest repeat goes first: one fault told again and again never pushes
// off an alert of another kind. The temperature's alerts differ in their numbers and are one kind.
func TestOpenCapDropsRepeatsFirst(t *testing.T) {
	s, _, _ := newStore(t)
	begin(t, s, "d1", "a", 1, 1)
	put(t, s, "d1", "a", ev(1, unit.Alert, 0, "the defined systems could not be loaded: see the unit's log"))
	if _, err := s.Own("d1", 0, unit.Alert, "offline", "offline for more than 5 minutes (since 10:00 UTC)", true); err != nil {
		t.Fatal(err)
	}
	n := uint64(2)
	for i := 0; i < 60; i++ {
		put(t, s, "d1", "a", ev(n, unit.Alert, 0, "power supply A has failed or has no input power"))
		put(t, s, "d1", "a", ev(n+1, unit.Alert, 0, "power supply A is good again"))
		put(t, s, "d1", "a", ev(n+2, unit.Alert, 0, fmt.Sprintf("the board's temperature is %d C, over its critical limit 85 C", 86+i)))
		n += 3
	}
	o := s.OpenAlerts()
	if len(o) != 50 || s.Dropped("d1", 0) != 182-50 {
		t.Fatalf("%d open, dropped %d", len(o), s.Dropped("d1", 0))
	}
	if !strings.HasPrefix(o[49].Text, "the defined systems") || !strings.HasPrefix(o[48].Text, "offline") {
		t.Errorf("the oldest left: %q, %q", o[49].Text, o[48].Text)
	}
}

func TestOwnAndCloseKind(t *testing.T) {
	s, _, _ := newStore(t)
	id, err := s.Own("d1", 0, unit.Alert, "offline", "offline", true)
	if err != nil || id == 0 {
		t.Fatal(id, err)
	}
	s.Own("d1", 0, unit.Alert, "refusals", "refusals", true)
	s.Own("", 0, unit.Alert, "cert", "cert", true)
	s.Own("d1", 0, unit.Activity, "offline", "not an alert", false)
	if len(s.OpenAlerts()) != 3 {
		t.Fatal("open")
	}
	if n, err := s.CloseKind("d1", 0, "offline"); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if len(s.OpenAlerts()) != 2 {
		t.Fatal("closed more or less")
	}
}

func TestClose(t *testing.T) {
	s, _, _ := newStore(t)
	begin(t, s, "d1", "a", 1, 1)
	begin(t, s, "d2", "a", 1, 1)
	put(t, s, "d1", "a", ev(1, unit.Alert, 1, "a"))
	put(t, s, "d1", "a", ev(2, unit.Alert, 2, "b"))
	put(t, s, "d2", "a", ev(1, unit.Alert, 1, "c"))
	var ids []uint64
	for _, a := range s.OpenAlerts() {
		ids = append(ids, a.ID)
	}
	n, err := s.Close("d1", 1, ids, "alice")
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if len(s.OpenAlerts()) != 2 {
		t.Fatal("only d1 port 1 may close")
	}
	found := false
	for _, e := range all(s, "d1") {
		if e.Kind == unit.Ack && e.User == "alice" {
			found = true
		}
	}
	if !found {
		t.Error("no ack event")
	}
}

func TestRemoveDevice(t *testing.T) {
	s, ck, dir := newStore(t)
	begin(t, s, "d1", "a", 1, 1)
	begin(t, s, "d2", "a", 1, 1)
	put(t, s, "d1", "a", ev(1, unit.Alert, 1, "a"))
	put(t, s, "d2", "a", ev(1, unit.Alert, 1, "b"))
	if err := s.RemoveDevice("d1"); err != nil {
		t.Fatal(err)
	}
	o := s.OpenAlerts()
	if len(o) != 1 || o[0].Device != "d2" {
		t.Fatalf("%+v", o)
	}
	if run, _ := s.Cursor("d1"); run != "" {
		t.Error("cursor kept")
	}
	if len(all(s, "d1")) != 1 {
		t.Error("lines stay in the files")
	}
	if s = reopen(t, dir, ck); len(s.OpenAlerts()) != 1 {
		t.Error("not kept")
	}
}

func TestBeginGapAndNewRun(t *testing.T) {
	s, _, _ := newStore(t)
	begin(t, s, "d1", "a", 1, 1)
	put(t, s, "d1", "a", ev(1, unit.Activity, 0, "x"))
	put(t, s, "d1", "a", ev(2, unit.Activity, 0, "x"))
	begin(t, s, "d1", "a", 10, 12)
	if _, next := s.Cursor("d1"); next != 10 {
		t.Fatalf("next %d", next)
	}
	found := false
	for _, e := range all(s, "d1") {
		if e.Text == "events 3 to 9 were lost while mothership was away" && e.Kind == unit.Activity {
			found = true
		}
	}
	if !found {
		t.Fatalf("%+v", all(s, "d1"))
	}
	begin(t, s, "d1", "a2", 1, 5)
	if run, next := s.Cursor("d1"); run != "a2" || next != 1 {
		t.Fatalf("%q %d", run, next)
	}
	found = false
	for _, e := range all(s, "d1") {
		if e.Text == "the unit's console service started again" {
			found = true
		}
	}
	if !found {
		t.Fatal("no new-run event")
	}
	// the same run again, nothing lost: no more events
	n := len(all(s, "d1"))
	begin(t, s, "d1", "a2", 1, 5)
	if len(all(s, "d1")) != n {
		t.Fatal("event without cause")
	}
}

func TestPutSkipsOld(t *testing.T) {
	s, _, _ := newStore(t)
	begin(t, s, "d1", "a", 1, 1)
	put(t, s, "d1", "a", ev(1, unit.Activity, 0, "a"))
	put(t, s, "d1", "a", ev(2, unit.Activity, 0, "b"))
	put(t, s, "d1", "a", ev(1, unit.Activity, 0, "a"))
	put(t, s, "d1", "a", ev(2, unit.Activity, 0, "b"))
	if len(all(s, "d1")) != 2 {
		t.Fatal("duplicates stored")
	}
}

func TestSearchFilters(t *testing.T) {
	s, ck, _ := newStore(t)
	begin(t, s, "d1", "a", 1, 1)
	begin(t, s, "d2", "a", 1, 1)
	put(t, s, "d1", "a", ev(1, unit.Activity, 0, "Login by bob"))
	put(t, s, "d2", "a", ev(1, unit.Activity, 0, "login by carol"))
	ck.add(48 * time.Hour)
	e := ev(2, unit.Alert, 4, "pattern ERROR seen")
	e.Time = ck.now()
	put(t, s, "d1", "a", e)
	for i := uint64(3); i < 8; i++ {
		x := ev(i, unit.Activity, 1, "filler")
		x.Time = ck.now()
		put(t, s, "d1", "a", x)
	}
	q := func(q Query) []Stored { r, _ := s.Search(q); return r }
	d1 := map[string]bool{"d1": true}
	if r := q(Query{Devices: d1, Text: "LOGIN"}); len(r) != 1 || r[0].Device != "d1" {
		t.Errorf("text: %+v", r)
	}
	if r := q(Query{Devices: map[string]bool{"d1": true, "d2": true}, Text: "login"}); len(r) != 2 {
		t.Errorf("two devices: %+v", r)
	}
	if r := q(Query{Devices: d1, Kind: unit.Alert}); len(r) != 1 {
		t.Errorf("kind: %+v", r)
	}
	if r := q(Query{Devices: d1, From: ck.now().Add(-time.Hour)}); len(r) != 6 {
		t.Errorf("from: %d", len(r))
	}
	if r := q(Query{Devices: d1, To: ck.now().Add(-47 * time.Hour)}); len(r) != 1 {
		t.Errorf("to: %d", len(r))
	}
	if r := q(Query{}); len(r) != 0 {
		t.Errorf("no devices means nothing: %d", len(r))
	}
	r, more := s.Search(Query{Devices: d1, Limit: 3})
	if len(r) != 3 || !more {
		t.Fatalf("limit: %d %v", len(r), more)
	}
	r2, more := s.Search(Query{Devices: d1, Limit: 3, Before: r[2].ID})
	if len(r2) != 3 || !more || r2[0].ID >= r[2].ID {
		t.Fatalf("before: %+v %v", r2, more)
	}
}

func TestSearchSkipsBadLines(t *testing.T) {
	s, _, dir := newStore(t)
	begin(t, s, "d1", "a", 1, 1)
	put(t, s, "d1", "a", ev(1, unit.Activity, 0, "good"))
	f, _ := os.OpenFile(filepath.Join(dir, "2026-12-08.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("{not json\n")
	f.Close()
	if r := all(s, "d1"); len(r) != 1 {
		t.Fatalf("%+v", r)
	}
}

func TestSearchLongFile(t *testing.T) {
	s, _, _ := newStore(t)
	begin(t, s, "d1", "a", 1, 1)
	for i := uint64(1); i <= 80; i++ {
		put(t, s, "d1", "a", ev(i, unit.Activity, 0, strings.Repeat("x", 2000)))
	}
	r, more := s.Search(Query{Devices: map[string]bool{"d1": true}, Limit: 30})
	if len(r) != 30 || !more || r[0].Seq != 80 || r[29].Seq != 51 {
		t.Fatalf("%d %v %d %d", len(r), more, r[0].Seq, r[99].Seq)
	}
}

func TestConcurrent(t *testing.T) {
	s, _, _ := newStore(t)
	var wg sync.WaitGroup
	for d := 0; d < 4; d++ {
		dev := string(rune('a' + d))
		begin(t, s, dev, "a", 1, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := uint64(1); i <= 30; i++ {
				s.Put(dev, "a", ev(i, unit.Alert, 1, "x"))
				s.OpenAlerts()
				s.Search(Query{Devices: map[string]bool{dev: true}, Limit: 5})
			}
		}()
	}
	wg.Wait()
	if len(all(s, "a", "b", "c", "d")) != 120 {
		t.Fatal("lost")
	}
}

func TestPutRejectsBadPort(t *testing.T) {
	s, _, _ := newStore(t)
	begin(t, s, "d1", "a1", 1, 1)
	for i, p := range []int{-1, 257, 1 << 20} {
		if err := s.Put("d1", "a1", ev(uint64(i+1), unit.Alert, p, "x")); err == nil {
			t.Errorf("port %d was stored", p)
		}
	}
	if n := len(s.OpenAlerts()); n != 0 {
		t.Errorf("%d alerts opened", n)
	}
	put(t, s, "d1", "a1", ev(1, unit.Alert, 256, "x"))
	put(t, s, "d1", "a1", ev(2, unit.Alert, 0, "x"))
}

func TestPutRejectsUnknownKind(t *testing.T) {
	s, _, _ := newStore(t)
	begin(t, s, "d1", "a1", 1, 1)
	if err := s.Put("d1", "a1", ev(1, "bogus", 1, "x")); err == nil {
		t.Error("an unknown kind was stored")
	}
	e := ev(1, unit.Temp, 0, "x")
	e.Level = "weird"
	if err := s.Put("d1", "a1", e); err == nil {
		t.Error("an unknown level was stored")
	}
	e = ev(1, unit.Activity, 0, "x")
	e.Count = 100001
	if err := s.Put("d1", "a1", e); err == nil {
		t.Error("a count of 100001 was stored")
	}
	e.Count = -1
	if err := s.Put("d1", "a1", e); err == nil {
		t.Error("a negative count was stored")
	}
	if n := len(all(s, "d1")); n != 0 {
		t.Errorf("%d events stored", n)
	}
}

func TestPutCleansText(t *testing.T) {
	s, _, _ := newStore(t)
	begin(t, s, "d1", "a1", 1, 1)
	e := ev(1, unit.Activity, 1, "a\x00b\nc"+strings.Repeat("é", 400))
	e.User = strings.Repeat("u", 100) + "\n"
	e.From = "x\ty" + strings.Repeat("f", 100)
	put(t, s, "d1", "a1", e)
	got := all(s, "d1")[0]
	if len(got.Text) > 300 || !strings.HasPrefix(got.Text, "a b c") || !strings.HasSuffix(got.Text, "...") {
		t.Errorf("text %q", got.Text)
	}
	if len(got.User) != 64 || len(got.From) > 64 || strings.ContainsAny(got.From, "\t\n") {
		t.Errorf("user %q from %q", got.User, got.From)
	}
}

func TestBeginRejectsBadRun(t *testing.T) {
	s, _, _ := newStore(t)
	for _, run := range []string{"", "ZZ", "abc def", strings.Repeat("a", 33), "ABCD"} {
		if err := s.Begin("d1", unit.First{Run: run, First: 1, Next: 1}); err == nil {
			t.Errorf("run %q accepted", run)
		}
	}
	if _, next := s.Cursor("d1"); next != 1 {
		t.Error("cursor moved")
	}
	begin(t, s, "d1", "0123abcdef", 1, 1)
}

func TestTornLineDoesNotSwallowNext(t *testing.T) {
	s, ck, dir := newStore(t)
	begin(t, s, "d1", "a1", 1, 1)
	put(t, s, "d1", "a1", ev(1, unit.Activity, 0, "one"))
	// a crash left half a line at the end of today's file
	f, err := os.OpenFile(filepath.Join(dir, "2026-12-08.jsonl"), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"seq":2,"time":"2026-12-08T09:00:00Z","ki`)
	f.Close()
	s = reopen(t, dir, ck)
	put(t, s, "d1", "a1", ev(2, unit.Activity, 0, "two"))
	put(t, s, "d1", "a1", ev(3, unit.Activity, 0, "three"))
	var texts []string
	for _, e := range all(s, "d1") {
		texts = append(texts, e.Text)
	}
	if got := strings.Join(texts, ","); got != "three,two,one" {
		t.Errorf("history %q, want three,two,one", got)
	}
}

// shortFile writes only half of a line, then fails, as a full disk does.
type shortFile struct {
	*os.File
	fail *bool
}

func (f shortFile) Write(b []byte) (int, error) {
	if *f.fail {
		n, _ := f.File.Write(b[:len(b)/2])
		return n, syscall.ENOSPC
	}
	return f.File.Write(b)
}

func TestFailedWriteTruncates(t *testing.T) {
	s, _, dir := newStore(t)
	begin(t, s, "d1", "a1", 1, 1)
	put(t, s, "d1", "a1", ev(1, unit.Activity, 0, "one"))
	fail := true
	s.openDay = func(p string) (dayFile, error) {
		f, err := openDayFile(p)
		if err != nil {
			return nil, err
		}
		return shortFile{f.(*os.File), &fail}, nil
	}
	if err := s.Put("d1", "a1", ev(2, unit.Activity, 0, "two")); err == nil {
		t.Fatal("the failed write was not reported")
	}
	b, _ := os.ReadFile(filepath.Join(dir, "2026-12-08.jsonl"))
	if len(b) == 0 || b[len(b)-1] != '\n' {
		t.Fatalf("a fragment is left: %q", b)
	}
	fail = false
	put(t, s, "d1", "a1", ev(2, unit.Activity, 0, "two"))
	if n := len(all(s, "d1")); n != 2 {
		t.Errorf("%d events, want 2", n)
	}
}

func TestCursorSaveFailureDoesNotStoreTwice(t *testing.T) {
	s, _, dir := newStore(t)
	begin(t, s, "d1", "a1", 1, 1)
	// open.json is a directory: saving fails after the line is written
	os.Remove(filepath.Join(dir, "open.json"))
	if err := os.Mkdir(filepath.Join(dir, "open.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Put("d1", "a1", ev(1, unit.Activity, 0, "one")); err == nil {
		t.Fatal("the failed save was not reported")
	}
	s.Put("d1", "a1", ev(1, unit.Activity, 0, "one")) // the retry
	if n := len(all(s, "d1")); n != 1 {
		t.Errorf("%d events, want 1", n)
	}
}

func TestSearchUsesStoreTime(t *testing.T) {
	s, ck, _ := newStore(t)
	begin(t, s, "d1", "a1", 1, 1)
	e := ev(1, unit.Activity, 0, "from a clock gone wrong")
	e.Time = time.Date(1970, 1, 1, 0, 4, 0, 0, time.UTC)
	put(t, s, "d1", "a1", e)
	m := map[string]bool{"d1": true}
	day := ck.now()
	if r, _ := s.Search(Query{Devices: m, From: day.Add(-time.Hour), To: day.Add(time.Hour)}); len(r) != 1 {
		t.Errorf("%d found by the store's time, want 1", len(r))
	}
	if r, _ := s.Search(Query{Devices: m, From: e.Time.Add(-time.Hour), To: e.Time.Add(time.Hour)}); len(r) != 0 {
		t.Errorf("%d found by the unit's time, want 0", len(r))
	}
}

// One unit's events may take only so much of a day's file: past that they are dropped with
// one line saying so, and the other units' events and mothership's own are still kept.
func TestUnitDayCap(t *testing.T) {
	s, ck, dir := newStore(t)
	s.SetUnitCap(400)
	begin(t, s, "d1", "a1", 1, 1)
	begin(t, s, "d2", "b1", 1, 1)
	for i := uint64(1); i <= 10; i++ {
		put(t, s, "d1", "a1", ev(i, unit.Activity, 0, "filling the file up with text"))
	}
	count := func(s *Store, dev string) (kept, full int) {
		for _, e := range all(s, dev) {
			if strings.Contains(e.Text, "full") {
				full++
			} else {
				kept++
			}
		}
		return
	}
	kept, full := count(s, "d1")
	if full != 1 || kept == 0 || kept >= 10 {
		t.Fatalf("d1: %d kept, %d full lines", kept, full)
	}
	if _, next := s.Cursor("d1"); next != 11 {
		t.Errorf("the cursor of a unit at its cap must still advance: %d", next)
	}
	put(t, s, "d2", "b1", ev(1, unit.Activity, 0, "the quiet unit"))
	if k, f := count(s, "d2"); k != 1 || f != 0 {
		t.Errorf("d2: %d kept, %d full lines", k, f)
	}
	if _, err := s.Own("d1", 0, unit.Alert, "offline", "the unit is offline", true); err != nil {
		t.Fatal(err)
	}
	if k, _ := count(s, "d1"); k != kept+1 {
		t.Errorf("mothership's own event about a unit at its cap was not kept: %d, was %d", k, kept)
	}

	// mothership's notes in the unit's stream (its service started again) are kept too
	begin(t, s, "d1", "a2", 1, 1)
	if k, _ := count(s, "d1"); k != kept+2 {
		t.Errorf("the note of a new run of a unit at its cap was not kept: %d, was %d", k, kept+1)
	}
	kept++ // (the restart below counts from here)

	// after a restart the unit is still at its cap, and no second line says so
	s = reopen(t, dir, ck)
	s.SetUnitCap(400)
	put(t, s, "d1", "a2", ev(1, unit.Activity, 0, "after the restart"))
	if k, f := count(s, "d1"); k != kept+1 || f != 1 {
		t.Errorf("after a restart: %d kept (was %d), %d full lines", k, kept+1, f)
	}

	// the next day the unit's events are kept again
	ck.add(24 * time.Hour)
	put(t, s, "d1", "a2", ev(2, unit.Activity, 0, "the next day"))
	if k, _ := count(s, "d1"); k != kept+2 {
		t.Errorf("the next day: %d kept, want %d", k, kept+2)
	}
}
