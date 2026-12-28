// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	unit "con-ng/console/internal/events"
	"con-ng/console/internal/mship/bookmarks"
	mevents "con-ng/console/internal/mship/events"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/portops"
)

// eventStore gives the web UI an event store in the test's directory, on the fixture's
// clock.
func (f *fixture) eventStore() *mevents.Store {
	f.t.Helper()
	// The store's time is the fixture's, except for events a test dates itself: unitEvent
	// then makes the store's time the event's, as the history is by the store's time.
	at := new(time.Time)
	st, err := mevents.Open(filepath.Join(f.t.TempDir(), "events"), func() time.Time {
		if !at.IsZero() {
			return *at
		}
		return f.clk.Now()
	})
	if err != nil {
		f.t.Fatal(err)
	}
	storeTime.Store(st, at)
	f.srv.Events = st
	return st
}

// storeTime maps an event store of a test to the time it is to take (see eventStore).
var storeTime sync.Map

// unitEvent stores an event of a unit's run as its stream would bring it (the run begun
// first when it is not the stored one), and returns its id.
func unitEvent(t *testing.T, st *mevents.Store, device, run string, e unit.Event) uint64 {
	t.Helper()
	if r, _ := st.Cursor(device); r != run {
		if err := st.Begin(device, unit.First{Run: run, First: e.Seq, Next: e.Seq}); err != nil {
			t.Fatal(err)
		}
	}
	if at, ok := storeTime.Load(st); ok {
		if e.Time.IsZero() {
			*at.(*time.Time) = time.Time{}
		} else {
			*at.(*time.Time) = e.Time
		}
	}
	if e.Time.IsZero() {
		e.Time = time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	}
	if err := st.Put(device, run, e); err != nil {
		t.Fatal(err)
	}
	var id uint64
	found, _ := st.Search(mevents.Query{Devices: map[string]bool{device: true}, Limit: 1})
	if len(found) == 1 {
		id = found[0].ID
	}
	return id
}

// unitAlert is a unit's alert on a port.
func unitAlert(t *testing.T, st *mevents.Store, device, run string, seq uint64, port int, text string) uint64 {
	t.Helper()
	return unitEvent(t, st, device, run, unit.Event{Seq: seq, Kind: unit.Alert, Port: port, Text: text})
}

// openIDs are the ids of a port's open alerts, oldest first.
func openIDs(st *mevents.Store, device string, port int) []uint64 {
	var out []uint64
	for _, a := range st.OpenAlerts() {
		if a.Device == device && a.Port == port {
			out = append([]uint64{a.ID}, out...)
		}
	}
	return out
}

func idsText(ids []uint64) string {
	var parts []string
	for _, id := range ids {
		parts = append(parts, strconv.FormatUint(id, 10))
	}
	return strings.Join(parts, " ")
}

func ackForm(device string, port int, ids []uint64) url.Values {
	return url.Values{"device": {device}, "port": {strconv.Itoa(port)}, "ids": {idsText(ids)}}
}

// summaryOf is GET /api/alerts/summary (with after when not 0).
func summaryOf(t *testing.T, b *browser, after uint64) alertSummary {
	t.Helper()
	path := "/api/alerts/summary"
	if after > 0 {
		path += "?after=" + strconv.FormatUint(after, 10)
	}
	w := b.get(path)
	wantStatus(t, w, http.StatusOK)
	var s alertSummary
	if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAlertsPageGroupsPerPort(t *testing.T) {
	f := newFixture(t)
	st := f.eventStore()
	p := managedUnit(f, "manage")
	alice := f.person("alice", p.admins)
	unitAlert(t, st, p.id, "a1", 1, 1, "kernel panic")
	unitAlert(t, st, p.id, "a1", 2, 1, "disk <full>")
	unitAlert(t, st, p.id, "a1", 3, 2, "link down")

	w := alice.get("/alerts")
	wantStatus(t, w, http.StatusOK)
	body := w.Body.String()
	wantIn(t, body, "unit-1 – port 1 (1)", "unit-1 – port 2 (2)", "kernel panic", "disk &lt;full&gt;", "link down",
		"2 alerts", "1 alert", `action="/alerts/ack"`, "Acknowledge", `href="/d/`+p.id+`/events"`,
		"Notify me in this browser")
	wantNotIn(t, body, "disk <full>")
	// Newest first: port 2's alert is the newest, so its port comes first; within port 1,
	// the disk alert before the panic.
	if i, j := strings.Index(body, "unit-1 – port 2 (2)"), strings.Index(body, "unit-1 – port 1 (1)"); i > j {
		t.Fatal("port 2 (the newest alert) is not first")
	}
	if i, j := strings.Index(body, "disk &lt;full&gt;"), strings.Index(body, "kernel panic"); i > j {
		t.Fatal("the newer alert of port 1 is not first")
	}
	// The top bar counts them, red.
	wantIn(t, body, `id="alertsbtn"`, `class="count">3<`)
}

func TestAlertsRights(t *testing.T) {
	f := newFixture(t)
	st := f.eventStore()
	a := managedUnit(f, "manage")
	b := f.portsUnit("unit-b", "manage", "control", "port", "manage")
	vera := f.person("vera", a.viewers)
	oscar := f.person("oscar", a.operators)
	root, _ := f.admin("root1")
	unitAlert(t, st, a.id, "aaa", 1, 1, "alert of a")
	unitAlert(t, st, b.id, "bbb", 1, 1, "alert of b")
	if _, err := st.Own("", 0, unit.Alert, "refusals", "link refusals running high", true); err != nil {
		t.Fatal(err)
	}

	page := vera.get("/alerts").Body.String()
	wantIn(t, page, "alert of a", `class="count">1<`)
	wantNotIn(t, page, "alert of b", "link refusals running high", `value="Acknowledge"`, ">Acknowledge<")
	if s := summaryOf(t, vera, 0); s.Count != 1 || s.Newest == nil || s.Newest.Text != "alert of a" {
		t.Fatalf("vera's summary %+v", s)
	}
	all := root.get("/alerts").Body.String()
	wantIn(t, all, "alert of a", "alert of b", "link refusals running high", "mothership", `class="count">3<`)
	if s := summaryOf(t, root, 0); s.Count != 3 {
		t.Fatalf("root's summary %+v", s)
	}

	// Acknowledging needs manage on the port: refused with the reason, nothing closed.
	for _, who := range []*browser{vera, oscar} {
		w := who.post("/alerts/ack", ackForm(a.id, 1, openIDs(st, a.id, 1)))
		wantStatus(t, w, http.StatusForbidden)
		wantIn(t, w.Body.String(), "administrators of the device's branch")
	}
	// Another branch's device is not there for vera; mothership's own are Root's admins'.
	wantStatus(t, vera.post("/alerts/ack", ackForm(b.id, 1, openIDs(st, b.id, 1))), http.StatusNotFound)
	w := vera.post("/alerts/ack", ackForm("", 0, openIDs(st, "", 0)))
	wantStatus(t, w, http.StatusForbidden)
	wantIn(t, w.Body.String(), "administrators of Root")
	if n := len(st.OpenAlerts()); n != 3 {
		t.Fatalf("%d open after refusals", n)
	}
	if len(a.units.sent()) != 0 {
		t.Fatalf("sent %+v", a.units.sent())
	}
	// Not from mothership's own pages.
	wantStatus(t, root.do("POST", "/alerts/ack", "https://elsewhere.example", ackForm("", 0, openIDs(st, "", 0))), http.StatusForbidden)
	// Root's admin acknowledges mothership's own.
	wantRedirect(t, root.post("/alerts/ack", ackForm("", 0, openIDs(st, "", 0))), "/alerts")
	if len(openIDs(st, "", 0)) != 0 {
		t.Fatal("mothership's own alert still open")
	}
}

func TestAckOnlineSendsSeen(t *testing.T) {
	f := newFixture(t)
	l := f.logs()
	st := f.eventStore()
	p := managedUnit(f, "manage")
	alice := f.person("alice", p.admins)
	// Two alerts of an older run, then the unit's service started again: one of this run.
	unitAlert(t, st, p.id, "a1", 1, 1, "old one")
	unitAlert(t, st, p.id, "a1", 2, 1, "old two")
	cur := unitAlert(t, st, p.id, "a2", 1, 1, "this run")
	shown := openIDs(st, p.id, 1)
	if len(shown) != 3 {
		t.Fatalf("open %v", shown)
	}
	// One more comes after the page was drawn: it is not acknowledged.
	later := unitAlert(t, st, p.id, "a2", 2, 1, "came later")

	wantRedirect(t, alice.post("/alerts/ack", ackForm(p.id, 1, shown)), "/alerts")
	sent := p.units.sent()
	if len(sent) != 1 || sent[0].Op != "ack" || sent[0].Seen != 1 || sent[0].Port != 1 || sent[0].User != "alice" || sent[0].Level != "manage" {
		t.Fatalf("sent %+v", sent)
	}
	// The older run's are closed here; this run's waits for the unit's ack event.
	if got := openIDs(st, p.id, 1); len(got) != 2 || got[0] != cur || got[1] != later {
		t.Fatalf("open %v, want [%d %d]", got, cur, later)
	}
	unitEvent(t, st, p.id, "a2", unit.Event{Seq: 3, Kind: unit.Ack, Port: 1, Count: 1, User: "alice via mothership"})
	if got := openIDs(st, p.id, 1); len(got) != 1 || got[0] != later {
		t.Fatalf("open %v, want [%d]", got, later)
	}
	wantIn(t, alice.get("/alerts").Body.String(), "The alerts were acknowledged")
	if !l.has("alice acknowledged 3 alerts of unit-1 port 1") {
		t.Fatal("no log line")
	}

	// Nothing of the unit's current run: no request.
	unitAlert(t, st, p.id, "a1", 3, 2, "port 2, old run")
	unitEvent(t, st, p.id, "a2", unit.Event{Seq: 4, Kind: unit.Activity, Text: "x"}) // the run is r2 again
	wantRedirect(t, alice.post("/alerts/ack", ackForm(p.id, 2, openIDs(st, p.id, 2))), "/alerts")
	if len(p.units.sent()) != 1 {
		t.Fatalf("sent %+v", p.units.sent())
	}
	if len(openIDs(st, p.id, 2)) != 0 {
		t.Fatal("port 2's alert still open")
	}

	// The unit refuses: closed here all the same, and the page says the unit was not told.
	unitAlert(t, st, p.id, "a2", 5, 2, "refused one")
	p.units.mu.Lock()
	p.units.manage = func(req link.Msg) link.Msg { return link.Msg{Error: "not now"} }
	p.units.mu.Unlock()
	wantRedirect(t, alice.post("/alerts/ack", ackForm(p.id, 2, openIDs(st, p.id, 2))), "/alerts")
	if len(openIDs(st, p.id, 2)) != 0 {
		t.Fatal("port 2's alert still open after the unit refused")
	}
	wantIn(t, alice.get("/alerts").Body.String(), "the unit could not be told", "not now")
}

func TestAckOfflineClosesHere(t *testing.T) {
	f := newFixture(t)
	st := f.eventStore()
	p := managedUnit(f, "manage")
	alice := f.person("alice", p.admins)
	unitAlert(t, st, p.id, "a1", 1, 1, "kernel panic")
	f.reg.SetOffline(p.id, 1, f.clk.Now())

	page := alice.get("/alerts").Body.String()
	wantIn(t, page, "kernel panic", ">Acknowledge<")
	wantRedirect(t, alice.post("/alerts/ack", ackForm(p.id, 1, openIDs(st, p.id, 1))), "/alerts")
	if len(openIDs(st, p.id, 1)) != 0 {
		t.Fatal("still open")
	}
	if len(p.units.sent()) != 0 {
		t.Fatalf("sent %+v", p.units.sent())
	}
	wantIn(t, alice.get("/alerts").Body.String(), html.EscapeString("The unit's own mark stays until its alerts are acknowledged there."))
	// The history says who did it.
	found, _ := st.Search(mevents.Query{Devices: map[string]bool{p.id: true}, Kind: unit.Ack})
	if len(found) != 1 || found[0].User != "alice" || found[0].Count != 1 {
		t.Fatalf("history %+v", found)
	}
}

func TestPortZeroAckAdmins(t *testing.T) {
	f := newFixture(t)
	st := f.eventStore()
	// A unit whose policy lets mothership only watch: port 0 is mothership's to acknowledge.
	p := f.portsUnit("unit-w", "watch", "control", "port", "manage")
	alice := f.person("alice", p.admins)
	oscar := f.person("oscar", p.operators)
	unitAlert(t, st, p.id, "a1", 1, 0, "the unit is over its critical temperature")
	if _, err := st.Own(p.id, 0, unit.Alert, "offline", "the unit has been offline 5 minutes", true); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Own("", 0, unit.Alert, "cert", "mothership's web certificate ends soon", true); err != nil {
		t.Fatal(err)
	}
	ids := openIDs(st, p.id, 0)
	if len(ids) != 2 {
		t.Fatalf("open %v", ids)
	}
	wantIn(t, alice.get("/alerts").Body.String(), "unit-w – the unit (0)", ">Acknowledge<")
	w := oscar.post("/alerts/ack", ackForm(p.id, 0, ids))
	wantStatus(t, w, http.StatusForbidden)
	wantIn(t, w.Body.String(), "administrators of the device's branch")
	// Not Root's admin: mothership's own alert is not theirs.
	wantStatus(t, alice.post("/alerts/ack", ackForm("", 0, openIDs(st, "", 0))), http.StatusForbidden)

	wantRedirect(t, alice.post("/alerts/ack", ackForm(p.id, 0, ids)), "/alerts")
	if len(openIDs(st, p.id, 0)) != 0 {
		t.Fatal("port 0 still open")
	}
	if len(p.units.sent()) != 0 {
		t.Fatalf("port 0 went to the unit: %+v", p.units.sent())
	}
	// A defined system's too: the unit keeps no mark for one, so it is asked nothing.
	unitAlert(t, st, p.id, "a1", 3, 101, "%LINK-DOWN")
	ids = openIDs(st, p.id, 101)
	if len(ids) != 1 {
		t.Fatalf("open %v", ids)
	}
	wantIn(t, alice.get("/alerts").Body.String(), "NET-A")
	wantStatus(t, oscar.post("/alerts/ack", ackForm(p.id, 101, ids)), http.StatusForbidden)
	wantRedirect(t, alice.post("/alerts/ack", ackForm(p.id, 101, ids)), "/alerts")
	if len(openIDs(st, p.id, 101)) != 0 || len(p.units.sent()) != 0 {
		t.Fatalf("open %v, sent %+v", openIDs(st, p.id, 101), p.units.sent())
	}
	wantStatus(t, alice.post("/alerts/ack", ackForm(p.id, 117, ids)), http.StatusBadRequest)
	// Port 1 of the watch-only unit is not theirs to acknowledge.
	unitAlert(t, st, p.id, "a1", 4, 1, "port 1")
	w = alice.post("/alerts/ack", ackForm(p.id, 1, openIDs(st, p.id, 1)))
	wantStatus(t, w, http.StatusForbidden)
	wantIn(t, w.Body.String(), "watch only")
}

func TestSummary(t *testing.T) {
	f := newFixture(t)
	st := f.eventStore()
	p := managedUnit(f, "manage")
	alice := f.person("alice", p.admins)
	if s := summaryOf(t, alice, 0); s.Count != 0 || s.Newest != nil || s.More != 0 {
		t.Fatalf("empty %+v", s)
	}
	w := alice.get("/api/alerts/summary")
	wantIn(t, w.Body.String(), `"newest":null`)

	first := unitAlert(t, st, p.id, "a1", 1, 1, "one")
	unitAlert(t, st, p.id, "a1", 2, 2, "two")
	last := unitAlert(t, st, p.id, "a1", 3, 2, "three <b>")
	s := summaryOf(t, alice, 0)
	if s.Count != 3 || s.Newest == nil || s.Newest.ID != last || s.Newest.Device != p.id || s.Newest.Port != 2 ||
		s.Newest.Label != "unit-1 – port 2 (2)" || s.Newest.Text != "three <b>" || s.More != 2 {
		t.Fatalf("summary %+v", s)
	}
	// Since the one notified last.
	if s := summaryOf(t, alice, first); s.More != 1 {
		t.Fatalf("after %d: %+v", first, s)
	}
	if s := summaryOf(t, alice, last); s.More != 0 {
		t.Fatalf("after %d: %+v", last, s)
	}
	// Escaped as JSON escapes for HTML.
	wantIn(t, alice.get("/api/alerts/summary").Body.String(), `three \u003cb\u003e`)
	// Without a login: 401.
	wantStatus(t, f.browser("203.0.113.9").get("/api/alerts/summary"), http.StatusUnauthorized)
}

// putHistory stores n activity events of a device's run from seq 1, ten minutes apart from
// start, with the text "event N".
func putHistory(t *testing.T, st *mevents.Store, device string, n int, start time.Time) {
	t.Helper()
	for i := 1; i <= n; i++ {
		unitEvent(t, st, device, "a1", unit.Event{Seq: uint64(i), Time: start.Add(time.Duration(i) * 10 * time.Minute),
			Kind: unit.Activity, User: "bob", Text: fmt.Sprintf("event %d", i)})
	}
}

func TestEventsHistoryRights(t *testing.T) {
	f := newFixture(t)
	st := f.eventStore()
	a := managedUnit(f, "manage")
	b := f.portsUnit("unit-b", "manage", "control", "port", "manage")
	vera := f.person("vera", a.viewers)
	unitAlert(t, st, a.id, "aaa", 1, 1, "alert of a")
	unitAlert(t, st, b.id, "bbb", 1, 1, "alert of b")

	w := vera.get("/d/" + a.id + "/events")
	wantStatus(t, w, http.StatusOK)
	wantIn(t, w.Body.String(), "alert of a", "unit-1 – port 1 (1)", "alert")
	wantNotIn(t, w.Body.String(), "alert of b")
	wantStatus(t, vera.get("/d/"+b.id+"/events"), http.StatusNotFound)
	wantStatus(t, vera.get("/d/nosuch/events"), http.StatusNotFound)
	// The device's page links to its events.
	wantIn(t, vera.get("/d/"+a.id).Body.String(), `href="/d/`+a.id+`/events"`)

	// A removed device's lines are shown to nobody.
	root, _ := f.admin("root1")
	if err := f.reg.RemoveDevice("test", b.id); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, root.get("/d/"+b.id+"/events"), http.StatusNotFound)
	wantNotIn(t, root.get("/alerts").Body.String(), "alert of b")
}

func TestHistoryUsesStoreTime(t *testing.T) {
	f := newFixture(t)
	st := f.eventStore()
	p := managedUnit(f, "manage")
	alice := f.person("alice", p.admins)
	// A unit whose clock is wrong: its events are dated 1970, and are shown by mothership's time.
	if err := st.Begin(p.id, unit.First{Run: "a1", First: 1, Next: 1}); err != nil {
		t.Fatal(err)
	}
	for i, text := range []string{"clock zero", "clock fine"} {
		tm := time.Date(1970, 1, 1, 0, 4, 0, 0, time.UTC)
		if i == 1 {
			tm = f.clk.Now().Add(-time.Minute)
		}
		if err := st.Put(p.id, "a1", unit.Event{Seq: uint64(i + 1), Time: tm, Kind: unit.Activity, Text: text}); err != nil {
			t.Fatal(err)
		}
	}
	body := alice.get("/d/" + p.id + "/events").Body.String()
	wantIn(t, body, "clock zero", "(unit 1970-01-01 00:04)", "clock fine")
	if n := strings.Count(body, "(unit "); n != 1 {
		t.Errorf("%d unit times shown, want only the wrong one", n)
	}
	day := f.clk.Now().UTC().Format("2006-01-02")
	body = alice.get("/d/" + p.id + "/events?from=" + day + "&to=" + day).Body.String()
	wantIn(t, body, "clock zero", "clock fine")
}

func TestEventsHistoryFilters(t *testing.T) {
	f := newFixture(t)
	st := f.eventStore()
	p := managedUnit(f, "manage")
	alice := f.person("alice", p.admins)
	start := time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC) // events 1 to 143 on the 26th, the rest on the 27th
	putHistory(t, st, p.id, 230, start)
	unitEvent(t, st, p.id, "a1", unit.Event{Seq: 231, Time: f.clk.Now().Add(-100 * 24 * time.Hour), Kind: unit.Activity,
		Text: "from long ago"})
	base := "/d/" + p.id + "/events"

	// 100 a page, newest first, with a link to the older ones.
	w := alice.get(base)
	wantStatus(t, w, http.StatusOK)
	body := w.Body.String()
	wantIn(t, body, "event 230", "event 131", "bob", "activity")
	wantNotIn(t, body, "event 130<", "from long ago")
	older := olderLink(t, body)
	body = alice.get(older).Body.String()
	wantIn(t, body, "event 130", "event 31")
	wantNotIn(t, body, "event 230<", "event 30<")
	body = alice.get(olderLink(t, body)).Body.String()
	wantIn(t, body, "event 30", "event 1<")
	if strings.Contains(body, "Older") {
		t.Fatal("an older link on the last page")
	}

	// Text, kind and dates.
	body = alice.get(base + "?q=EVENT+22").Body.String()
	wantIn(t, body, "event 22<", "event 220", "event 229")
	wantNotIn(t, body, "event 21<", "event 230")
	unitAlert(t, st, p.id, "a1", 232, 1, "kernel panic")
	body = alice.get(base + "?kind=alert").Body.String()
	wantIn(t, body, "kernel panic")
	wantNotIn(t, body, "event 1")
	body = alice.get(base + "?from=2026-11-26&to=2026-11-26").Body.String()
	wantIn(t, body, "event 143<", "event 44<")
	wantNotIn(t, body, "event 144<", "event 43<", "kernel panic")
	// The range is held to the last 90 days.
	body = alice.get(base + "?from=2000-01-01&q=long+ago").Body.String()
	wantNotIn(t, body, "from long ago<")
	wantIn(t, body, "90 days")
	// The older link keeps the filters.
	body = alice.get(base + "?q=event").Body.String()
	if o := olderLink(t, body); !strings.Contains(o, "q=event") {
		t.Fatalf("older link %q drops the filter", o)
	}

	// What cannot be read is said.
	for _, q := range []string{"?from=12/01/2026", "?to=2026-13-01", "?kind=nonsense", "?before=x"} {
		w := alice.get(base + q)
		wantStatus(t, w, http.StatusBadRequest)
	}
	wantIn(t, alice.get(base+"?from=2026-12-05&to=2026-12-01").Body.String(), "ends before it begins")
}

// olderLink is the page's link to older events.
func olderLink(t *testing.T, body string) string {
	t.Helper()
	i := strings.Index(body, `class="older" href="`)
	if i < 0 {
		t.Fatalf("no older link:\n%s", body)
	}
	rest := body[i+len(`class="older" href="`):]
	link := rest[:strings.Index(rest, `"`)]
	return strings.ReplaceAll(link, "&amp;", "&")
}

func TestMarksFromOpenAlerts(t *testing.T) {
	f := newFixture(t)
	st := f.eventStore()
	b, uid := f.admin("root1")
	on := f.treeUnit("live-1", f.root, portops.Port{N: 1, State: "up", Access: "manage"}, portops.Port{N: 2, State: "idle", Access: "manage"})
	off := f.treeUnit("dead-1", f.root, nPorts(2)...)
	f.reg.SetOffline(off, f.reg.NextConn()-1, f.clk.Now())
	unitAlert(t, st, on, "a1", 1, 2, "on the live one")
	unitAlert(t, st, off, "a9", 1, 2, "on the dead one")
	for _, id := range []string{on, off} {
		if err := bookmarks.Set(f.db, uid, id, 2, true); err != nil {
			t.Fatal(err)
		}
	}

	n, _ := getTree(t, b, f.root)
	marked := map[string]bool{}
	for _, u := range n.Units {
		for _, p := range u.Ports {
			marked[fmt.Sprintf("%s:%d", u.Name, p.N)] = p.Alert
		}
	}
	if !marked["live-1:2"] || marked["live-1:1"] || !marked["dead-1:2"] || marked["dead-1:1"] {
		t.Fatalf("tree marks %v", marked)
	}
	var bms []bookmarkJSON
	if err := json.Unmarshal(b.get("/api/bookmarks").Body.Bytes(), &bms); err != nil {
		t.Fatal(err)
	}
	if len(bms) != 2 || !bms[0].Alert || !bms[1].Alert {
		t.Fatalf("bookmarks %+v", bms)
	}
	wantIn(t, b.get("/").Body.String(), "mtile port up bad", "mtile port closed down bad")
	devs := b.get("/devices").Body.String()
	wantIn(t, devs, `" class="alertcount bad">1 alert<`, `href="/alerts?device=`)
	// Acknowledged: the marks go.
	for _, id := range []string{on, off} {
		wantRedirect(t, b.post("/alerts/ack", ackForm(id, 2, openIDs(st, id, 2))), "/alerts")
	}
	unitEvent(t, st, on, "a1", unit.Event{Seq: 2, Kind: unit.Ack, Port: 2, Count: 1})
	n, _ = getTree(t, b, f.root)
	for _, u := range n.Units {
		for _, p := range u.Ports {
			if p.Alert {
				t.Fatalf("still marked %s:%d", u.Name, p.N)
			}
		}
	}
}

func TestConstellationMarksFromOpenAlerts(t *testing.T) {
	f := newFixture(t)
	st := f.eventStore()
	root, rootID := f.admin("root1")
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	off := f.device("unit-2", p.lab)
	fw := f.tag(rootID, "firewall", "#c0392b")
	f.portTags(rootID, p.id, 2, fw)
	f.portTags(rootID, off, 4, fw)
	c := f.constellation(rootID, store.Constellation{Name: "Firewalls", Tags: []uint16{fw}})
	unitAlert(t, st, off, "a1", 1, 4, "offline unit's alert")
	unitAlert(t, st, p.id, "a1", 1, 2, "live unit's alert")
	body := root.get("/c/" + c).Body.String()
	if n := strings.Count(body, "1 alert open on mothership"); n != 2 {
		t.Fatalf("%d ports marked from mothership's open alerts:\n%s", n, body)
	}
}

func TestPortPageAckNeverSendsZero(t *testing.T) {
	f := newFixture(t)
	p := managedUnit(f, "manage")
	alice := f.person("alice", p.admins)
	// The unit takes seen 0 as all of them, those nobody was shown too: never sent.
	wantStatus(t, alice.post("/d/"+p.id+"/p/1/ack", url.Values{"seen": {"0"}}), http.StatusBadRequest)
	if len(p.units.sent()) != 0 {
		t.Fatalf("sent %+v", p.units.sent())
	}
}

func TestAckUnknownPolicyClosesHereOnly(t *testing.T) {
	f := newFixture(t)
	st := f.eventStore()
	units := newFakeUnits(t)
	f.srv.Units = units
	admins, operators := f.group("admins-x"), f.group("operators-x")
	lab := f.branch("Lab-x", f.root, []string{admins}, []string{operators}, nil)
	id := f.device("unit-x", lab) // never linked since mothership started: no hello, no policy
	alice := f.person("alice", admins)
	oscar := f.person("oscar", operators)
	unitAlert(t, st, id, "a1", 1, 3, "kernel panic")

	w := oscar.post("/alerts/ack", ackForm(id, 3, openIDs(st, id, 3)))
	wantStatus(t, w, http.StatusForbidden)
	wantIn(t, w.Body.String(), "administrators of the device's branch")
	wantRedirect(t, alice.post("/alerts/ack", ackForm(id, 3, openIDs(st, id, 3))), "/alerts")
	if len(openIDs(st, id, 3)) != 0 {
		t.Fatal("still open")
	}
	if len(units.requests()) != 0 {
		t.Fatalf("sent %+v", units.requests())
	}
	wantIn(t, alice.get("/alerts").Body.String(), html.EscapeString(
		"This unit has not linked since mothership started: its alerts were closed here only; the unit's own mark stays."))
}

func TestSecondAckDoesNotResend(t *testing.T) {
	f := newFixture(t)
	st := f.eventStore()
	p := managedUnit(f, "manage")
	alice := f.person("alice", p.admins)
	first := unitAlert(t, st, p.id, "a1", 1, 1, "first")
	wantRedirect(t, alice.post("/alerts/ack", ackForm(p.id, 1, []uint64{first})), "/alerts")
	if sent := p.units.sent(); len(sent) != 1 || sent[0].Seen != 1 {
		t.Fatalf("sent %+v", sent)
	}
	// Before the unit's ack event: shown as being acknowledged, without a button, and not
	// counted.
	page := alice.get("/alerts").Body.String()
	wantIn(t, page, "being acknowledged on the unit", `class="count">0<`)
	wantNotIn(t, page, ">Acknowledge<")
	if s := summaryOf(t, alice, 0); s.Count != 0 || s.Newest != nil {
		t.Fatalf("summary %+v", s)
	}
	if marked := f.srv.openPorts()[p.id].ports[1]; marked != 0 {
		t.Fatalf("port 1 still marked from the held alert: %d", marked)
	}

	// A second Acknowledge of it (a stale page) sends nothing.
	wantRedirect(t, alice.post("/alerts/ack", ackForm(p.id, 1, []uint64{first})), "/alerts")
	if n := len(p.units.sent()); n != 1 {
		t.Fatalf("sent again: %+v", p.units.sent())
	}
	// A new alert: the next Acknowledge counts only it.
	second := unitAlert(t, st, p.id, "a1", 2, 1, "second")
	wantIn(t, alice.get("/alerts").Body.String(), ">Acknowledge<")
	wantRedirect(t, alice.post("/alerts/ack", ackForm(p.id, 1, []uint64{first, second})), "/alerts")
	if sent := p.units.sent(); len(sent) != 2 || sent[1].Seen != 1 {
		t.Fatalf("sent %+v", sent)
	}
	// The unit's ack events close both; nothing is held after.
	unitEvent(t, st, p.id, "a1", unit.Event{Seq: 3, Kind: unit.Ack, Port: 1, Count: 1})
	unitEvent(t, st, p.id, "a1", unit.Event{Seq: 4, Kind: unit.Ack, Port: 1, Count: 1})
	if len(openIDs(st, p.id, 1)) != 0 {
		t.Fatal("still open")
	}
	wantNotIn(t, alice.get("/alerts").Body.String(), "being acknowledged on the unit")
	f.srv.heldMu.Lock()
	n := len(f.srv.held)
	f.srv.heldMu.Unlock()
	if n != 0 {
		t.Fatalf("%d still held", n)
	}
}

func TestHeldAckClosesAfterTimeout(t *testing.T) {
	f := newFixture(t)
	st := f.eventStore()
	p := managedUnit(f, "manage")
	alice := f.person("alice", p.admins)
	id := unitAlert(t, st, p.id, "a1", 1, 1, "kernel panic")
	wantRedirect(t, alice.post("/alerts/ack", ackForm(p.id, 1, []uint64{id})), "/alerts")
	f.clk.Add(heldWait - time.Second)
	wantIn(t, alice.get("/alerts").Body.String(), "being acknowledged on the unit")
	if len(openIDs(st, p.id, 1)) != 1 {
		t.Fatal("closed before its time")
	}
	// No ack event from the unit within the wait: closed on mothership, in the name of who acknowledged.
	f.clk.Add(2 * time.Second)
	wantNotIn(t, alice.get("/alerts").Body.String(), "being acknowledged on the unit", "kernel panic")
	if len(openIDs(st, p.id, 1)) != 0 {
		t.Fatal("still open after the wait")
	}
	found, _ := st.Search(mevents.Query{Devices: map[string]bool{p.id: true}, Kind: unit.Ack})
	if len(found) != 1 || found[0].User != "alice" {
		t.Fatalf("history %+v", found)
	}
}
