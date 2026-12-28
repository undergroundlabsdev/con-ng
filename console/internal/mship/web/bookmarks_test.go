// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/guard"
	"con-ng/console/internal/mship/bookmarks"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/portops"
)

// postJSON sends a JSON body as the browser's own page would (origin "" for none).
func (b *browser) postJSON(path, origin, body string) *httptest.ResponseRecorder {
	b.f.t.Helper()
	r := httptest.NewRequest("POST", "https://"+host+path, strings.NewReader(body))
	r.RemoteAddr = b.addr + ":40000"
	r.Header.Set("Content-Type", "application/json")
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	r.AddCookie(&http.Cookie{Name: "__Host-mothership", Value: b.cookie})
	r.Header.Set(guard.KeyHeader, b.f.srv.guard.Key(b.cookie))
	w := httptest.NewRecorder()
	b.f.h.ServeHTTP(w, r)
	return w
}

func TestBookmarksAPI(t *testing.T) {
	f := newFixture(t)
	f.start()
	root := f.root
	b, uid := f.admin("alice")
	id := f.device("Lab-1", root)
	f.online(id, 1, link.Unit{})
	other := f.device("Lab-2", root)
	tg := f.tag(uid, "bench", "#ff0000")
	f.portTags(uid, id, 3, tg)

	if w := b.postJSON("/api/bookmarks", "https://"+host, `{"device":"`+id+`","port":3,"on":true}`); w.Code != 204 {
		t.Fatalf("set: %d %s", w.Code, w.Body)
	}
	b.postJSON("/api/bookmarks", "https://"+host, `{"device":"`+other+`","port":7,"on":true}`)
	w := b.get("/api/bookmarks")
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var got []bookmarkJSON
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Device != id || got[0].Unit != "Lab-1" || got[0].Port != 3 || !got[0].Online ||
		got[0].Label != "Lab-1 – port 3 (3)" || len(got[0].Tags) != 1 || got[0].Tags[0].Name != "bench" ||
		got[0].Tags[0].Color != "#ff0000" || got[0].Tags[0].Ink == "" {
		t.Fatalf("first: %+v", got)
	}
	if got[1].Online || got[1].Label != "Lab-2 – port 7 (7)" || got[1].Tags == nil {
		t.Fatalf("second (offline, tags an empty list): %+v", got[1])
	}
	if !strings.Contains(w.Body.String(), `"tags":[]`) {
		t.Fatalf("tags not an empty list: %s", w.Body)
	}

	// A foreign Origin and none are refused, and change nothing.
	for _, o := range []string{"https://evil.example", ""} {
		if w := b.postJSON("/api/bookmarks", o, `{"device":"`+id+`","port":9,"on":true}`); w.Code != 403 {
			t.Fatalf("origin %q: %d", o, w.Code)
		}
	}
	// Bad bodies and refusals say why.
	for _, body := range []string{`not json`, `{}`, `{"device":"` + id + `","port":99,"on":true,"x":1}`, `{"device":"` + id + `","port":99,"on":true}`, `{"device":"nope","port":1,"on":true}`} {
		w := b.postJSON("/api/bookmarks", "https://"+host, body)
		var e struct{ Error string }
		if w.Code != 400 || json.Unmarshal(w.Body.Bytes(), &e) != nil || e.Error == "" {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body)
		}
	}
	// Clear one.
	if w := b.postJSON("/api/bookmarks", "https://"+host, `{"device":"`+id+`","port":3,"on":false}`); w.Code != 204 {
		t.Fatalf("clear: %d", w.Code)
	}
	var left []store.Bookmark
	f.db.View(func(v *store.View) { left = bookmarks.Visible(v, uid) })
	if len(left) != 1 {
		t.Fatalf("left %v", left)
	}
	// No login: 401.
	if w := f.browser("198.51.100.9").get("/api/bookmarks"); w.Code != 401 {
		t.Fatalf("logged out: %d", w.Code)
	}
	// Removing the unit drops its bookmarks from the store and the list.
	if err := f.reg.RemoveDevice(uid, other); err != nil {
		t.Fatal(err)
	}
	if u, _ := f.user(uid); len(u.Bookmarks) != 0 {
		t.Fatalf("kept after the unit's removal: %v", u.Bookmarks)
	}
	if w := b.get("/api/bookmarks"); strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("list: %s", w.Body)
	}
}

func TestBookmarkLabelUsesFreshPortCache(t *testing.T) {
	f := newFixture(t)
	f.start()
	b, uid := f.admin("alice")
	id := f.device("Lab-1", f.root)
	if err := bookmarks.Set(f.db, uid, id, 2, true); err != nil {
		t.Fatal(err)
	}
	f.srv.portsMu.Lock()
	f.srv.portsCache = map[string]*portsEntry{id + " manage": {
		at: f.clk.Now(), ports: []portops.Port{{N: 1}, {N: 2, Name: "Router"}},
	}}
	f.srv.portsMu.Unlock()
	if w := b.get("/api/bookmarks"); !strings.Contains(w.Body.String(), `"label":"Lab-1 – Router (2)"`) {
		t.Fatalf("%s", w.Body)
	}
	f.clk.Add(3 * time.Second) // stale: the label falls back, no request is made
	if w := b.get("/api/bookmarks"); !strings.Contains(w.Body.String(), `"label":"Lab-1 – port 2 (2)"`) {
		t.Fatalf("%s", w.Body)
	}
}

func TestBookmarkUnseenAndMissingRefusedAlike(t *testing.T) {
	f := newFixture(t)
	f.start()
	b, _ := f.admin("alice")
	// A unit in a branch alice's group has no rights on is unseen; "nope" is missing.
	hidden := f.branch("Hidden", f.root, nil, nil, nil)
	f.setRoot(func(br *store.Branch) { br.Admins = nil })
	id := f.device("Secret", hidden)
	post := func(dev string) (int, string) {
		w := b.postJSON("/api/bookmarks", "https://"+host, `{"device":"`+dev+`","port":1,"on":true}`)
		return w.Code, w.Body.String()
	}
	c1, b1 := post(id)
	c2, b2 := post("nope")
	if c1 != 400 || c1 != c2 || b1 != b2 {
		t.Fatalf("unseen %d %s, missing %d %s", c1, b1, c2, b2)
	}
}

// The bookmarks give each port's state as its unit answers through the ports cache,
// within the tree's wait: a unit that has not answered gives "no answer yet", an offline
// one its reason without being asked, a port the unit does not have says so; only a port
// the unit answered for can be opened (access).
func TestBookmarksPortState(t *testing.T) {
	defer func(d time.Duration) { constAskWait = d }(constAskWait)
	constAskWait = 200 * time.Millisecond
	f := newFixture(t)
	b, _ := f.admin("root1")
	ports := nPorts(3)
	ports[1].Name, ports[1].State, ports[1].Alert.Count = "router", "in use", 2
	fast := f.treeUnit("fast", f.root, ports...)
	slow := f.treeUnit("slow", f.root, nPorts(2)...)
	off := f.treeUnit("off", f.root, nPorts(2)...)
	f.treeUnitsOf().slow = slow
	f.clk.Add(time.Minute)
	f.reg.SetOffline(off, f.reg.NextConn()-1, f.clk.Now())
	for _, m := range []struct {
		d string
		n int
	}{{fast, 2}, {slow, 1}, {off, 1}, {fast, 9}, {fast, 1}} {
		f.bookmark("root1", m.d, m.n)
	}

	start := time.Now()
	w := b.get("/api/bookmarks")
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("the bookmarks took %v", d)
	}
	var got []struct {
		Device, Label, State, Access string
		Port                         int
		Online, Alert                bool
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got) != 5 {
		t.Fatalf("%v %s", err, w.Body)
	}
	want := []struct{ label, state, access string }{
		{"fast – router (2)", "in use", "manage"},
		{"slow – port 1 (1)", "no answer yet", ""},
		{"off – port 1 (1)", "offline since 2026-12-06 10:01 UTC", ""},
		{"fast – port 9 (9)", "the unit has no such port", ""},
		{"fast – port 1 (1)", "idle", "manage"},
	}
	for i, x := range want {
		if got[i].Label != x.label || got[i].State != x.state || got[i].Access != x.access {
			t.Errorf("bookmark %d: %+v, want %+v", i, got[i], x)
		}
	}
	if !got[0].Alert || got[4].Alert || got[2].Online || !got[1].Online {
		t.Errorf("alerts and links: %+v", got)
	}
	for _, d := range f.treeUnitsOf().devices() {
		if d == off {
			t.Fatal("the offline unit was asked")
		}
	}
}

// GET /api/pinned is the pinned constellations the person sees, as the strip's tiles.
func TestPinnedAPI(t *testing.T) {
	f := newFixture(t)
	_, uid := f.admin("root1")
	g := f.group("lab viewers")
	lab := f.branch("Lab", f.root, nil, nil, []string{g})
	hidden := f.branch("Hidden", f.root, nil, nil, nil)
	d := f.device("lab-1", lab)
	fw := f.tag(uid, "fw", "#c0392b")
	f.portTags(uid, d, 1, fw)
	inLab := f.constellation(uid, store.Constellation{Name: "Lab fw", Tags: []uint16{fw}, Scope: lab, Pinned: true})
	f.constellation(uid, store.Constellation{Name: "Not pinned", Tags: []uint16{fw}, Scope: lab})
	f.constellation(uid, store.Constellation{Name: "Hidden fw", Tags: []uint16{fw}, Scope: hidden, Pinned: true})

	w := f.person("vera", g).get("/api/pinned")
	var got []constTile
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 {
		t.Fatalf("%d %v %s", w.Code, err, w.Body)
	}
	if len(got) != 1 || got[0].ID != inLab || got[0].Name != "Lab fw" || got[0].Count != "1 port, 1 offline" ||
		!got[0].Bad || got[0].Color != "#2e86c1" {
		t.Fatalf("%+v", got)
	}
	if w := f.person("nobody").get("/api/pinned"); strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("nobody: %s", w.Body)
	}
	if w := f.browser("198.51.100.9").get("/api/pinned"); w.Code != 401 {
		t.Fatalf("logged out: %d", w.Code)
	}
}
