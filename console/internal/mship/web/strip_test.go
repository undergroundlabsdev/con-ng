// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"con-ng/console/internal/assets"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/mship/bookmarks"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/linkstats"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/unitdb"
)

// device puts an enrolled device into a branch straight into the database.
func (f *fixture) device(name, branch string) string {
	f.t.Helper()
	d := store.Device{ID: store.NewID(), Name: name, Branch: branch, Enrolled: true, CertSerial: "1"}
	if err := f.db.Update("test", func(tx *store.Tx) error { return tx.Put(d) }); err != nil {
		f.t.Fatal(err)
	}
	return d.ID
}

// online links a device now, from 192.0.2.50, with a hello describing unit.
func (f *fixture) online(id string, conn uint64, unit link.Unit) {
	f.reg.SetOnline(id, conn, "192.0.2.50:40000", link.Hello{Link: 1, Unit: unit}, f.clk.Now())
}

// person logs in a new user with TOTP in the groups, from an address of its own.
func (f *fixture) person(name string, groups ...string) *browser {
	f.t.Helper()
	_, secret := f.addUser(name, name+" pass", groups, true)
	b := f.browser("198.51.100." + name[:1])
	b.loggedIn(name, name+" pass", secret)
	return b
}

// bookmark gives the user a bookmark of the port straight through the bookmarks package.
func (f *fixture) bookmark(user, device string, port int) {
	f.t.Helper()
	u, ok := f.userByName(user)
	if !ok {
		f.t.Fatalf("no user %s", user)
	}
	if err := bookmarks.Set(f.db, u.ID, device, port, true); err != nil {
		f.t.Fatal(err)
	}
}

// Each of mothership's own scripts and styles has its gzip copy (internal/assets).
func TestStaticGzipCopies(t *testing.T) {
	for _, p := range assets.Stale(mustSub(staticFS, "static")) {
		t.Error(p)
	}
}

// unversioned is a page without the static files' version, which it must give every file it
// names (internal/assets): "/static/app.css?v=VERSION" becomes "/static/app.css".
func unversioned(t *testing.T, page string) string {
	t.Helper()
	for _, m := range regexp.MustCompile(`(?:src|href)="(/static/[^"]*)"`).FindAllStringSubmatch(page, -1) {
		if !strings.HasSuffix(m[1], "?v="+static.Version()) {
			t.Errorf("%s is named without the files' version", m[1])
		}
	}
	return strings.ReplaceAll(page, "?v="+static.Version(), "")
}

func wantIn(t *testing.T, body string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(body, p) {
			t.Fatalf("the page lacks %q:\n%s", p, body)
		}
	}
}

func wantNotIn(t *testing.T, body string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if strings.Contains(body, p) {
			t.Fatalf("the page has %q:\n%s", p, body)
		}
	}
}

// stripOfPage is the front page's strip.
func stripOfPage(t *testing.T, body string) string {
	t.Helper()
	i := strings.Index(body, `<section id="strip"`)
	if i < 0 {
		t.Fatalf("no strip in the page:\n%s", body)
	}
	j := strings.Index(body[i:], "</section>")
	if j < 0 {
		t.Fatal("the strip does not end")
	}
	return body[i : i+j]
}

var (
	tileRE      = regexp.MustCompile(`<(?:a|div) class="mtile [^"]*"[^>]*>`)
	tilePortRE  = regexp.MustCompile(`data-device="([0-9a-f]+)" data-port="(\d+)"`)
	tileConstRE = regexp.MustCompile(`href="(/c/[0-9a-f]+)"`)
)

// tiles lists the front page's strip's tiles, in order: "/d/ID/p/N" for a bookmarked port
// (a link or not), "/c/ID" for a constellation.
func tiles(t *testing.T, body string) []string {
	t.Helper()
	var out []string
	for _, tag := range tileRE.FindAllString(stripOfPage(t, body), -1) {
		if m := tilePortRE.FindStringSubmatch(tag); m != nil {
			out = append(out, "/d/"+m[1]+"/p/"+m[2])
		} else if m := tileConstRE.FindStringSubmatch(tag); m != nil {
			out = append(out, m[1])
		}
	}
	return out
}

// apiDevice is the device's tile as GET /api/d/{id} gives it (what the Devices page lists).
func apiDevice(t *testing.T, b *browser, id string) deviceTile {
	t.Helper()
	w := b.get("/api/d/" + id)
	wantStatus(t, w, http.StatusOK)
	var d struct {
		Tile deviceTile `json:"device"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	return d.Tile
}

// treeItems lists a branch's node in the tree (GET /api/tree/{id}): its sub-branches as
// "/b/ID", then its units as "/d/ID".
func treeItems(t *testing.T, b *browser, branch string) []string {
	t.Helper()
	n, _ := getTree(t, b, branch)
	var out []string
	for _, x := range n.Branches {
		out = append(out, "/b/"+x.ID)
	}
	for _, x := range n.Units {
		out = append(out, "/d/"+x.ID)
	}
	return out
}

// The front page: the top bar's Branches button and the tree it slides down (drawn by
// home.js), then the strip of the person's bookmarked ports and the pinned constellations.
func TestHomePage(t *testing.T) {
	f := newFixture(t)
	lab := f.branch("Lab", f.root, nil, nil, nil)
	d := f.treeUnit("unit-1", lab, nPorts(16)...)
	off := f.device("unit-2", lab)
	b, uid := f.admin("ada")
	fw := f.tag(uid, "firewall", "#c0392b")
	f.portTags(uid, d, 1, fw)
	f.bookmark("ada", d, 1)
	f.bookmark("ada", off, 3)
	pinned := f.constellation(uid, store.Constellation{Name: "Pinned C", Tags: []uint16{fw}, Pinned: true})
	f.constellation(uid, store.Constellation{Name: "Not pinned", Tags: []uint16{fw}})

	w := b.get("/")
	wantStatus(t, w, http.StatusOK)
	page := unversioned(t, w.Body.String())
	wantIn(t, page, `<a id="branchesbtn" class="treebtn" href="/?tree=">🌳 Branches ▾</a>`,
		`<nav id="tree" class="tree" aria-label="Branches" data-root="`+f.root+`" data-root-name="Root" data-show="" data-open="">`,
		`<input id="treeq"`, `<ul id="treelist"`,
		`<script src="/static/mlogic.js"></script>`, `<script src="/static/home.js"></script>`)
	wantNotIn(t, page, "/static/mship.js")
	// The terminal windows (windows.js): webterm's files, the views and the panes, the
	// scripts in order (webterm's, then home.js, windows.js; mlogic.js comes with the top
	// bar, before them).
	wantIn(t, page, `<link rel="stylesheet" href="/static/term/vendor/xterm.css">`, `<link rel="stylesheet" href="/static/term/term.css">`,
		`<section id="wins" class="wins" aria-label="Terminal windows" data-user="`+uid+`">`, `<div id="tabs" class="tabs" role="tablist"`,
		`data-view="1"`, `data-view="2"`, `data-view="2v"`, `data-view="4"`, `<div id="panes" class="panes view-1">`)
	order := []string{`<script src="/static/term/vendor/xterm.js"></script>`, `<script src="/static/term/vendor/addon-fit.js"></script>`,
		`<script src="/static/term/logic.js"></script>`, `<script src="/static/term/keys.js"></script>`,
		`<script src="/static/term/termtools.js"></script>`,
		`<script src="/static/home.js"></script>`, `<script src="/static/windows.js"></script>`}
	if m := strings.Index(page, `<script src="/static/mlogic.js"></script>`); m < 0 || m > strings.Index(page, order[len(order)-2]) ||
		strings.Count(page, "/static/mlogic.js") != 1 {
		t.Fatal("the page's scripts: mlogic.js missing, after home.js, or twice")
	}
	for i := range order {
		if at := strings.Index(page, order[i]); at < 0 || (i > 0 && at < strings.Index(page, order[i-1])) {
			t.Fatalf("the page's scripts: %s missing or out of order", order[i])
		}
	}
	if strings.Index(page, "/static/app.css") > strings.Index(page, "/static/term/term.css") {
		t.Fatal("term.css must come after app.css")
	}
	wantNotIn(t, page, "/static/term/terminal.js")

	// The strip: the bookmarks in the order made, then the pinned constellations. The page
	// does not wait on the units: without a fresh answer in the ports cache, a port cannot
	// be opened yet (home.js asks at once).
	if got, want := strings.Join(tiles(t, page), " "), "/d/"+d+"/p/1 /d/"+off+"/p/3 /c/"+pinned; got != want {
		t.Fatalf("the strip's tiles %q, want %q", got, want)
	}
	strip := stripOfPage(t, page)
	wantIn(t, strip,
		`<div class="mtile port closed up" data-device="`+d+`" data-port="1" title="This port cannot be opened now."><span class="name">unit-1 – port 1 (1)</span><span class="state">no answer yet</span>`,
		`<span class="tagchip" style="background:#c0392b;color:#ffffff">firewall</span>`,
		`<div class="mtile port closed down" data-device="`+off+`" data-port="3" title="This port cannot be opened now."><span class="name">unit-2 – port 3 (3)</span><span class="state">offline</span>`,
		`<div id="pinnedc" class="pinnedc">`, "Pinned C")
	wantNotIn(t, strip, "Not pinned", `href="/d/`)
	// After an answer (the API's, cached 2 s), the page shows it: the port opens.
	wantStatus(t, b.get("/api/bookmarks"), http.StatusOK)
	wantIn(t, stripOfPage(t, b.get("/").Body.String()),
		`<a class="mtile port up" href="/d/`+d+`/p/1" data-device="`+d+`" data-port="1"><span class="name">unit-1 – port 1 (1)</span><span class="state">idle</span>`)

	// Someone else has bookmarks of their own: none yet.
	other := f.person("otto", f.admins)
	if got := tiles(t, other.get("/").Body.String()); strings.Join(got, " ") != "/c/"+pinned {
		t.Fatalf("otto's strip %v", got)
	}
	wantIn(t, stripOfPage(t, other.get("/").Body.String()), "No bookmarked ports yet")
}

// The top bar: Branches, Devices, Alerts and Constellations for everyone; Users and Settings
// for Root's admins (their pages refuse anyone else). Groups is a tab of Users, Tags and the
// notice are tabs of Settings.
func TestHomeNav(t *testing.T) {
	f := newFixture(t)
	g := f.group("lab admins")
	f.branch("Lab", f.root, []string{g}, nil, nil)
	admin, _ := f.admin("ada")
	lab := f.person("lena", g)
	for _, page := range []string{"/", "/c", "/d/" + f.device("unit-1", f.root)} {
		body := admin.get(page).Body.String()
		wantIn(t, body, `<nav class="mnav">`, `id="branchesbtn"`, `href="/devices">Devices</a>`, `href="/c">Constellations</a>`,
			`href="/users">Users</a>`, `href="/tags">⚙ Settings</a>`,
			`<a id="branchesbtn" class="treebtn" href="/?tree=">`) // a plain link: home.js makes it a button
		wantNotIn(t, body, `role="button"`, `aria-expanded`, `href="/groups"`, `href="/notice"`)
		if strings.Index(body, `href="/alerts"`) > strings.Index(body, `href="/c"`) {
			t.Error("Alerts comes after Constellations")
		}
	}
	for page, tabs := range map[string][]string{
		"/users":  {`href="/users" class="on"`, `href="/groups">Groups</a>`},
		"/groups": {`href="/users">Users</a>`, `href="/groups" class="on"`},
		"/tags":   {`href="/tags" class="on"`, `href="/notice">Login notice</a>`},
		"/notice": {`href="/tags">Tags</a>`, `href="/notice" class="on"`},
	} {
		w := admin.get(page)
		wantStatus(t, w, http.StatusOK)
		wantIn(t, w.Body.String(), `class="tabs2"`)
		wantIn(t, w.Body.String(), tabs...)
	}
	body := lab.get("/").Body.String()
	wantIn(t, body, `id="branchesbtn"`, `href="/devices">Devices</a>`, `href="/c">Constellations</a>`)
	wantNotIn(t, body, `href="/tags"`, `href="/users"`, `href="/groups"`)
	wantStatus(t, lab.get("/tags"), http.StatusForbidden)
	wantStatus(t, lab.get("/users"), http.StatusForbidden)
}

// A person whose rights are on one sub-branch only sees the branches above it as names: no
// ports there, in the tree or in the strip (a bookmark of a port they no longer see is
// kept, not shown).
func TestHomePathOnlySeesNoPorts(t *testing.T) {
	f := newFixture(t)
	g := f.group("rack ops")
	lab := f.branch("Lab", f.root, nil, []string{g}, nil)
	rack := f.branch("Rack", lab, nil, nil, nil)
	inLab := f.device("lab-unit", lab)
	inRack := f.device("rack-unit", rack)
	u := f.person("rita", g)
	f.bookmark("rita", inLab, 2)
	f.bookmark("rita", inRack, 1)
	if got := tiles(t, u.get("/").Body.String()); len(got) != 2 {
		t.Fatalf("with rights on Lab: %v", got)
	}

	// Now only on Rack: Lab is the way there.
	err := f.db.Update("test", func(tx *store.Tx) error {
		b, _ := tx.Branch(lab)
		b.Operators = nil
		if err := tx.Put(b); err != nil {
			return err
		}
		r, _ := tx.Branch(rack)
		r.Operators = []string{g}
		return tx.Put(r)
	})
	if err != nil {
		t.Fatal(err)
	}
	page := u.get("/").Body.String()
	if got := tiles(t, page); strings.Join(got, " ") != "/d/"+inRack+"/p/1" {
		t.Fatalf("path-only: the strip %v", got)
	}
	wantNotIn(t, page, "lab-unit")
	if n, _ := getTree(t, u, lab); !n.PathOnly || len(n.Units) != 0 || n.Admin || len(n.Branches) != 1 || n.Branches[0].ID != rack {
		t.Fatalf("Lab for a person on Rack only: %+v", n)
	}
	// Kept, not shown: rights back on Lab bring it back.
	err = f.db.Update("test", func(tx *store.Tx) error {
		b, _ := tx.Branch(lab)
		b.Operators = []string{g}
		return tx.Put(b)
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := tiles(t, u.get("/").Body.String()); len(got) != 2 {
		t.Fatalf("rights back: %v", got)
	}
}

// A branch's old address opens the front page with the tree open at it: the page is told
// the branch's path, to open; a branch the person may not see is not found.
func TestBranchLinkOpensTheTree(t *testing.T) {
	f := newFixture(t)
	g := f.group("site")
	lab := f.branch("Lab", f.root, nil, nil, []string{g})
	rack := f.branch("Rack", lab, nil, nil, nil)
	hidden := f.branch("Hidden", f.root, nil, nil, nil)
	u := f.person("sam", g)

	wantRedirect(t, u.get("/b/"+rack), "/?tree="+rack)
	wantRedirect(t, u.get("/b/"+f.root), "/?tree="+f.root)
	for _, id := range []string{hidden, store.NewID()} {
		wantStatus(t, u.get("/b/"+id), http.StatusNotFound)
	}
	wantIn(t, u.get("/?tree="+rack).Body.String(), `data-show="1" data-open="`+f.root+" "+lab+" "+rack+`"`)
	// A branch not to be seen, or none: the tree opens as the person left it.
	wantIn(t, u.get("/?tree="+hidden).Body.String(), `data-show="1" data-open=""`)
	wantIn(t, u.get("/?tree=").Body.String(), `data-show="1" data-open=""`)
	wantIn(t, u.get("/?tree=%22%3E%3Cb%3E").Body.String(), `data-show="1" data-open=""`)
}

// The server's port label and mlogic.js's M.portLabel agree on the same cases
// (jstest/portlabels.json; mlogic.test.js reads it too).
func TestPortLabelCases(t *testing.T) {
	raw, err := os.ReadFile("jstest/portlabels.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Unit, Name, Want string
		N                int
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) == 0 {
		t.Fatalf("%v %v", cases, err)
	}
	for _, c := range cases {
		if got := portLabel(c.Unit, c.N, c.Name); got != c.Want {
			t.Errorf("portLabel(%q, %d, %q) = %q, want %q", c.Unit, c.N, c.Name, got, c.Want)
		}
	}
}

// The tree (GET /api/tree/{id}) gives what the person may see: the branches shown only as
// the way to one beneath give no note and no devices, and count only the ports of units
// the person may see.
func TestTreeShowsOnlyVisible(t *testing.T) {
	f := newFixture(t)
	g1, g2 := f.group("one"), f.group("two")
	a := f.branch("Alpha", f.root, nil, nil, []string{g1})
	a1 := f.branch("Alpha-1", a, nil, nil, nil)
	bb := f.branch("Bravo", f.root, nil, nil, []string{g2})
	c := f.branch("Charlie", f.root, nil, nil, nil)
	c1 := f.branch("Charlie-1", c, nil, []string{g1}, nil)
	dRoot := f.device("in-root", f.root)
	dA := f.device("in-alpha", a)
	dB := f.device("in-bravo", bb)
	dC := f.device("in-charlie", c)
	dC1 := f.device("in-charlie-1", c1)
	f.online(dC, f.reg.NextConn(), link.Unit{Model: "SLC16", Ports: 8})  // not of the own branch: not counted
	f.online(dC1, f.reg.NextConn(), link.Unit{Model: "SLC16", Ports: 4}) // of the own branch
	note := func(id, text string) {
		err := f.db.Update("test", func(tx *store.Tx) error {
			b, _ := tx.Branch(id)
			b.Note = text
			return tx.Put(b)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	note(f.root, "root-note-secret")
	note(c, "charlie-note-secret")
	note(a, "alpha-note-shown")

	u := f.person("uma", g1)
	if got, want := strings.Join(treeItems(t, u, f.root), " "), "/b/"+a+" /b/"+c; got != want {
		t.Fatalf("Root's items %q, want %q", got, want)
	}
	// Charlie is shown as the way to Charlie-1; only the ports of the unit there count.
	if n, _ := getTree(t, u, f.root); n.Branches[1].ID != c || n.Branches[1].Count != "4/4" || !n.Branches[1].PathOnly {
		t.Fatalf("Charlie seen from Root %+v", n.Branches[1])
	}
	if got, want := strings.Join(treeItems(t, u, a), " "), "/b/"+a1+" /d/"+dA; got != want {
		t.Fatalf("Alpha's items %q, want %q", got, want)
	}
	if got, want := strings.Join(treeItems(t, u, c), " "), "/b/"+c1; got != want {
		t.Fatalf("Charlie's items %q, want %q", got, want)
	}
	if n, _ := getTree(t, u, c); n.Note != "" {
		t.Fatalf("the tree tells a pass-through branch's note: %q", n.Note)
	}
	if n, _ := getTree(t, u, f.root); n.Note != "" {
		t.Fatalf("the tree tells Root's note: %q", n.Note)
	}
	if n, _ := getTree(t, u, a); n.Note != "alpha-note-shown" {
		t.Fatalf("the tree's note of a branch the user sees: %q", n.Note)
	}
	wantNotIn(t, u.get("/").Body.String(), "root-note-secret", "in-root", "Bravo")

	// What may not be seen is not found, as what does not exist.
	for _, p := range []string{"/b/" + bb, "/api/tree/" + bb, "/d/" + dB, "/d/" + dC, "/d/" + dRoot,
		"/api/d/" + dB, "/b/" + store.NewID(), "/api/tree/" + store.NewID(), "/d/" + store.NewID()} {
		wantStatus(t, u.get(p), http.StatusNotFound)
	}
	wantStatus(t, u.get("/d/"+dA), http.StatusOK)
	wantStatus(t, u.get("/d/"+dC1), http.StatusOK)

	// A user with no rights anywhere sees Root and nothing in it.
	n := f.person("nobody")
	wantStatus(t, n.get("/"), http.StatusOK)
	if got := tiles(t, n.get("/").Body.String()); len(got) != 0 {
		t.Fatalf("a user without rights sees %v", got)
	}
	if got := treeItems(t, n, f.root); len(got) != 0 {
		t.Fatalf("a user without rights is told of %v", got)
	}
	wantStatus(t, n.get("/b/"+a), http.StatusNotFound)

	// Root's admins see everything.
	r := f.person("root", f.admins)
	if n, _ := getTree(t, r, f.root); n.Note != "root-note-secret" {
		t.Fatalf("Root's note for an admin %q", n.Note)
	}
	if got, want := strings.Join(treeItems(t, r, f.root), " "), "/b/"+a+" /b/"+bb+" /b/"+c+" /d/"+dRoot; got != want {
		t.Fatalf("Root's items for an admin %q, want %q", got, want)
	}
	if n, _ := getTree(t, r, f.root); n.Branches[2].Count != "12/12" {
		t.Fatalf("Charlie for Root's admin %+v", n.Branches[2])
	}
}

// The old strip's API, GET /api/b/{id}, is gone: the tree took its place.
func TestOldStripAPIGone(t *testing.T) {
	f := newFixture(t)
	b := f.person("root", f.admins)
	wantStatus(t, b.get("/api/b/"+f.root), http.StatusNotFound)
	wantStatus(t, b.get("/api/tree/"+f.root), http.StatusOK)
}

// Every page and API here needs a whole login: a login waiting for its TOTP code is led
// back to the second page, and refused changes and the API.
func TestStripNeedsLogin(t *testing.T) {
	f := newFixture(t)
	f.addUser("pat", "pat pass", []string{f.admins}, true)
	lab := f.branch("Lab", f.root, nil, nil, nil)
	d := f.device("unit-1", lab)
	b := f.browser("192.0.2.40")
	wantRedirect(t, b.login("pat", "pat pass", ""), "/login/code")
	for _, p := range []string{"/", "/?tree=" + lab, "/b/" + lab, "/d/" + d, "/b/" + lab + "/edit"} {
		wantRedirect(t, b.get(p), "/login/code")
	}
	for _, p := range []string{"/api/d/" + d, "/api/bookmarks", "/api/pinned", "/api/tree/" + lab, "/api/tree?q=unit"} {
		wantStatus(t, b.get(p), http.StatusUnauthorized)
	}
	wantStatus(t, b.post("/b/"+lab+"/new", map[string][]string{"name": {"x"}}), http.StatusUnauthorized)
	wantStatus(t, b.post("/devices", map[string][]string{"name": {"x"}}), http.StatusUnauthorized)

	anon := f.browser("192.0.2.41")
	wantRedirect(t, anon.get("/"), "/login")
	wantStatus(t, anon.get("/api/tree/"+lab), http.StatusUnauthorized)
	wantStatus(t, anon.get("/api/bookmarks"), http.StatusUnauthorized)
}

// The front page's polling does not count as use of the session: a page left open does
// not keep its session alive.
func TestPollingKeepsNoSessionAlive(t *testing.T) {
	f := newFixture(t)
	b := f.person("quinn", f.admins)
	wantStatus(t, b.get("/"), http.StatusOK)
	for i := 0; i < 6*31; i++ { // every 10 s for 31 minutes
		f.clk.Add(10 * time.Second)
		w := b.get("/api/bookmarks")
		w2 := b.get("/api/tree/" + f.root)
		if i < 6*30-1 {
			wantStatus(t, w, http.StatusOK)
			wantStatus(t, w2, http.StatusOK)
		}
	}
	wantStatus(t, b.get("/api/bookmarks"), http.StatusUnauthorized)
	wantStatus(t, b.get("/api/tree/"+f.root), http.StatusUnauthorized)
	wantRedirect(t, b.get("/"), "/login")

	// A page load is use.
	b = f.person("rita", f.admins)
	for i := 0; i < 4; i++ {
		f.clk.Add(20 * time.Minute)
		wantStatus(t, b.get("/"), http.StatusOK)
	}
}

// A branch's "pinned" flag is kept in the data but no longer shown (the layout design): a
// pinned branch stands in the tree once, under its parent, and one the person may not see
// nowhere.
func TestTreePinnedBranchOnlyInItsPlace(t *testing.T) {
	f := newFixture(t)
	g := f.group("site")
	a := f.branch("Alpha", f.root, nil, nil, []string{g})
	a1 := f.branch("Alpha-1", a, nil, nil, nil)
	deep := f.branch("Deep", a1, nil, nil, nil)
	other := f.branch("Other", f.root, nil, nil, []string{g})
	hidden := f.branch("Hidden", f.root, nil, nil, nil)
	pin := func(id string) {
		err := f.db.Update("test", func(tx *store.Tx) error {
			b, _ := tx.Branch(id)
			b.Pinned = true
			return tx.Put(b)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	pin(deep)
	pin(hidden) // nobody in "site" may see it: never shown to them

	u := f.person("sam", g)
	for _, at := range []string{f.root, a, other, deep} {
		for _, x := range treeItems(t, u, at) {
			if x == "/b/"+deep || x == "/b/"+hidden {
				t.Fatalf("%s: the pinned branch %s is shown outside its parent", at, x)
			}
		}
	}
	if got := treeItems(t, u, a1); !slices.Equal(got, []string{"/b/" + deep}) {
		t.Fatalf("Alpha-1's items %v", got)
	}
}

// A sub-branch's count in the tree is "online/total" of the ports of the units beneath it
// (in it or deeper), each unit counted by its last hello's ports.
func TestTreeBranchCounts(t *testing.T) {
	f := newFixture(t)
	lab := f.branch("Lab", f.root, nil, nil, nil)
	rack := f.branch("Rack", lab, nil, nil, nil)
	d1 := f.device("unit-1", lab)
	d2 := f.device("unit-2", lab)
	d3 := f.device("unit-3", rack) // beneath, in a sub-branch
	f.online(d1, 1, link.Unit{Ports: 16})
	f.online(d2, 2, link.Unit{Ports: 8})
	f.online(d3, 3, link.Unit{Ports: 4})
	f.reg.SetOffline(d2, 2, f.clk.Now())

	b := f.person("tess", f.admins)
	count := func() string {
		t.Helper()
		n, _ := getTree(t, b, f.root)
		if len(n.Branches) != 1 || n.Branches[0].ID != lab {
			t.Fatalf("Root's branches %+v", n.Branches)
		}
		return n.Branches[0].Count
	}
	if got := count(); got != "20/28" {
		t.Fatalf("one offline: %q", got)
	}
	f.online(d2, 4, link.Unit{Ports: 8})
	if got := count(); got != "28/28" {
		t.Fatalf("all online: %q", got)
	}
	// A unit beneath that drops counts again.
	f.reg.SetOffline(d3, 3, f.clk.Now())
	if got := count(); got != "24/28" {
		t.Fatalf("one dropped beneath: %q", got)
	}
	if n, _ := getTree(t, b, lab); len(n.Branches) != 1 || n.Branches[0].Count != "0/4" {
		t.Fatalf("Rack from Lab %+v", n.Branches)
	}
}

func TestDeviceTile(t *testing.T) {
	f := newFixture(t)
	lab := f.branch("Lab", f.root, nil, nil, nil)
	d := f.device("unit-1", lab)
	fresh := f.device("unit-2", lab)
	err := f.db.Update("test", func(tx *store.Tx) error { // added, not enrolled yet
		x, _ := tx.Device(fresh)
		x.Enrolled, x.CertSerial = false, ""
		return tx.Put(x)
	})
	if err != nil {
		t.Fatal(err)
	}
	f.online(d, 1, link.Unit{Model: "SLC16", Ports: 16, Version: "2026.12.1", Bank: 2})
	f.clk.Add(5 * time.Second)
	f.reg.SetHealth(d, 1, link.Health{Uptime: 100, Bank: 2}, f.clk.Now())
	f.clk.Add(40 * time.Second)

	b := f.person("ursula", f.admins)
	if x := apiDevice(t, b, d); !x.Online || x.Name != "unit-1" || x.Model != "SLC16" || x.Version != "2026.12.1" ||
		x.Bank != 2 || x.State != "online" || x.Health != "health 40 s ago" {
		t.Fatalf("online: %+v", x)
	}
	if x := apiDevice(t, b, fresh); x.Online || x.State != "not joined yet" {
		t.Fatalf("not enrolled: %+v", x)
	}

	// Offline: since when, and the age of the last health report.
	f.clk.Add(20 * time.Second) // 10:01:05
	f.reg.SetOffline(d, 1, f.clk.Now())
	f.clk.Add(3 * time.Minute)
	if x := apiDevice(t, b, d); x.ID != d || x.Online || x.Model != "SLC16" ||
		x.State != "offline since 2026-12-06 10:01 UTC" || x.Health != "health 4 min ago" {
		t.Fatalf("the API's device tile %+v", x)
	}
	// The Devices page lists the same.
	wantIn(t, b.get("/devices").Body.String(), "<td>offline since 2026-12-06 10:01 UTC</td><td>health 4 min ago</td>",
		"<td>not joined yet</td>")

	// The device's page: the hello and the health in full, the link's state.
	w := b.get("/d/" + d)
	wantStatus(t, w, http.StatusOK)
	wantIn(t, w.Body.String(), "unit-1", "SLC16", "2026.12.1", "offline since 2026-12-06 10:01 UTC", "Uptime")
}

// A unit that reaches mothership over the Internet says so in its hello (design 12.1.7):
// its tile and its page mark it; both give the address its link comes from, and since when.
func TestDeviceInternetAndAddress(t *testing.T) {
	f := newFixture(t)
	lab := f.branch("Lab", f.root, nil, nil, nil)
	far := f.device("unit-far", lab)
	near := f.device("unit-near", lab)
	f.reg.SetOnline(far, 1, "192.0.2.7:40001", link.Hello{Link: 1, Unit: link.Unit{Model: "SLC16"}, Internet: true}, f.clk.Now())
	f.reg.SetOnline(near, 2, "[2001:db8::8]:40002", link.Hello{Link: 1, Unit: link.Unit{Model: "SLC16"}}, f.clk.Now())
	f.clk.Add(time.Minute)

	b := f.person("xena", f.admins)
	if x := apiDevice(t, b, far); !x.Internet || x.From != "from 192.0.2.7:40001 since 2026-12-06 10:00 UTC" {
		t.Fatalf("far: %+v", x)
	}
	if x := apiDevice(t, b, near); x.Internet || x.From != "from [2001:db8::8]:40002 since 2026-12-06 10:00 UTC" {
		t.Fatalf("near: %+v", x)
	}

	page := b.get("/d/" + far).Body.String()
	wantIn(t, page, "via Internet", "linked from 192.0.2.7:40001 since 2026-12-06 10:00 UTC")
	page = b.get("/d/" + near).Body.String()
	wantIn(t, page, "linked from [2001:db8::8]:40002 since 2026-12-06 10:00 UTC")
	wantNotIn(t, page, "via Internet")

	// Offline: the last address, and the unit's last word on the setting.
	f.reg.SetOffline(far, 1, f.clk.Now())
	if x := apiDevice(t, b, far); !x.Internet || x.From != "last from 192.0.2.7:40001" {
		t.Fatalf("far, offline: %+v", x)
	}
	wantIn(t, b.get("/d/"+far).Body.String(), "last linked from 192.0.2.7:40001", "via Internet")
	if w := b.get("/api/d/" + far); !strings.Contains(w.Body.String(), `"from":"last linked from 192.0.2.7:40001"`) {
		t.Fatalf("the device's API: %s", w.Body.String())
	}

	// Never linked: neither.
	never := f.device("unit-never", lab)
	if x := apiDevice(t, b, never); x.Internet || x.From != "" {
		t.Fatalf("never linked: %+v", x)
	}
}

// What units and people typed is shown as text: escaped in the pages, data in the JSON.
func TestStripEscapes(t *testing.T) {
	f := newFixture(t)
	evil := `<img src=x onerror=alert(1)>`
	lab := f.branch(evil, f.root, nil, nil, nil)
	err := f.db.Update("test", func(tx *store.Tx) error {
		b, _ := tx.Branch(lab)
		b.Note = evil
		return tx.Put(b)
	})
	if err != nil {
		t.Fatal(err)
	}
	d := f.device("unit-1", lab)
	f.reg.SetOnline(d, 1, "", link.Hello{Link: 1, Unit: link.Unit{Model: evil, Version: evil, Name: evil, FPGA: evil},
		Can: []string{evil}, Policy: map[string]string{evil: evil}}, f.clk.Now())
	f.reg.SetHealth(d, 1, link.Health{Card: evil, LogCard: evil,
		Links: []link.LinkState{{Mothership: evil, Error: evil}}}, f.clk.Now())

	b := f.person("vic", f.admins)
	u, _ := f.userByName("vic")
	fw := f.tag(u.ID, "fw", "#000000")
	f.portTags(u.ID, d, 1, fw)
	f.bookmark("vic", d, 1)
	c := f.constellation(u.ID, store.Constellation{Name: evil, Note: evil, Tags: []uint16{fw}, Scope: lab, Pinned: true})
	for _, p := range []string{"/", "/d/" + d, "/b/" + lab + "/edit", "/c", "/c/" + c, "/c/" + c + "/edit"} {
		w := b.get(p)
		wantStatus(t, w, http.StatusOK)
		wantNotIn(t, w.Body.String(), "<img src=x")
		wantIn(t, w.Body.String(), "&lt;img src=x onerror=alert(1)&gt;")
	}
	for _, p := range []string{"/api/d/" + d, "/api/tree/" + f.root, "/api/tree/" + lab,
		"/api/bookmarks", "/api/pinned", "/api/tree?q=unit"} {
		w := b.get(p)
		wantStatus(t, w, http.StatusOK)
		wantNotIn(t, w.Body.String(), "<img src=x")
	}
	// The colour goes into a style attribute as is (a checked #rrggbb).
	wantIn(t, stripOfPage(t, b.get("/").Body.String()), `style="--c: #2e86c1"`, `style="background:#000000;color:#ffffff"`)

	// The scripts put it all in as text.
	for _, name := range []string{"static/home.js", "static/mlogic.js", "static/windows.js", "static/alerts.js"} {
		js, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("} {
			if strings.Contains(string(js), bad) {
				t.Fatalf("%s uses %s", name, bad)
			}
		}
	}
	for _, name := range []string{"static/home.js", "static/windows.js"} {
		if js, _ := os.ReadFile(name); !strings.Contains(string(js), "textContent") {
			t.Fatalf("%s does not use textContent", name)
		}
	}
}

// While the link listener's refusals run high (50 or more in the last minute), Root's
// admins see a warning above the strip, with the busiest sources, on the front page;
// below that, or for other users, nothing.
func TestStripRefusalWarning(t *testing.T) {
	f := newFixture(t)
	lab := f.branch("Lab", f.root, nil, nil, nil)
	ops := f.group("ops")
	f.branch("Rack", lab, []string{ops}, nil, nil)
	stats := linkstats.RefusalStats{LastMinute: 60, Busiest: []string{"192.0.2.9", "2001:db8:1:2::/64"}}
	f.srv.LinkRefusals = func() linkstats.RefusalStats { return stats }
	const warning = "Link refusals running high: 60 in the last minute"

	admin, _ := f.admin("ada")
	w := admin.get("/")
	wantStatus(t, w, http.StatusOK)
	wantIn(t, w.Body.String(), warning, "192.0.2.9, 2001:db8:1:2::/64")
	other := f.person("otto", ops)
	wantNotIn(t, other.get("/").Body.String(), "Link refusals")

	stats.LastMinute = 49
	wantNotIn(t, admin.get("/").Body.String(), "Link refusals")
}

// A device's page shows what mothership would send the unit now: its database's and the
// tag database's versions and content hashes (12 hex digits), to compare with the unit's
// Mothership tab; the API gives the hashes whole.
func TestDevicePageShowsTheHashes(t *testing.T) {
	f := newFixture(t)
	lab := f.branch("Lab", f.root, nil, nil, nil)
	id := f.device("unit-1", lab)
	var db link.UnitDB
	var tg link.TagDB
	f.db.View(func(v *store.View) { db, tg = unitdb.Build(v, id, f.clk.Now()), unitdb.BuildTags(v, f.clk.Now()) })
	dbHash, tagsHash := unitdb.ContentHash(db), unitdb.TagsHash(tg)
	b := f.person("xena", f.admins)
	wantIn(t, b.get("/d/"+id).Body.String(),
		fmt.Sprintf("<tr><th>Unit database</th><td>version %d, hash <span class=\"mono\">%s</span></td></tr>", db.Version, dbHash[:12]),
		fmt.Sprintf("<tr><th>Tag database</th><td>version %d, hash <span class=\"mono\">%s</span></td></tr>", tg.Version, tagsHash[:12]))
	var dd struct {
		DB struct {
			Version uint64
			Hash    string
		} `json:"db"`
		Tags struct {
			Version uint64
			Hash    string
		} `json:"tags"`
	}
	if err := json.Unmarshal(b.get("/api/d/"+id).Body.Bytes(), &dd); err != nil || dd.DB.Hash != dbHash || dd.Tags.Hash != tagsHash {
		t.Fatalf("the API: %+v (%v)", dd, err)
	}
}

// A unit without db in its hello's can gets its database by the control message, without a
// hash and without the tag database: its page says so, and shows no hash it never gets.
func TestDevicePageOlderUnitDatabases(t *testing.T) {
	f := newFixture(t)
	p := f.portsUnit("unit-1", "use", "control", "port")
	var db link.UnitDB
	var tg link.TagDB
	f.db.View(func(v *store.View) { db, tg = unitdb.Build(v, p.id, f.clk.Now()), unitdb.BuildTags(v, f.clk.Now()) })
	page := f.person("ada", p.admins).get("/d/" + p.id).Body.String()
	wantIn(t, page,
		fmt.Sprintf("<tr><th>Unit database</th><td>version %d, by the control message, without a hash (this unit's version)</td></tr>", db.Version),
		"<tr><th>Tag database</th><td>not sent: this unit's version shows no tags</td></tr>")
	wantNotIn(t, page, unitdb.ContentHash(unitdb.WithoutTags(db))[:12], unitdb.ContentHash(db)[:12], unitdb.TagsHash(tg)[:12])
	var dd struct {
		DB struct {
			Hash    string
			Control bool
		} `json:"db"`
		Tags struct{ Hash string } `json:"tags"`
	}
	if err := json.Unmarshal(f.person("ada2", p.admins).get("/api/d/"+p.id).Body.Bytes(), &dd); err != nil ||
		dd.DB.Hash != "" || !dd.DB.Control || dd.Tags.Hash != "" {
		t.Fatalf("the API: %+v (%v)", dd, err)
	}
}
