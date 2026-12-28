// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/tags"
	"con-ng/console/internal/portops"
)

func (f *fixture) getBranch(id string) (store.Branch, bool) {
	var b store.Branch
	var ok bool
	f.db.View(func(v *store.View) { b, ok = v.Branch(id) })
	return b, ok
}

func (f *fixture) getDevice(id string) (store.Device, bool) {
	var d store.Device
	var ok bool
	f.db.View(func(v *store.View) { d, ok = v.Device(id) })
	return d, ok
}

func (f *fixture) branchByName(name string) (store.Branch, bool) {
	var out store.Branch
	var ok bool
	f.db.View(func(v *store.View) {
		for _, b := range v.Branches() {
			if b.Name == name {
				out, ok = b, true
			}
		}
	})
	return out, ok
}

// editForm is the edit form of a branch as it stands, to change a part of.
func editForm(b store.Branch) url.Values {
	v := url.Values{"name": {b.Name}, "note": {b.Note}, "color": {b.Color}, "parent": {b.Parent},
		"admins": b.Admins, "operators": b.Operators, "viewers": b.Viewers}
	return v
}

var codeRE = regexp.MustCompile(`[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}`)

// What the registry refuses reaches the user as 404 or 409 with a plain message, not 500
// with its own words.
func TestRegistryRefusals(t *testing.T) {
	for _, c := range []struct {
		err    error
		status int
	}{
		{fmt.Errorf("x: %w", registry.ErrNoDevice), http.StatusNotFound},
		{fmt.Errorf("x: %w", registry.ErrNoBranch), http.StatusNotFound},
		{fmt.Errorf("x: %w", registry.ErrNameTaken), http.StatusConflict},
		{fmt.Errorf("x: %w", registry.ErrBadName), http.StatusBadRequest},
	} {
		err := registryRefusal(c.err)
		if statusOf(err) != c.status || strings.HasPrefix(err.Error(), "x:") {
			t.Errorf("%v: %d %q", c.err, statusOf(err), err)
		}
	}
	if err := registryRefusal(errors.New("disk full")); statusOf(err) != http.StatusInternalServerError {
		t.Errorf("another error: %d", statusOf(err))
	}
}

func (f *fixture) deviceByName(name string) (store.Device, bool) {
	var d store.Device
	var ok bool
	f.db.View(func(v *store.View) { d, ok = v.DeviceByName(name) })
	return d, ok
}

func TestEditBranchNeedsAdmin(t *testing.T) {
	f := newFixture(t)
	ga, gop, gv := f.group("lab admins"), f.group("lab ops"), f.group("lab viewers")
	lab := f.branch("Lab", f.root, []string{ga}, []string{gop}, []string{gv})
	rack := f.branch("Rack", lab, nil, nil, nil)
	before, _ := f.getBranch(lab)

	for _, b := range []*browser{f.person("oscar", gop), f.person("vera", gv)} {
		wantStatus(t, b.get("/b/"+lab+"/edit"), http.StatusForbidden)
		changed := editForm(before)
		changed.Set("name", "Taken")
		wantStatus(t, b.post("/b/"+lab+"/edit", changed), http.StatusForbidden)
		wantStatus(t, b.post("/b/"+lab+"/new", url.Values{"name": {"Sub"}}), http.StatusForbidden)
		wantStatus(t, b.post("/b/"+rack+"/delete", url.Values{"confirm": {"yes"}}), http.StatusForbidden)
		// The tree offers them no management (no ⚙).
		if n, _ := getTree(t, b, lab); n.Admin {
			t.Fatalf("the tree offers a non-admin Lab's ⚙: %+v", n)
		}
	}
	if after, _ := f.getBranch(lab); after.Name != "Lab" {
		t.Fatal("a non-admin renamed the branch")
	}
	if _, ok := f.getBranch(rack); !ok {
		t.Fatal("a non-admin deleted a branch")
	}
	if _, ok := f.branchByName("Sub"); ok {
		t.Fatal("a non-admin made a branch")
	}

	// The branch's admin edits it, and its sub-branches, but not Root.
	a := f.person("alba", ga)
	if n, _ := getTree(t, a, lab); !n.Admin {
		t.Fatalf("the tree offers Lab's admin no ⚙: %+v", n)
	}
	w := a.get("/b/" + lab + "/edit")
	wantStatus(t, w, http.StatusOK)
	wantIn(t, w.Body.String(), "Lab", "lab admins", "lab ops", "lab viewers")
	wantStatus(t, a.get("/b/"+f.root+"/edit"), http.StatusForbidden)
	changed := editForm(before)
	changed.Set("name", "Laboratory")
	changed.Set("note", "Building 2, room 3")
	changed.Set("color", "#AA5500")
	changed.Set("pinned", "on") // a page of before
	changed["viewers"] = []string{gv, gop}
	wantRedirect(t, a.post("/b/"+lab+"/edit", changed), "/b/"+lab)
	after, _ := f.getBranch(lab)
	if after.Name != "Laboratory" || after.Note != "Building 2, room 3" || after.Color != "#aa5500" || after.Pinned ||
		len(after.Viewers) != 2 || after.Parent != f.root || len(after.Admins) != 1 || after.Admins[0] != ga {
		t.Fatalf("after the edit: %+v", after)
	}
	// A bad colour is refused and changes nothing.
	changed.Set("color", "red")
	changed.Set("name", "Other")
	w = a.post("/b/"+lab+"/edit", changed)
	wantStatus(t, w, http.StatusBadRequest)
	wantIn(t, w.Body.String(), "colour")
	if after, _ := f.getBranch(lab); after.Name != "Laboratory" {
		t.Fatal("a refused edit changed the name")
	}
	// The page has no box for "pinned": what is stored of it stays.
	wantNotIn(t, a.get("/b/"+lab+"/edit").Body.String(), "inned")
	if err := f.db.Update("test", func(tx *store.Tx) error {
		b, _ := tx.Branch(lab)
		b.Pinned = true
		return tx.Put(b)
	}); err != nil {
		t.Fatal(err)
	}
	wantRedirect(t, a.post("/b/"+lab+"/edit", editForm(after)), "/b/"+lab)
	if after, _ := f.getBranch(lab); !after.Pinned {
		t.Fatal("an edit dropped the stored pin")
	}
	r, _ := f.getBranch(rack)
	changed = editForm(r)
	changed.Set("name", "Rack 1")
	wantRedirect(t, a.post("/b/"+rack+"/edit", changed), "/b/"+rack)
}

// Editing Root's admin groups must leave somebody to manage mothership.
func TestEditRootKeepsAWayIn(t *testing.T) {
	f := newFixture(t)
	empty := f.group("empty")
	a := f.person("root1", f.admins)
	root, _ := f.getBranch(f.root)
	changed := editForm(root)
	changed["admins"] = []string{empty}
	w := a.post("/b/"+f.root+"/edit", changed)
	wantStatus(t, w, http.StatusConflict)
	wantIn(t, w.Body.String(), "Root&#39;s administrators")
	changed["admins"] = nil
	wantStatus(t, a.post("/b/"+f.root+"/edit", changed), http.StatusBadRequest)
	if after, _ := f.getBranch(f.root); len(after.Admins) != 1 || after.Admins[0] != f.admins {
		t.Fatalf("Root's admins changed: %v", after.Admins)
	}
	// With a member in the new group, the change is taken.
	f.addUser("root2", "pass two", []string{empty}, true)
	changed["admins"] = []string{empty}
	wantRedirect(t, a.post("/b/"+f.root+"/edit", changed), "/b/"+f.root)
	// Root has no parent to change.
	wantStatus(t, f.person("root2b", empty).post("/b/"+f.root+"/edit",
		func() url.Values {
			v := editForm(root)
			v["admins"] = []string{empty}
			v.Set("parent", f.root)
			return v
		}()),
		http.StatusBadRequest)
}

func TestMoveBranchCycleRefusedInUI(t *testing.T) {
	f := newFixture(t)
	a := f.branch("Alpha", f.root, nil, nil, nil)
	a1 := f.branch("Alpha-1", a, nil, nil, nil)
	b := f.branch("Bravo", f.root, nil, nil, nil)
	admin := f.person("root1", f.admins)

	before, _ := f.getBranch(a)
	for _, to := range []string{a1, a, store.NewID()} {
		changed := editForm(before)
		changed.Set("parent", to)
		changed.Set("name", "Renamed")
		w := admin.post("/b/"+a+"/edit", changed)
		// A parent that does not exist is refused as one without the right is.
		if to == a || to == a1 {
			wantStatus(t, w, http.StatusBadRequest)
		} else {
			wantStatus(t, w, http.StatusForbidden)
		}
		wantIn(t, w.Body.String(), `class="error"`, `value="Renamed"`) // the refusal, on the form as sent
		if after, _ := f.getBranch(a); after.Parent != f.root || after.Name != "Alpha" {
			t.Fatalf("the refused move changed the branch: %+v", after)
		}
	}
	if x, _ := f.getBranch(a1); x.Parent != a {
		t.Fatal("the tree changed")
	}
	// A real move, with a rename in the same form.
	changed := editForm(before)
	changed.Set("parent", b)
	changed.Set("name", "Alpha moved")
	wantRedirect(t, admin.post("/b/"+a+"/edit", changed), "/b/"+a)
	if after, _ := f.getBranch(a); after.Parent != b || after.Name != "Alpha moved" {
		t.Fatalf("after the move: %+v", after)
	}

	// An admin of a branch cannot move it under a branch where they are not admin.
	g := f.group("alpha admins")
	c := f.branch("Charlie", f.root, []string{g}, nil, nil)
	c1 := f.branch("Charlie-1", c, nil, nil, nil)
	ca := f.person("cara", g)
	x, _ := f.getBranch(c1)
	changed = editForm(x)
	changed.Set("parent", b)
	wantStatus(t, ca.post("/b/"+c1+"/edit", changed), http.StatusForbidden)
	if after, _ := f.getBranch(c1); after.Parent != c {
		t.Fatal("moved without the right on the target")
	}
}

func TestNewAndDeleteBranch(t *testing.T) {
	f := newFixture(t)
	admin := f.person("root1", f.admins)
	wantRedirect(t, admin.post("/b/"+f.root+"/new", url.Values{"name": {"Lab"}}), "/b/"+f.root)
	lab, ok := f.branchByName("Lab")
	if !ok || lab.Parent != f.root {
		t.Fatalf("the new branch %+v %v", lab, ok)
	}
	wantStatus(t, admin.post("/b/"+f.root+"/new", url.Values{"name": {"  "}}), http.StatusBadRequest)

	d := f.device("unit-1", lab.ID)
	sure := url.Values{"confirm": {"yes"}}
	wantStatus(t, admin.post("/b/"+lab.ID+"/delete", url.Values{}), http.StatusBadRequest) // not confirmed
	wantStatus(t, admin.post("/b/"+lab.ID+"/delete", sure), http.StatusBadRequest)         // not empty
	if err := f.reg.RemoveDevice("test", d); err != nil {
		t.Fatal(err)
	}
	wantRedirect(t, admin.post("/b/"+lab.ID+"/delete", sure), "/b/"+f.root)
	if _, ok := f.getBranch(lab.ID); ok {
		t.Fatal("not deleted")
	}
	wantStatus(t, admin.post("/b/"+f.root+"/delete", sure), http.StatusBadRequest)
	if _, ok := f.getBranch(f.root); !ok {
		t.Fatal("Root deleted")
	}
}

func TestMoveDevice(t *testing.T) {
	f := newFixture(t)
	ga, gb := f.group("a admins"), f.group("b admins")
	a := f.branch("Alpha", f.root, []string{ga, gb}, nil, nil)
	b := f.branch("Bravo", f.root, []string{ga}, nil, []string{gb})
	d := f.device("unit-1", a)

	// An admin of the device's branch only (viewer of the target) may not move it there.
	wantStatus(t, f.person("bob", gb).post("/d/"+d+"/move", url.Values{"branch": {b}}), http.StatusForbidden)
	if x, _ := f.getDevice(d); x.Branch != a {
		t.Fatal("moved without the right")
	}
	admin := f.person("amy", ga)
	w := admin.get("/d/" + d)
	wantIn(t, w.Body.String(), `action="/d/`+d+`/move"`, "Root › Bravo")
	wantRedirect(t, admin.post("/d/"+d+"/move", url.Values{"branch": {b}}), "/d/"+d)
	if x, _ := f.getDevice(d); x.Branch != b {
		t.Fatal("not moved")
	}
}

// The branch's page no longer adds a device: that is the Devices page's.
func TestBranchPageHasNoAddDevice(t *testing.T) {
	f := newFixture(t)
	admin, _ := f.admin("alba")
	lab := f.branch("Lab", f.root, []string{f.admins}, nil, nil)
	w := admin.get("/b/" + lab + "/edit")
	wantStatus(t, w, http.StatusOK)
	wantNotIn(t, w.Body.String(), "Add the device", `action="/b/`+lab+`/devices"`)
	wantStatus(t, admin.post("/b/"+lab+"/devices", url.Values{"name": {"unit-7"}}), http.StatusNotFound)
}

func TestRemoveDeviceNeedsOrigin(t *testing.T) {
	f := newFixture(t)
	gv := f.group("viewers")
	lab := f.branch("Lab", f.root, nil, nil, []string{gv})
	d := f.device("unit-1", lab)
	var dropped string
	f.reg.OnRemove = func(id string) { dropped = id }
	admin := f.person("root1", f.admins)
	sure := url.Values{"confirm": {"yes"}}

	for _, origin := range []string{"", "https://evil.test", "http://" + host, "null"} {
		wantStatus(t, admin.do("POST", "/d/"+d+"/remove", origin, sure), http.StatusForbidden)
	}
	wantStatus(t, f.person("vera", gv).post("/d/"+d+"/remove", sure), http.StatusForbidden)
	wantStatus(t, admin.post("/d/"+d+"/remove", url.Values{}), http.StatusBadRequest) // not confirmed
	if _, ok := f.getDevice(d); !ok || dropped != "" {
		t.Fatal("removed")
	}
	wantIn(t, admin.get("/d/"+d).Body.String(), `action="/d/`+d+`/remove"`, `name="confirm"`)
	wantRedirect(t, admin.post("/d/"+d+"/remove", sure), "/b/"+lab)
	if _, ok := f.getDevice(d); ok || dropped != d {
		t.Fatal("not removed, or its link not dropped")
	}
	wantStatus(t, admin.get("/d/"+d), http.StatusNotFound)

	// Every other change here needs our Origin too.
	for _, p := range []string{"/b/" + lab + "/edit", "/b/" + lab + "/new", "/b/" + lab + "/delete",
		"/devices", "/d/" + d + "/move"} {
		wantStatus(t, admin.do("POST", p, "https://evil.test", url.Values{"name": {"x"}, "confirm": {"yes"}}),
			http.StatusForbidden)
	}
}

// A new join code: for an admin of the device's branch, confirmed; it withdraws the
// certificate, drops the link and shows the code once, as adding a device does.
func TestNewJoinCode(t *testing.T) {
	f := newFixture(t)
	ga, gv := f.group("lab admins"), f.group("lab viewers")
	lab := f.branch("Lab", f.root, []string{ga}, nil, []string{gv})
	d := f.device("unit-1", lab)
	var dropped string
	f.reg.OnRemove = func(id string) { dropped = id }
	admin := f.person("alba", ga)
	sure := url.Values{"confirm": {"yes"}}

	wantStatus(t, f.person("vince", gv).post("/d/"+d+"/newcode", sure), http.StatusForbidden)
	w := admin.post("/d/"+d+"/newcode", url.Values{}) // not confirmed
	wantStatus(t, w, http.StatusBadRequest)
	wantIn(t, w.Body.String(), "Tick the box")
	wantStatus(t, admin.do("POST", "/d/"+d+"/newcode", "https://evil.test", sure), http.StatusForbidden)
	if x, _ := f.getDevice(d); !x.Enrolled || dropped != "" {
		t.Fatal("withdrawn without the right or the box")
	}
	wantStatus(t, admin.post("/d/"+store.NewID()+"/newcode", sure), http.StatusNotFound)

	wantIn(t, admin.get("/d/"+d).Body.String(), `action="/d/`+d+`/newcode"`, `name="confirm"`)
	w = admin.post("/d/"+d+"/newcode", sure)
	wantStatus(t, w, http.StatusOK)
	page := w.Body.String()
	code := codeRE.FindString(page)
	if code == "" {
		t.Fatalf("no code on the page:\n%s", page)
	}
	wantIn(t, page, "doas con-mothership join "+testLinkAddress+" unit-1 "+code+" "+testFingerprint)
	x, ok := f.getDevice(d)
	if !ok || x.Enrolled || x.CertSerial != "" || x.CodeHash == "" || x.Branch != lab || x.Name != "unit-1" || dropped != d {
		t.Fatalf("the device %+v %v, dropped %q", x, ok, dropped)
	}
	wantNotIn(t, admin.get("/d/"+d).Body.String(), code)
}

// A branch's admin who is not Root's admin is offered the groups they belong to and those
// already on the branch, not every group there is.
func TestBranchAdminSeesOwnGroupsOnly(t *testing.T) {
	f := newFixture(t)
	ga, gop, gother := f.group("lab admins"), f.group("lab ops"), f.group("their group")
	f.group("secret group")
	lab := f.branch("Lab", f.root, []string{ga}, []string{gop}, nil)
	a := f.person("alba", ga, gother)
	body := a.get("/b/" + lab + "/edit").Body.String()
	wantIn(t, body, "lab admins", "lab ops", "their group")
	wantNotIn(t, body, "secret group")

	root, _ := f.admin("root1")
	body = root.get("/b/" + lab + "/edit").Body.String()
	wantIn(t, body, "lab admins", "lab ops", "their group", "secret group")
}

// Renaming a device: for an admin of its branch; the strip and its page show the new name,
// and nothing else of it changes.
func TestRenameDevice(t *testing.T) {
	f := newFixture(t)
	ga, gv := f.group("lab admins"), f.group("lab viewers")
	lab := f.branch("Lab", f.root, []string{ga}, nil, []string{gv})
	d := f.device("unit-1", lab)
	f.device("unit-2", lab)
	var dropped string
	f.reg.OnRemove = func(id string) { dropped = id }
	admin := f.person("alba", ga)

	wantStatus(t, f.person("vince", gv).post("/d/"+d+"/rename", url.Values{"name": {"lab-1"}}), http.StatusForbidden)
	wantStatus(t, admin.do("POST", "/d/"+d+"/rename", "https://evil.test", url.Values{"name": {"lab-1"}}), http.StatusForbidden)
	for _, bad := range []string{"", "Lab-1", "lab 1", "<b>"} {
		wantStatus(t, admin.post("/d/"+d+"/rename", url.Values{"name": {bad}}), http.StatusBadRequest)
	}
	w := admin.post("/d/"+d+"/rename", url.Values{"name": {"unit-2"}})
	wantStatus(t, w, http.StatusConflict)
	wantIn(t, w.Body.String(), "There is already a device of that name.")
	wantStatus(t, admin.post("/d/"+store.NewID()+"/rename", url.Values{"name": {"lab-9"}}), http.StatusNotFound)
	if x, _ := f.getDevice(d); x.Name != "unit-1" {
		t.Fatalf("renamed without the right or to a refused name: %+v", x)
	}

	wantIn(t, admin.get("/d/"+d).Body.String(), `action="/d/`+d+`/rename"`, `value="unit-1"`)
	before, _ := f.getDevice(d)
	wantRedirect(t, admin.post("/d/"+d+"/rename", url.Values{"name": {"lab-1"}}), "/d/"+d)
	x, _ := f.getDevice(d)
	want := before
	want.Name = "lab-1"
	if !reflect.DeepEqual(x, want) || dropped != "" {
		t.Fatalf("after the rename %+v (want %+v), dropped %q", x, want, dropped)
	}
	var names []string
	n, _ := getTree(t, admin, lab)
	for _, x := range n.Units {
		names = append(names, x.Name)
	}
	if !slices.Contains(names, "lab-1") || slices.Contains(names, "unit-1") {
		t.Fatalf("the branch's devices after the rename %v", names)
	}
	wantIn(t, admin.get("/d/"+d).Body.String(), "<h2>lab-1 ")
}

// portRows is the device page's list of ports.
func portRows(t *testing.T, body string) string {
	t.Helper()
	i := strings.Index(body, `<section id="ports"`)
	if i < 0 {
		t.Fatalf("no ports section in the page:\n%s", body)
	}
	j := strings.Index(body[i:], "</section>")
	if j < 0 {
		t.Fatal("the ports section does not end")
	}
	return body[i : i+j]
}

// A device's page is drawn at once, without waiting on the unit: its ports section says
// the unit is being asked, and device.js fills the list from the ports API at once and
// every 5 s. The list gives each port the access the person's level allows (a viewer
// watches, an operator uses), for device.js's "watch" and "open" links.
func TestDevicePageDoesNotWaitForTheUnit(t *testing.T) {
	f := newFixture(t)
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	vera := f.person("vera", p.viewers)
	oscar := f.person("oscar", p.operators)

	w := vera.get("/d/" + p.id)
	wantStatus(t, w, http.StatusOK)
	rows := portRows(t, w.Body.String())
	wantIn(t, rows, `data-device="`+p.id+`"`, "Asking the unit for its ports")
	wantNotIn(t, rows, "<table", "could not be listed")
	wantIn(t, w.Body.String(), `src="`+static.URL("/static/device.js")+`"`)
	if a := p.units.requests(); len(a) != 0 {
		t.Fatalf("the page asked the unit %+v", a)
	}
	for _, c := range []struct {
		b    *browser
		want string
	}{{vera, "watch"}, {oscar, "use"}} {
		var ports []portops.Port
		w := c.b.get("/api/d/" + p.id + "/ports")
		wantStatus(t, w, http.StatusOK)
		if err := json.Unmarshal(w.Body.Bytes(), &ports); err != nil {
			t.Fatal(err)
		}
		if len(ports) != 2 || ports[0].Access != c.want || ports[1].Access != c.want {
			t.Fatalf("the list gives %+v, want each at %s", ports, c.want)
		}
	}

	// A unit that does not answer (a half-dead link) holds up nothing of the page.
	slow := &slowUnits{release: make(chan struct{})}
	defer close(slow.release)
	f.srv.Units = slow
	got := make(chan int, 1)
	go func() { got <- oscar.get("/d/" + p.id).Code }()
	select {
	case code := <-got:
		if code != http.StatusOK {
			t.Fatalf("status %d", code)
		}
	case <-time.After(wsWait):
		t.Fatal("the page waited on the unit")
	}
}

// A unit whose version has no port streams (its hello's can lacks port): its ports are
// "not offered by this unit&#39;s version", no terminal links, nothing asked, no error.
func TestDevicePageOlderUnit(t *testing.T) {
	f := newFixture(t)
	p := f.portsUnit("unit-1", "", "control")
	w := f.person("ada", p.admins).get("/d/" + p.id)
	wantStatus(t, w, http.StatusOK)
	rows := portRows(t, w.Body.String())
	wantIn(t, rows, "not offered by this unit&#39;s version")
	wantNotIn(t, rows, "/p/1", ">open<", ">watch<", "could not be listed")
	if a := p.units.requests(); len(a) != 0 {
		t.Fatalf("an older unit was asked %+v", a)
	}
	wantStatus(t, f.person("ada2", p.admins).get("/api/d/"+p.id+"/ports"), http.StatusConflict)
}

// The unit's policy caps what the page offers: watch links only under watch, none under
// none; a policy that is not one is taken as the closed policy, and shown as such.
func TestDevicePageWithinThePolicy(t *testing.T) {
	f := newFixture(t)
	watch := f.portsUnit("unit-w", "watch", "control", "port", "manage")
	none := f.portsUnit("unit-n", "none", "control", "port", "manage")
	bad := f.portsUnit("unit-b", "use", "control", "port", "manage")
	l := f.reg.Live(bad.id)
	h := *l.Hello
	h.Policy = map[string]string{"ports": "all", "shell": "on"}
	f.reg.SetOnline(bad.id, 2, "192.0.2.50:40000", h, f.clk.Now())
	ada := f.person("ada", watch.admins, none.admins, bad.admins)

	rows := portRows(t, ada.get("/d/"+watch.id).Body.String())
	wantIn(t, rows, "this unit&#39;s policy lets mothership only watch its ports", "Asking the unit for its ports")
	var ports []portops.Port
	if err := json.Unmarshal(ada.get("/api/d/"+watch.id+"/ports").Body.Bytes(), &ports); err != nil {
		t.Fatal(err)
	}
	if len(ports) == 0 || ports[0].Access != "watch" {
		t.Fatalf("under watch the list gives %+v", ports)
	}

	for _, d := range []string{none.id, bad.id} {
		body := ada.get("/d/" + d).Body.String()
		rows := portRows(t, body)
		wantIn(t, rows, "this unit&#39;s policy offers no ports to mothership")
		wantNotIn(t, rows, "/p/1", ">open<", ">watch<")
		wantIn(t, rows, `asking" hidden`) // nothing to ask: the reason alone
	}
	body := ada.get("/d/" + bad.id).Body.String()
	wantIn(t, body, "ports: none", "not a policy", "the closed policy")
	wantNotIn(t, body, "ports: all")
}

// An offline unit's ports are not asked for.
func TestDevicePageOfflineUnit(t *testing.T) {
	f := newFixture(t)
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	f.reg.SetOffline(p.id, 1, f.clk.Now())
	rows := portRows(t, f.person("oscar", p.operators).get("/d/"+p.id).Body.String())
	wantIn(t, rows, "the unit is offline")
	wantNotIn(t, rows, "/p/1")
	if a := p.units.requests(); len(a) != 0 {
		t.Fatalf("an offline unit was asked %+v", a)
	}
}

// portTagsOf is the device page's section of port tags.
func portTagsOf(t *testing.T, body string) string {
	t.Helper()
	i := strings.Index(body, `<section id="porttags"`)
	if i < 0 {
		t.Fatalf("no port tags section in the page:\n%s", body)
	}
	j := strings.Index(body[i:], "</section>")
	if j < 0 {
		t.Fatal("the port tags section does not end")
	}
	return body[i : i+j]
}

// A port's tags show on the device's page as chips to all who see the device; the admins
// of its branch (not only Root's) set them with a picker of up to 16, its operators do not.
func TestPortTagsOnDevicePage(t *testing.T) {
	f := newFixture(t)
	ga, gop := f.group("lab admins"), f.group("lab operators")
	lab := f.branch("Lab", f.root, []string{ga}, []string{gop}, nil)
	d := f.device("unit-1", lab)
	hidden := f.device("unit-9", f.root)
	_, rootID := f.admin("root1")
	var ids []uint16
	for i := 1; i <= 17; i++ {
		ids = append(ids, f.tag(rootID, fmt.Sprintf("tag%02d", i), "#ffee00"))
	}
	f.tag(rootID, "firewall", "#c0392b")
	fw, _ := f.tagByName("firewall")
	alba := f.person("alba", ga)
	oscar := f.person("oscar", gop)
	picker, set := "/d/"+d+"/tags", "/d/"+d+"/tags"
	form := func(port string, tagIDs ...uint16) url.Values {
		v := url.Values{"port": {port}}
		for _, id := range tagIDs {
			v.Add("tag", fmt.Sprint(id))
		}
		return v
	}
	portTags := func(n int) []uint16 {
		x, _ := f.getDevice(d)
		return x.PortTags[n]
	}

	// A branch admin has no Tags page, but tags the ports of the branch's devices.
	wantStatus(t, alba.get("/tags"), http.StatusForbidden)
	w := alba.get(picker + "?port=3")
	wantStatus(t, w, http.StatusOK)
	wantIn(t, w.Body.String(), "Tags of port 3", `name="tag" value="`+fmt.Sprint(fw.ID)+`"`, "at most 8 tags",
		`style="background:#c0392b;color:#ffffff"`)
	wantRedirect(t, alba.post(set, form("3", fw.ID, ids[0])), "/d/"+d)
	if got := portTags(3); len(got) != 2 {
		t.Fatalf("port 3 carries %v", got)
	}
	sec := portTagsOf(t, alba.get("/d/"+d).Body.String())
	wantIn(t, sec, ">firewall<", ">tag01<", `style="background:#c0392b;color:#ffffff"`,
		`style="background:#ffee00;color:#000000"`, `href="/d/`+d+`/tags?port=3"`)
	// The picker shows what the port carries.
	wantIn(t, alba.get(picker+"?port=3").Body.String(), `value="`+fmt.Sprint(fw.ID)+`" checked`)

	// The 9th tag on a port is refused, with its message, and the port keeps its tags.
	w = alba.post(set, form("3", ids[:9]...))
	wantStatus(t, w, http.StatusBadRequest)
	wantIn(t, w.Body.String(), "A port carries at most 8 tags (9 were given).")
	if strings.Count(w.Body.String(), " checked") != 9 {
		t.Fatal("the picker lost what was ticked")
	}
	if got := portTags(3); len(got) != 2 {
		t.Fatalf("after the refusal port 3 carries %v", got)
	}
	wantRedirect(t, alba.post(set, form("3", ids[:8]...)), "/d/"+d)
	if got := portTags(3); len(got) != 8 {
		t.Fatalf("port 3 carries %v, want 8", got)
	}

	// Other refusals.
	for _, c := range []struct {
		form url.Values
		msg  string
	}{
		{form("49", fw.ID), "There is no port 49 (ports are 1 to 48)."},
		{form("0", fw.ID), "There is no port 0 (ports are 1 to 48)."},
		{form("x", fw.ID), "The port is a number from 1 to 48."},
		{form("4", 9999), "There is no tag with the id 9999."},
		{url.Values{"port": {"4"}, "tag": {"nope"}}, "There is no such tag."},
	} {
		w := alba.post(set, c.form)
		wantStatus(t, w, http.StatusBadRequest)
		wantIn(t, w.Body.String(), c.msg)
	}
	wantStatus(t, alba.get(picker+"?port=49"), http.StatusBadRequest)
	if got := portTags(4); len(got) != 0 {
		t.Fatalf("port 4 carries %v after refusals", got)
	}

	// An operator sees the chips, and changes nothing.
	sec = portTagsOf(t, oscar.get("/d/"+d).Body.String())
	wantIn(t, sec, ">tag08<")
	wantNotIn(t, sec, "/tags?port=")
	wantStatus(t, oscar.get(picker+"?port=3"), http.StatusForbidden)
	wantStatus(t, oscar.post(set, form("3")), http.StatusForbidden)
	// Nor does a page of another site, or anyone on a device they cannot see.
	wantStatus(t, alba.do("POST", set, "https://evil.test", form("3")), http.StatusForbidden)
	wantStatus(t, alba.get("/d/"+hidden+"/tags?port=1"), http.StatusNotFound)
	wantStatus(t, alba.post("/d/"+hidden+"/tags", form("1", fw.ID)), http.StatusNotFound)
	if got := portTags(3); len(got) != 8 {
		t.Fatalf("port 3 carries %v", got)
	}

	// No tag ticked: the port's tags are removed.
	wantRedirect(t, alba.post(set, form("3")), "/d/"+d)
	if got := portTags(3); len(got) != 0 {
		t.Fatalf("port 3 still carries %v", got)
	}
}

// The device page lists every port of the unit (its hello's count), tagged or not, and a
// port beyond them that carries tags.
func TestPortTagsRows(t *testing.T) {
	f := newFixture(t)
	ga := f.group("lab admins")
	lab := f.branch("Lab", f.root, []string{ga}, nil, nil)
	d := f.device("unit-1", lab)
	_, rootID := f.admin("root1")
	id := f.tag(rootID, "web", "#000080")
	alba := f.person("alba", ga)

	// Not linked since mothership started, no tags on its ports: a port is chosen by number.
	sec := portTagsOf(t, alba.get("/d/"+d).Body.String())
	wantIn(t, sec, "No port carries a tag.", `action="/d/`+d+`/tags"`, `name="port"`)

	f.online(d, 1, link.Unit{Model: "SLC16", Ports: 16})
	if err := tags.SetPortTags(f.db, rootID, d, 20, []uint16{id}); err != nil {
		t.Fatal(err)
	}
	sec = portTagsOf(t, alba.get("/d/"+d).Body.String())
	for _, n := range []int{1, 16, 20} {
		wantIn(t, sec, fmt.Sprintf(`href="/d/%s/tags?port=%d"`, d, n))
	}
	wantNotIn(t, sec, `tags?port=17"`, "No port carries a tag.")
	wantIn(t, sec, `style="background:#000080;color:#ffffff"`)
}
