// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"con-ng/console/internal/mship/link"
)

// The Devices page lists the units the person may see, by name, with the branch's path;
// a unit of a branch the person has no level on is not there.
func TestDevicesList(t *testing.T) {
	f := newFixture(t)
	gl, go2 := f.group("lab viewers"), f.group("other viewers")
	lab := f.branch("Lab", f.root, nil, nil, []string{gl})
	rack := f.branch("Rack 1", lab, nil, nil, nil)
	other := f.branch("Other", f.root, nil, nil, []string{go2})
	f.device("zulu", rack)
	f.device("alpha", lab)
	hidden := f.device("secret", other)
	on := f.device("mid", lab)
	f.online(on, f.reg.NextConn(), link.Unit{Model: "SLC16", Ports: 16, Version: "0.1.0-test19", Bank: 2})

	b := f.person("vince", gl)
	w := b.get("/devices")
	wantStatus(t, w, http.StatusOK)
	page := w.Body.String()
	wantIn(t, page, `href="/d/`+on+`"`, "Root › Lab › Rack 1", "Root › Lab", "SLC16", "0.1.0-test19", "online")
	wantNotIn(t, page, "secret", hidden, "Other")
	if a, m, z := strings.Index(page, ">alpha<"), strings.Index(page, ">mid<"), strings.Index(page, ">zulu<"); !(a > 0 && a < m && m < z) {
		t.Fatalf("not sorted by name (%d %d %d):\n%s", a, m, z, page)
	}
	// A viewer administers nothing: no Add a unit.
	wantNotIn(t, page, `action="/devices"`)
	wantRedirect(t, f.browser("192.0.2.77").get("/devices"), "/login")
}

// A unit runs from a bank; an ACM7000 from a volume of its flash.
func TestBankOrVolume(t *testing.T) {
	for n, want := range map[int][2]string{2: {"<td>2</td>", "v1, bank 2<"}, 3: {"<td>volume 3</td>", "v1, volume 3<"}, 0: {"<td>0</td>", "v1<"}} {
		f := newFixture(t)
		id := f.device("unit", f.root)
		f.online(id, f.reg.NextConn(), link.Unit{Model: "M", Version: "v1", Bank: n})
		b, _ := f.admin("alice")
		wantIn(t, b.get("/devices").Body.String(), want[0])
		wantIn(t, b.get("/d/"+id).Body.String(), want[0], want[1])
	}
}

func TestAddUnitDefaultsToRoot(t *testing.T) {
	f := newFixture(t)
	admin, _ := f.admin("alba")
	w := admin.get("/devices")
	wantIn(t, w.Body.String(), `action="/devices"`, `name="branch"`, `name="name"`)

	for _, bad := range []string{"", "Unit-7", "unit 7", "<b>"} {
		wantStatus(t, admin.post("/devices", url.Values{"name": {bad}}), http.StatusBadRequest)
	}
	w = admin.post("/devices", url.Values{"name": {"unit-7"}}) // no branch: Root
	wantStatus(t, w, http.StatusOK)
	page := w.Body.String()
	code := codeRE.FindString(page)
	if code == "" {
		t.Fatalf("no code on the page:\n%s", page)
	}
	wantIn(t, page, testLinkAddress, testFingerprint,
		"doas con-mothership join "+testLinkAddress+" unit-7 "+code+" "+testFingerprint+"</pre>\n<p>"+JoinOpengear+"</p>",
		"<th>Mothership's address</th>", "<th>This unit's name there</th>", "<th>Join code</th>", "<th>CA fingerprint</th>")
	wantNotIn(t, strings.ToLower(page), "enrol")
	d, ok := f.deviceByName("unit-7")
	if !ok || d.Branch != f.root || d.Enrolled || d.CodeHash == "" || strings.Contains(d.CodeHash, code) {
		t.Fatalf("the device %+v %v", d, ok)
	}
	// Shown once: nowhere to be read again.
	for _, p := range []string{"/d/" + d.ID, "/", "/devices", "/api/tree/" + f.root, "/api/d/" + d.ID} {
		w := admin.get(p)
		wantStatus(t, w, http.StatusOK)
		wantNotIn(t, w.Body.String(), code)
	}
	wantStatus(t, admin.post("/devices", url.Values{"name": {"unit-7"}}), http.StatusConflict)
	// Into a named branch.
	lab := f.branch("Lab", f.root, []string{f.admins}, nil, nil)
	wantStatus(t, admin.post("/devices", url.Values{"name": {"unit-8"}, "branch": {lab}}), http.StatusOK)
	if d, _ := f.deviceByName("unit-8"); d.Branch != lab {
		t.Fatalf("unit-8 in %q", d.Branch)
	}
}

func TestAddUnitNeedsAdminOfBranch(t *testing.T) {
	f := newFixture(t)
	ga, go2, gv := f.group("lab admins"), f.group("lab operators"), f.group("lab viewers")
	lab := f.branch("Lab", f.root, []string{ga}, []string{go2}, []string{gv})
	other := f.branch("Other", f.root, nil, nil, nil) // none of them may see it
	admin, op, viewer := f.person("alba", ga), f.person("oscar", go2), f.person("vince", gv)

	wantStatus(t, op.post("/devices", url.Values{"name": {"unit-7"}, "branch": {lab}}), http.StatusForbidden)
	wantStatus(t, viewer.post("/devices", url.Values{"name": {"unit-7"}, "branch": {lab}}), http.StatusForbidden)
	// An admin of Lab is not one of Root, which an empty branch means.
	wantStatus(t, admin.post("/devices", url.Values{"name": {"unit-7"}}), http.StatusForbidden)
	// A branch the person may not see is answered as one that does not exist.
	missing := admin.post("/devices", url.Values{"name": {"unit-7"}, "branch": {"nosuch"}})
	wantStatus(t, missing, http.StatusNotFound)
	unseen := admin.post("/devices", url.Values{"name": {"unit-7"}, "branch": {other}})
	wantStatus(t, unseen, http.StatusNotFound)
	if a, b := missing.Body.String(), unseen.Body.String(); a != b {
		t.Fatalf("an unseen branch is answered otherwise than a missing one:\n%s\n---\n%s", b, a)
	}
	if _, ok := f.deviceByName("unit-7"); ok {
		t.Fatal("a device was added without the right")
	}
	// The page offers an admin of Lab only Lab, selected; the operator no form.
	page := admin.get("/devices").Body.String()
	wantIn(t, page, `action="/devices"`, `<option value="`+lab+`" selected>Root › Lab</option>`)
	wantNotIn(t, page, `<option value="`+f.root+`"`)
	wantNotIn(t, op.get("/devices").Body.String(), `action="/devices"`)
	wantStatus(t, admin.post("/devices", url.Values{"name": {"unit-7"}, "branch": {lab}}), http.StatusOK)
}

// The device page's Branch pull-down lists the branches the person administers (the
// current one selected), only for those who may move the unit; a move shows in the tree.
func TestDeviceBranchPullDown(t *testing.T) {
	f := newFixture(t)
	ga, gb, go2 := f.group("a admins"), f.group("b admins"), f.group("a operators")
	a := f.branch("Alpha", f.root, []string{ga, gb}, []string{go2}, nil)
	b := f.branch("Bravo", f.root, []string{ga}, nil, nil)
	c := f.branch("Charlie", f.root, []string{gb}, nil, nil)
	d := f.treeUnit("unit-1", a, nPorts(2)...)

	admin, op := f.person("amy", ga), f.person("oscar", go2)
	page := admin.get("/d/" + d).Body.String()
	wantIn(t, page, `action="/d/`+d+`/move"`, `<select name="branch">`,
		`<option value="`+a+`" selected>Root › Alpha</option>`, `<option value="`+b+`">Root › Bravo</option>`)
	wantNotIn(t, page, `value="`+c+`"`, `value="`+f.root+`"`)
	wantNotIn(t, op.get("/d/"+d).Body.String(), `action="/d/`+d+`/move"`)

	wantRedirect(t, admin.post("/d/"+d+"/move", url.Values{"branch": {b}}), "/d/"+d)
	if x, _ := f.getDevice(d); x.Branch != b {
		t.Fatal("not moved")
	}
	if n, _ := getTree(t, admin, a); len(n.Units) != 0 {
		t.Fatalf("still in Alpha: %+v", n.Units)
	}
	n, _ := getTree(t, admin, b)
	if len(n.Units) != 1 || n.Units[0].ID != d || len(n.Units[0].Ports) != 2 {
		t.Fatalf("Bravo's units %+v", n.Units)
	}
	// Not into a branch the person does not administer.
	wantStatus(t, admin.post("/d/"+d+"/move", url.Values{"branch": {c}}), http.StatusForbidden)
}
