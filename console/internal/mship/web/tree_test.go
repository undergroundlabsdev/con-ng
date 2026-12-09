// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/mship/bookmarks"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/portops"
)

// The tree's and the filter's answers, as the page reads them.
type tPort struct {
	N          int    `json:"n"`
	Name       string `json:"name"`
	Label      string `json:"label"`
	State      string `json:"state"`
	Alert      bool   `json:"alert"`
	Access     string `json:"access"`
	Tags       []struct{ Name, Color, Ink string }
	Bookmarked bool `json:"bookmarked"`
}

type tNode struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Color    string `json:"color"`
	PathOnly bool   `json:"path_only"`
	Admin    bool   `json:"admin"`
	Note     string `json:"note"`
	Branches []struct {
		ID, Name, Color, Count string
		PathOnly               bool `json:"path_only"`
		Admin                  bool `json:"admin"`
	}
	Constellations []struct{ ID, Name, Count string }
	Units          []tUnit
}

type tUnit struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Online   bool    `json:"online"`
	Since    string  `json:"since"`
	Answered bool    `json:"answered"`
	Ports    []tPort `json:"ports"`
}

type tFilter struct {
	Matches []struct {
		Path []struct{ ID, Name string }
		Unit struct{ ID, Name string }
		Port tPort
	}
	More bool   `json:"more"`
	Note string `json:"note"`
}

// treeUnits stands for the units behind the links: the fake units, recording which
// device each ports request went to, with one device (slow) whose unit answers only once
// release is closed.
type treeUnits struct {
	Units
	slow    string
	release chan struct{}
	mu      sync.Mutex
	asked   []string
}

func (u *treeUnits) Control(deviceID string, req link.Msg) (link.Msg, error) {
	u.mu.Lock()
	u.asked = append(u.asked, deviceID)
	u.mu.Unlock()
	if deviceID == u.slow {
		<-u.release
		return link.Msg{}, errors.New("too late")
	}
	return u.Units.Control(deviceID, req)
}

func (u *treeUnits) devices() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.asked)
}

// treeUnitsOf puts treeUnits before the fixture's fake units (made if there are none).
func (f *fixture) treeUnitsOf() *treeUnits {
	if tu, ok := f.srv.Units.(*treeUnits); ok {
		return tu
	}
	fu, ok := f.srv.Units.(*fakeUnits)
	if !ok {
		fu = newFakeUnits(f.t)
	}
	tu := &treeUnits{Units: fu, release: make(chan struct{})}
	f.t.Cleanup(func() {
		if tu.slow != "" {
			close(tu.release)
		}
	})
	f.srv.Units = tu
	return tu
}

// treeUnit is a device in the branch, online with a unit that offers its ports to
// mothership up to manage and answers a ports request with the ports given.
func (f *fixture) treeUnit(name, branch string, ports ...portops.Port) string {
	f.t.Helper()
	id := f.device(name, branch)
	policy := map[string]string{"ports": "manage", "shell": "on", "updates": "off", "restore": "off", "admin": "off"}
	f.reg.SetOnline(id, f.reg.NextConn(), "192.0.2.50:40000", link.Hello{Link: 1, Can: []string{"control", "port", "manage"},
		Policy: policy, Unit: link.Unit{Model: "SLC16", Ports: len(ports), Version: "0.1.0-test19", Bank: 2}}, f.clk.Now())
	fu := f.treeUnitsOf().Units.(*fakeUnits)
	fu.mu.Lock()
	fu.ports[id] = ports
	fu.mu.Unlock()
	return id
}

// nPorts is n unnamed idle ports, each giving manage.
func nPorts(n int) []portops.Port {
	var out []portops.Port
	for i := 1; i <= n; i++ {
		out = append(out, portops.Port{N: i, State: "idle", Access: "manage"})
	}
	return out
}

func getTree(t *testing.T, b *browser, id string) (tNode, string) {
	t.Helper()
	w := b.get("/api/tree/" + id)
	if w.Code != 200 {
		t.Fatalf("/api/tree/%s: %d %s", id, w.Code, w.Body)
	}
	var n tNode
	if err := json.Unmarshal(w.Body.Bytes(), &n); err != nil {
		t.Fatal(err)
	}
	return n, w.Body.String()
}

func getFilter(t *testing.T, b *browser, q string) tFilter {
	t.Helper()
	w := b.get("/api/tree?q=" + url.QueryEscape(q))
	if w.Code != 200 {
		t.Fatalf("filter %q: %d %s", q, w.Code, w.Body)
	}
	var out tFilter
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Matches == nil {
		t.Fatalf("filter %q: matches not a list: %s", q, w.Body)
	}
	return out
}

// matchesOf is a filter's matches as "UNIT:N".
func matchesOf(f tFilter) []string {
	var out []string
	for _, m := range f.Matches {
		out = append(out, fmt.Sprintf("%s:%d", m.Unit.Name, m.Port.N))
	}
	return out
}

func TestTreeRoot(t *testing.T) {
	f := newFixture(t)
	b, uid := f.admin("root1")
	dc := f.branch("Datacenters", f.root, nil, nil, nil)
	ports := []portops.Port{{N: 1, Name: "core-sw1", State: "up", Access: "manage"}, {N: 2, State: "idle", Access: "manage"}}
	ports[0].Alert.Count = 1
	id := f.treeUnit("slc16", f.root, ports...)
	f.treeUnit("dc-1", dc, nPorts(3)...)
	off := f.treeUnit("dc-2", dc, nPorts(2)...)
	f.reg.SetOffline(off, f.reg.NextConn()-1, f.clk.Now())
	lb := f.tag(uid, "Load Balancers", "#2e86c1")
	f.portTags(uid, id, 1, lb)
	cRoot := f.constellation(uid, store.Constellation{Name: "Load Balancers", Tags: []uint16{lb}})
	f.constellation(uid, store.Constellation{Name: "DC only", Tags: []uint16{lb}, Scope: dc})
	if err := bookmarks.Set(f.db, uid, id, 2, true); err != nil {
		t.Fatal(err)
	}

	n, raw := getTree(t, b, f.root)
	if n.ID != f.root || n.Name != "Root" || n.PathOnly || !n.Admin || !colorRE.MatchString(n.Color) {
		t.Fatalf("node %+v", n)
	}
	if len(n.Branches) != 1 || n.Branches[0].ID != dc || n.Branches[0].Name != "Datacenters" ||
		n.Branches[0].PathOnly || n.Branches[0].Count != "3/5" || !colorRE.MatchString(n.Branches[0].Color) {
		t.Fatalf("branches %+v", n.Branches)
	}
	if len(n.Constellations) != 1 || n.Constellations[0].ID != cRoot || n.Constellations[0].Name != "Load Balancers" ||
		n.Constellations[0].Count != "1 port" {
		t.Fatalf("constellations %+v", n.Constellations)
	}
	if len(n.Units) != 1 {
		t.Fatalf("units %+v", n.Units)
	}
	u := n.Units[0]
	if u.ID != id || u.Name != "slc16" || !u.Online || !u.Answered || u.Since != "2026-12-06 10:00 UTC" || len(u.Ports) != 2 {
		t.Fatalf("unit %+v", u)
	}
	p1, p2 := u.Ports[0], u.Ports[1]
	if p1.N != 1 || p1.Name != "core-sw1" || p1.Label != "slc16 – core-sw1 (1)" || p1.State != "up" || !p1.Alert ||
		p1.Access != "manage" || p1.Bookmarked || len(p1.Tags) != 1 || p1.Tags[0].Name != "Load Balancers" ||
		p1.Tags[0].Color != "#2e86c1" || p1.Tags[0].Ink == "" {
		t.Fatalf("port 1 %+v", p1)
	}
	if p2.N != 2 || p2.Name != "" || p2.Label != "slc16 – port 2 (2)" || p2.State != "idle" || p2.Alert || !p2.Bookmarked {
		t.Fatalf("port 2 %+v", p2)
	}
	if !strings.Contains(raw, `"tags":[]`) {
		t.Fatalf("a port's tags not an empty list: %s", raw)
	}
	// Datacenters' node lists its units and its constellation; a missing branch is 404.
	d, _ := getTree(t, b, dc)
	if len(d.Units) != 2 || len(d.Constellations) != 1 || d.Constellations[0].Name != "DC only" || len(d.Branches) != 0 {
		t.Fatalf("Datacenters %+v", d)
	}
	if w := b.get("/api/tree/nosuch"); w.Code != 404 {
		t.Fatalf("missing branch: %d", w.Code)
	}
	if w := f.browser("198.51.100.9").get("/api/tree/" + f.root); w.Code != 401 {
		t.Fatalf("logged out: %d", w.Code)
	}
}

// A person with rights on Root › A › B only sees Root and A as the way there: names, no
// units, no constellations, no colour, no admin; B in full. A branch beside them is not
// there for them, and no unit they cannot see is asked.
func TestTreePathOnly(t *testing.T) {
	f := newFixture(t)
	_, uid := f.admin("root1")
	viewers := f.group("b viewers")
	a := f.branch("A", f.root, nil, nil, nil)
	bb := f.branch("B", a, nil, nil, []string{viewers})
	c := f.branch("C", f.root, nil, nil, nil)
	inRoot := f.treeUnit("root-unit", f.root, nPorts(2)...)
	inA := f.treeUnit("a-unit", a, nPorts(2)...)
	inB := f.treeUnit("b-unit", bb, nPorts(2)...)
	f.treeUnit("c-unit", c, nPorts(2)...)
	tg := f.tag(uid, "web", "#ffee00")
	f.portTags(uid, inRoot, 1, tg)
	f.portTags(uid, inA, 1, tg)
	f.constellation(uid, store.Constellation{Name: "Everywhere", Tags: []uint16{tg}})
	f.constellation(uid, store.Constellation{Name: "In A", Tags: []uint16{tg}, Scope: a})
	vera := f.person("vera", viewers)

	for _, id := range []string{f.root, a} {
		n, _ := getTree(t, vera, id)
		if !n.PathOnly || n.Admin || n.Color != "" || len(n.Units) != 0 || len(n.Constellations) != 0 || len(n.Branches) != 1 {
			t.Fatalf("path-only %s: %+v", id, n)
		}
		br := n.Branches[0]
		if id == f.root && (br.ID != a || !br.PathOnly || br.Color != "" || br.Count != "2/2") {
			t.Fatalf("A seen from Root: %+v", br)
		}
		if id == a && (br.ID != bb || br.PathOnly || br.Color == "" || br.Count != "2/2") {
			t.Fatalf("B seen from A: %+v", br)
		}
	}
	n, _ := getTree(t, vera, bb)
	if n.PathOnly || n.Admin || n.Color == "" || len(n.Units) != 1 || n.Units[0].ID != inB || len(n.Units[0].Ports) != 2 ||
		n.Units[0].Ports[0].Access != "watch" {
		t.Fatalf("B: %+v", n)
	}
	if w := vera.get("/api/tree/" + c); w.Code != 404 {
		t.Fatalf("C: %d", w.Code)
	}
	if got := f.treeUnitsOf().devices(); !slices.Equal(got, []string{inB}) {
		t.Fatalf("asked %v, want only B's unit", got)
	}
}

// A branch's note is in its node for everyone with a level on it, never for a person who
// sees it only as the way to a branch beneath; each sub-branch says whether the person
// administers it (the tree's ⚙ before it is opened).
func TestTreeNotesAndAdmin(t *testing.T) {
	f := newFixture(t)
	viewers, rackAdmins := f.group("lab viewers"), f.group("rack admins")
	lab := f.branch("Lab", f.root, nil, nil, []string{viewers})
	rack := f.branch("Rack", lab, []string{rackAdmins}, nil, nil)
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
	note(lab, "Lab: rack 4, call ops on 555-0100")
	note(rack, "rack-note")

	vera := f.person("vera", viewers)
	n, _ := getTree(t, vera, lab)
	if n.Note != "Lab: rack 4, call ops on 555-0100" || len(n.Branches) != 1 || n.Branches[0].Admin {
		t.Fatalf("Lab for its viewer: %+v", n)
	}
	if n, body := getTree(t, vera, f.root); n.Note != "" || strings.Contains(body, "root-note-secret") {
		t.Fatalf("Root, path-only for vera, gives its note: %s", body)
	}

	// Rack's admin sees Lab and Root only as the way there: no notes; Rack's ⚙ from Lab.
	ross := f.person("ross", rackAdmins)
	n, body := getTree(t, ross, lab)
	if !n.PathOnly || n.Note != "" || strings.Contains(body, "rack 4") {
		t.Fatalf("Lab, path-only for ross: %s", body)
	}
	if len(n.Branches) != 1 || n.Branches[0].ID != rack || !n.Branches[0].Admin {
		t.Fatalf("Rack seen from Lab by its admin: %+v", n.Branches)
	}
	if n, _ := getTree(t, ross, rack); n.Note != "rack-note" || !n.Admin {
		t.Fatalf("Rack for its admin: %+v", n)
	}
	if n, _ := getTree(t, f.person("root", f.admins), f.root); n.Note != "root-note-secret" || !n.Branches[0].Admin {
		t.Fatalf("Root for Root's admin: %+v", n)
	}
}

// One unit that never answers does not hold up the tree: it comes within the deadline
// (shortened here), that unit marked as not answered and its ports as "no answer yet",
// the other's ports there.
func TestTreeSlowUnit(t *testing.T) {
	defer func(d time.Duration) { constAskWait = d }(constAskWait)
	constAskWait = 200 * time.Millisecond
	f := newFixture(t)
	b, _ := f.admin("root1")
	slow := f.treeUnit("slow", f.root, nPorts(2)...)
	fast := f.treeUnit("fast", f.root, nPorts(3)...)
	f.treeUnitsOf().slow = slow

	start := time.Now()
	n, _ := getTree(t, b, f.root)
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("the tree took %v", d)
	}
	if len(n.Units) != 2 {
		t.Fatalf("units %+v", n.Units)
	}
	for _, u := range n.Units {
		switch u.ID {
		case fast:
			if !u.Answered || len(u.Ports) != 3 || u.Ports[2].State != "idle" {
				t.Fatalf("fast %+v", u)
			}
		case slow:
			if u.Answered || !u.Online || len(u.Ports) != 2 || u.Ports[0].State != "no answer yet" ||
				u.Ports[1].Label != "slow – port 2 (2)" {
				t.Fatalf("slow %+v", u)
			}
		}
	}
}

// An offline unit is not asked: it shows since when, and its ports (as many as its last
// hello gave) as offline.
func TestTreeOfflineUnit(t *testing.T) {
	f := newFixture(t)
	b, _ := f.admin("root1")
	id := f.treeUnit("slc16", f.root, nPorts(2)...)
	f.clk.Add(time.Minute)
	f.reg.SetOffline(id, f.reg.NextConn()-1, f.clk.Now())

	n, _ := getTree(t, b, f.root)
	if len(n.Units) != 1 {
		t.Fatalf("units %+v", n.Units)
	}
	u := n.Units[0]
	if u.Online || u.Answered || u.Since != "2026-12-06 10:01 UTC" || len(u.Ports) != 2 ||
		u.Ports[0].State != "offline since 2026-12-06 10:01 UTC" || u.Ports[0].Label != "slc16 – port 1 (1)" ||
		u.Ports[0].Access != "" {
		t.Fatalf("unit %+v", u)
	}
	if got := f.treeUnitsOf().devices(); len(got) != 0 {
		t.Fatalf("asked %v", got)
	}
}

// The filter returns only ports of units the person may see, by any of its rules, and
// asks no other unit.
func TestFilterRespectsRights(t *testing.T) {
	f := newFixture(t)
	_, uid := f.admin("root1")
	viewers := f.group("a viewers")
	a := f.branch("A", f.root, nil, nil, []string{viewers})
	bb := f.branch("B", f.root, nil, nil, nil)
	inA := f.treeUnit("lab-a", a, nPorts(2)...)
	inB := f.treeUnit("lab-b", bb, portops.Port{N: 1, Name: "secret-router", Access: "manage"})
	tg := f.tag(uid, "secret", "#ff0000")
	f.portTags(uid, inB, 1, tg)
	vera := f.person("vera", viewers)

	got := getFilter(t, vera, "lab")
	if m := matchesOf(got); !slices.Equal(m, []string{"lab-a:1", "lab-a:2"}) {
		t.Fatalf("lab: %v", m)
	}
	if m := got.Matches[0]; len(m.Path) != 2 || m.Path[0].ID != f.root || m.Path[1].ID != a || m.Path[1].Name != "A" ||
		m.Unit.ID != inA || m.Port.Label != "lab-a – port 1 (1)" || m.Port.Access != "watch" {
		t.Fatalf("match %+v", m)
	}
	for _, q := range []string{"lab-b", "secret", "secret-router"} {
		if m := matchesOf(getFilter(t, vera, q)); len(m) != 0 {
			t.Fatalf("%s: %v", q, m)
		}
	}
	if slices.Contains(f.treeUnitsOf().devices(), inB) {
		t.Fatal("a unit vera may not see was asked")
	}
}

// The filter matches unit names, port names, port numbers and tag names, case ignored.
func TestFilterMatchesTagsAndNumbers(t *testing.T) {
	f := newFixture(t)
	b, uid := f.admin("root1")
	edge := f.treeUnit("edge", f.root, portops.Port{N: 1, Name: "Router", State: "up", Access: "manage"},
		portops.Port{N: 2, Access: "manage"}, portops.Port{N: 3, Access: "manage"})
	f.treeUnit("core", f.root, nPorts(3)...)
	lb := f.tag(uid, "Load Balancers", "#2e86c1")
	f.portTags(uid, edge, 1, lb)

	for q, want := range map[string][]string{
		"load":   {"edge:1"},
		"LOAD":   {"edge:1"},
		"(2)":    {"core:2", "edge:2"},
		"2":      {"core:2", "edge:2"},
		"router": {"edge:1"},
		"Edge":   {"edge:1", "edge:2", "edge:3"},
		"nope":   nil,
		"  ":     nil,
	} {
		got := getFilter(t, b, q)
		if m := matchesOf(got); !slices.Equal(m, want) {
			t.Fatalf("%q: %v, want %v", q, m, want)
		}
		if got.More || got.Note != "" {
			t.Fatalf("%q: %+v", q, got)
		}
	}
	m := getFilter(t, b, "load").Matches[0]
	if m.Port.Label != "edge – Router (1)" || m.Port.State != "up" || len(m.Port.Tags) != 1 || len(m.Path) != 1 ||
		m.Path[0].Name != "Root" || m.Unit.ID != edge {
		t.Fatalf("match %+v", m)
	}
}

// One search asks at most 32 units, and says so beyond; it gives at most 200 ports.
func TestFilterCaps(t *testing.T) {
	f := newFixture(t)
	b, _ := f.admin("root1")
	for i := range 33 {
		f.treeUnit(fmt.Sprintf("unit-%02d", i), f.root, nPorts(8)...)
	}
	got := getFilter(t, b, "unit")
	if len(got.Matches) != 200 || !got.More || got.Note != "More units than one search asks: narrow the filter" {
		t.Fatalf("%d matches, more %v, note %q", len(got.Matches), got.More, got.Note)
	}
	asked := f.treeUnitsOf().devices()
	slices.Sort(asked)
	if n := len(slices.Compact(asked)); n != 32 {
		t.Fatalf("%d units asked, want 32", n)
	}
	// A narrower search with fewer matches and still 33 units: no "more", the note again.
	got = getFilter(t, b, "unit-01")
	if len(got.Matches) != 8 || got.More || got.Note == "" {
		t.Fatalf("%d matches, more %v, note %q", len(got.Matches), got.More, got.Note)
	}
}
