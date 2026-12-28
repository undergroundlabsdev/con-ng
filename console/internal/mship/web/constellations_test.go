// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/tags"
	"con-ng/console/internal/portops"
)

// constellation makes a constellation straight through the tags package.
func (f *fixture) constellation(by string, c store.Constellation) string {
	f.t.Helper()
	if c.Color == "" {
		c.Color = "#2e86c1"
	}
	if c.Match == "" {
		c.Match = "any"
	}
	id, err := tags.CreateConstellation(f.db, by, c)
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *fixture) getConstellation(id string) (store.Constellation, bool) {
	var c store.Constellation
	var ok bool
	f.db.View(func(v *store.View) { c, ok = v.Constellation(id) })
	return c, ok
}

func (f *fixture) constellationByName(name string) (store.Constellation, bool) {
	var c store.Constellation
	var ok bool
	f.db.View(func(v *store.View) {
		for _, x := range v.Constellations() {
			if x.Name == name {
				c, ok = x, true
			}
		}
	})
	return c, ok
}

// portTags gives a port its tags, as a Root admin.
func (f *fixture) portTags(by, device string, port int, ids ...uint16) {
	f.t.Helper()
	if err := tags.SetPortTags(f.db, by, device, port, ids); err != nil {
		f.t.Fatal(err)
	}
}

var portRowRE = regexp.MustCompile(`<tr id="p-([0-9a-f]+)-(\d+)"`)

// constPorts lists a constellation page's ports, as "DEVICEID:N", in order.
func constPorts(body string) []string {
	var out []string
	for _, m := range portRowRE.FindAllStringSubmatch(body, -1) {
		out = append(out, m[1]+":"+m[2])
	}
	return out
}

func wantPorts(pairs ...any) []string {
	var out []string
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, pairs[i].(string)+":"+strconv.Itoa(pairs[i+1].(int)))
	}
	return out
}

// treeConsts lists the constellations that stand in a branch, as its node in the tree
// (GET /api/tree/{id}) gives them, sorted by id.
func treeConsts(t *testing.T, b *browser, branch string) []string {
	t.Helper()
	n, _ := getTree(t, b, branch)
	var out []string
	for _, c := range n.Constellations {
		out = append(out, c.ID)
	}
	slices.Sort(out)
	return out
}

// treeCount is the constellation's count in the branch's node of the tree.
func treeCount(t *testing.T, b *browser, branch, id string) string {
	t.Helper()
	n, _ := getTree(t, b, branch)
	for _, c := range n.Constellations {
		if c.ID == id {
			return c.Count
		}
	}
	t.Fatalf("no constellation %s in the tree at %s: %+v", id, branch, n.Constellations)
	return ""
}

// listCount is the constellation's count on the Constellations page (GET /c), which lists
// every constellation the person sees, also of a branch the tree shows them only as a way.
func listCount(t *testing.T, b *browser, id string) string {
	t.Helper()
	body := b.get("/c").Body.String()
	m := regexp.MustCompile(`(?s)<a href="/c/` + regexp.QuoteMeta(id) + `">.*?<td>([^<]*)</td>\n</tr>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no row of %s on the Constellations page:\n%s", id, body)
	}
	return m[1]
}

// pinnedTile is the pinned constellation's tile in the strip, as GET /api/pinned gives it.
func pinnedTile(t *testing.T, b *browser, id string) constTile {
	t.Helper()
	for _, c := range pinnedTiles(t, b) {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no pinned tile of %s", id)
	return constTile{}
}

func pinnedTiles(t *testing.T, b *browser) []constTile {
	t.Helper()
	w := b.get("/api/pinned")
	wantStatus(t, w, http.StatusOK)
	var out []constTile
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// lab is the layout most tests use: Root › Datacenters › Primary and Secondary, and Root ›
// Lab, a device in Primary, one in Secondary and one in Lab (all online, of a version
// without ports on mothership), the tags firewall and web.
type lab struct {
	dc, primary, secondary, lab         string
	dcAdmins, primaryViewers, labViewer string
	dPrimary, dSecondary, dLab          string
	fw, web                             uint16
	rootID                              string
	root                                *browser
}

func newLab(f *fixture) *lab {
	l := &lab{dcAdmins: f.group("dc admins"), primaryViewers: f.group("primary viewers"), labViewer: f.group("lab viewers")}
	l.dc = f.branch("Datacenters", f.root, []string{l.dcAdmins}, nil, nil)
	l.primary = f.branch("Primary", l.dc, nil, nil, []string{l.primaryViewers})
	l.secondary = f.branch("Secondary", l.dc, nil, nil, nil)
	l.lab = f.branch("Lab", f.root, nil, nil, []string{l.labViewer})
	l.dPrimary = f.device("p-unit", l.primary)
	l.dSecondary = f.device("s-unit", l.secondary)
	l.dLab = f.device("l-unit", l.lab)
	for i, d := range []string{l.dPrimary, l.dSecondary, l.dLab} { // online, so that the tiles count no offline
		f.online(d, uint64(i+1), link.Unit{Model: "SLC16"})
	}
	l.root, l.rootID = f.admin("root1")
	l.fw = f.tag(l.rootID, "firewall", "#c0392b")
	l.web = f.tag(l.rootID, "web", "#ffee00")
	f.portTags(l.rootID, l.dPrimary, 1, l.fw)
	f.portTags(l.rootID, l.dPrimary, 2, l.fw, l.web)
	f.portTags(l.rootID, l.dSecondary, 5, l.web)
	f.portTags(l.rootID, l.dLab, 3, l.web, l.fw)
	return l
}

// The rule: any or all of the tags, optionally within a branch; made from the web UI.
func TestConstellationAnyAllAndScope(t *testing.T) {
	f := newFixture(t)
	l := newLab(f)
	ids := func(t ...uint16) []string {
		var out []string
		for _, x := range t {
			out = append(out, strconv.Itoa(int(x)))
		}
		return out
	}

	w := l.root.post("/c/new", url.Values{"name": {" Edges "}, "color": {"#2E86C1"}, "match": {"any"},
		"tag": ids(l.fw, l.web), "note": {"the edge"}})
	c, ok := f.constellationByName("Edges")
	if !ok {
		t.Fatalf("not made: %d %s", w.Code, w.Body)
	}
	wantRedirect(t, w, "/c/"+c.ID)
	if c.Scope != "" || c.Match != "any" || c.Color != "#2e86c1" || c.Note != "the edge" || c.Pinned ||
		!slices.Equal(c.Tags, []uint16{l.fw, l.web}) {
		t.Fatalf("made %+v", c)
	}
	page := l.root.get("/c/" + c.ID)
	wantStatus(t, page, http.StatusOK)
	body := page.Body.String()
	// By device name, then port.
	if got, want := constPorts(body), wantPorts(l.dLab, 3, l.dPrimary, 1, l.dPrimary, 2, l.dSecondary, 5); !slices.Equal(got, want) {
		t.Fatalf("any: %v, want %v", got, want)
	}
	wantIn(t, body, "Edges", "the edge", "any of", "Root › Datacenters › Primary", "Root › Lab",
		`<a href="/d/`+l.dPrimary+`">p-unit</a>`, `style="background:#c0392b;color:#ffffff"`)

	// All of them.
	wantRedirect(t, l.root.post("/c/"+c.ID+"/edit", url.Values{"name": {"Edges"}, "color": {"#2e86c1"},
		"match": {"all"}, "tag": ids(l.fw, l.web)}), "/c/"+c.ID)
	body = l.root.get("/c/" + c.ID).Body.String()
	if got, want := constPorts(body), wantPorts(l.dLab, 3, l.dPrimary, 2); !slices.Equal(got, want) {
		t.Fatalf("all: %v, want %v", got, want)
	}
	wantIn(t, body, "all of")

	// Any, within Datacenters.
	wantRedirect(t, l.root.post("/c/"+c.ID+"/edit", url.Values{"name": {"Edges"}, "color": {"#2e86c1"},
		"match": {"any"}, "tag": ids(l.fw, l.web), "scope": {l.dc}}), "/c/"+c.ID)
	body = l.root.get("/c/" + c.ID).Body.String()
	if got, want := constPorts(body), wantPorts(l.dPrimary, 1, l.dPrimary, 2, l.dSecondary, 5); !slices.Equal(got, want) {
		t.Fatalf("within Datacenters: %v, want %v", got, want)
	}
	wantIn(t, body, "within Root › Datacenters")

	// Refusals, with the reason, and nothing changed.
	for _, x := range []struct {
		form   url.Values
		status int
		msg    string
	}{
		{url.Values{"name": {""}, "color": {"#000000"}, "match": {"any"}, "tag": ids(l.fw)}, http.StatusBadRequest, "A constellation needs a name."},
		{url.Values{"name": {"x"}, "color": {"#000000"}, "match": {"any"}}, http.StatusBadRequest, "A constellation needs at least one tag."},
		{url.Values{"name": {"x"}, "color": {"red"}, "match": {"any"}, "tag": ids(l.fw)}, http.StatusBadRequest, "The colour must be #rrggbb."},
		{url.Values{"name": {"x"}, "color": {"#000000"}, "match": {"most"}, "tag": ids(l.fw)}, http.StatusBadRequest, `matches &#34;any&#34; or &#34;all&#34;`},
		{url.Values{"name": {"x"}, "color": {"#000000"}, "match": {"any"}, "tag": {"9999"}}, http.StatusBadRequest, "There is no tag with the id 9999."},
		{url.Values{"name": {"x"}, "color": {"#000000"}, "match": {"any"}, "tag": {"x"}}, http.StatusBadRequest, "There is no such tag."},
	} {
		w := l.root.post("/c/new", x.form)
		wantStatus(t, w, x.status)
		wantIn(t, w.Body.String(), x.msg)
	}
	// The form keeps what was typed after a refusal.
	wantIn(t, l.root.post("/c/new", url.Values{"name": {"kept name"}, "color": {"#000000"}, "match": {"any"}}).Body.String(),
		`value="kept name"`)
	f.db.View(func(v *store.View) {
		if n := len(v.Constellations()); n != 1 {
			t.Fatalf("%d constellations after the refusals", n)
		}
	})
	wantStatus(t, l.root.get("/c/nosuch"), http.StatusNotFound)
	wantStatus(t, l.root.get("/c/nosuch/edit"), http.StatusNotFound)
}

// A constellation grants nothing: two people with different rights see different ports in
// it, and different counts on its tile; one who cannot see its branch sees neither.
func TestConstellationGrantsNothing(t *testing.T) {
	f := newFixture(t)
	l := newLab(f)
	all := f.constellation(l.rootID, store.Constellation{Name: "Everything", Tags: []uint16{l.fw, l.web}})
	inDC := f.constellation(l.rootID, store.Constellation{Name: "DC web", Tags: []uint16{l.web}, Scope: l.dc})

	vera := f.person("vera", l.primaryViewers) // Primary only
	lars := f.person("lars", l.labViewer)      // Lab only
	nobody := f.person("nobody")               // no rights at all

	if got, want := constPorts(vera.get("/c/"+all).Body.String()), wantPorts(l.dPrimary, 1, l.dPrimary, 2); !slices.Equal(got, want) {
		t.Fatalf("vera sees %v, want %v", got, want)
	}
	body := lars.get("/c/" + all).Body.String()
	if got, want := constPorts(body), wantPorts(l.dLab, 3); !slices.Equal(got, want) {
		t.Fatalf("lars sees %v, want %v", got, want)
	}
	wantNotIn(t, body, "p-unit", "s-unit", "Primary")

	// Each count is the person's: on the Constellations page, and in the tree for one with
	// a level on its branch (vera and lars see Root only as their way down: no
	// constellations in its node).
	for _, x := range []struct {
		b    *browser
		want string
	}{{vera, "2 ports"}, {lars, "1 port"}, {l.root, "4 ports"}} {
		if got := listCount(t, x.b, all); got != x.want {
			t.Errorf("the list's count %q, want %q", got, x.want)
		}
	}
	if got := treeCount(t, l.root, f.root, all); got != "4 ports" {
		t.Fatalf("the tree's count for Root's admin %q", got)
	}
	if got := treeConsts(t, vera, f.root); len(got) != 0 {
		t.Fatalf("vera's path-only Root lists %v", got)
	}
	dana := f.person("dana", l.dcAdmins)
	if got := treeCount(t, dana, l.dc, inDC); got != "2 ports" {
		t.Fatalf("the tree's count for Datacenters' admin %q", got)
	}

	// Scoped to Datacenters: vera sees Datacenters (as the way to Primary), lars does not.
	if got := listCount(t, vera, inDC); got != "1 port" {
		t.Fatalf("vera's count of DC web %q", got)
	}
	wantStatus(t, lars.get("/c/"+inDC), http.StatusNotFound)
	wantNotIn(t, lars.get("/c").Body.String(), "DC web")
	wantIn(t, vera.get("/c").Body.String(), "DC web", "Everything")

	// Nobody sees no constellation at all.
	wantStatus(t, nobody.get("/c/"+all), http.StatusNotFound)
	if got := treeConsts(t, nobody, f.root); len(got) != 0 {
		t.Fatalf("a person without rights sees %v", got)
	}
	wantIn(t, nobody.get("/c").Body.String(), "No constellation to show.")

	// The header links the list for everyone.
	wantIn(t, nobody.get("/").Body.String(), `<a href="/c">Constellations</a>`)
}

// Root's admins make any constellation; a branch's admins only those scoped to a branch
// they administer.
func TestConstellationBranchAdminScoped(t *testing.T) {
	f := newFixture(t)
	l := newLab(f)
	rootOnly := f.constellation(l.rootID, store.Constellation{Name: "Root's", Tags: []uint16{l.fw}})
	dana := f.person("dana", l.dcAdmins)
	vera := f.person("vera", l.primaryViewers)

	// The new form offers dana the own branches only, not the whole tree nor Lab.
	w := dana.get("/c/new")
	wantStatus(t, w, http.StatusOK)
	wantIn(t, w.Body.String(), `<option value="`+l.dc+`"`, `<option value="`+l.primary+`"`)
	wantNotIn(t, w.Body.String(), `<option value=""`, `<option value="`+l.lab+`"`)
	wantIn(t, l.root.get("/c/new").Body.String(), `<option value=""`, `<option value="`+l.lab+`"`)

	form := func(scope string) url.Values {
		return url.Values{"name": {"Dana's"}, "color": {"#000000"}, "match": {"any"},
			"tag": {strconv.Itoa(int(l.web))}, "scope": {scope}}
	}
	wantStatus(t, dana.post("/c/new", form("")), http.StatusForbidden)
	wantStatus(t, dana.post("/c/new", form(l.lab)), http.StatusForbidden)
	if _, ok := f.constellationByName("Dana's"); ok {
		t.Fatal("made outside the own branch")
	}
	w = dana.post("/c/new", form(l.primary))
	c, ok := f.constellationByName("Dana's")
	if !ok || c.Scope != l.primary {
		t.Fatalf("not made in the own branch: %d %s", w.Code, w.Body)
	}
	wantRedirect(t, w, "/c/"+c.ID)

	// The own: edit and delete; Root's: neither, and no Manage link.
	wantIn(t, dana.get("/c/"+c.ID).Body.String(), `href="/c/`+c.ID+`/edit"`)
	wantNotIn(t, dana.get("/c/"+rootOnly).Body.String(), `href="/c/`+rootOnly+`/edit"`)
	wantStatus(t, dana.get("/c/"+rootOnly+"/edit"), http.StatusForbidden)
	wantStatus(t, dana.post("/c/"+rootOnly+"/edit", url.Values{"name": {"mine"}, "color": {"#000000"},
		"match": {"any"}, "tag": {strconv.Itoa(int(l.fw))}, "scope": {l.dc}}), http.StatusForbidden)
	wantStatus(t, dana.post("/c/"+rootOnly+"/delete", url.Values{"confirm": {"yes"}}), http.StatusForbidden)
	if x, _ := f.getConstellation(rootOnly); x.Name != "Root's" || x.Scope != "" {
		t.Fatalf("dana changed Root's constellation: %+v", x)
	}
	// Nor may dana move the own ones out of the branch.
	wantStatus(t, dana.post("/c/"+c.ID+"/edit", form("")), http.StatusForbidden)
	w = dana.post("/c/"+c.ID+"/delete", url.Values{})
	wantStatus(t, w, http.StatusBadRequest)
	wantIn(t, w.Body.String(), "Tick the box to confirm the deletion.")
	wantRedirect(t, dana.post("/c/"+c.ID+"/delete", url.Values{"confirm": {"yes"}}), "/c")
	if _, ok := f.getConstellation(c.ID); ok {
		t.Fatal("not deleted")
	}

	// Someone who administers no branch makes none, and is not offered to.
	wantStatus(t, vera.get("/c/new"), http.StatusForbidden)
	wantStatus(t, vera.post("/c/new", form(l.primary)), http.StatusForbidden)
	wantNotIn(t, vera.get("/c").Body.String(), `href="/c/new"`)
	wantIn(t, dana.get("/c").Body.String(), `href="/c/new"`)
}

// A constellation stands in the tree under its branch (Root's when it has none), pinned or
// not, and nowhere else in it; pinned, it is in the front page's strip as well
// (GET /api/pinned), for those who may see its branch.
func TestConstellationInTreeAndPinnedInStrip(t *testing.T) {
	f := newFixture(t)
	l := newLab(f)
	pinned := f.constellation(l.rootID, store.Constellation{Name: "Pinned", Tags: []uint16{l.web}, Scope: l.dc, Pinned: true})
	inDC := f.constellation(l.rootID, store.Constellation{Name: "In DC", Tags: []uint16{l.web}, Scope: l.dc})
	inRoot := f.constellation(l.rootID, store.Constellation{Name: "In Root", Tags: []uint16{l.fw}})

	sorted := func(ids ...string) []string { slices.Sort(ids); return ids }
	for _, x := range []struct {
		branch string
		want   []string
	}{
		{f.root, sorted(inRoot)},
		{l.dc, sorted(pinned, inDC)},
		{l.primary, nil},
		{l.lab, nil},
	} {
		if got := treeConsts(t, l.root, x.branch); !slices.Equal(got, x.want) {
			t.Errorf("%s: %v, want %v", x.branch, got, x.want)
		}
	}
	n, _ := getTree(t, l.root, l.dc)
	for _, c := range n.Constellations {
		if c.ID == inDC && (c.Name != "In DC" || c.Count != "2 ports") {
			t.Fatalf("In DC in the tree: %+v", c)
		}
	}
	// The front page's strip and its API have the pinned one only.
	if got := tiles(t, l.root.get("/").Body.String()); !slices.Equal(got, []string{"/c/" + pinned}) {
		t.Errorf("the front page's strip %v", got)
	}
	if got := pinnedTiles(t, l.root); len(got) != 1 || got[0].ID != pinned || got[0].Name != "Pinned" ||
		got[0].Color != "#2e86c1" || got[0].Count != "2 ports" || got[0].Bad {
		t.Fatalf("the pinned API: %+v", got)
	}
	// Someone who cannot see Datacenters sees neither of its constellations, pinned or not;
	// Root's, unpinned, is on lars's Constellations page (Root is only the way to Lab).
	lars := f.person("lars", l.labViewer)
	if got := treeConsts(t, lars, f.root); len(got) != 0 {
		t.Fatalf("lars at Root: %v", got)
	}
	if got := pinnedTiles(t, lars); len(got) != 0 {
		t.Fatalf("lars sees a pinned constellation of a branch that lars cannot see: %+v", got)
	}
	list := lars.get("/c").Body.String()
	wantIn(t, list, `href="/c/`+inRoot+`"`)
	wantNotIn(t, list, `href="/c/`+inDC+`"`, `href="/c/`+pinned+`"`)
}

// A constellation whose tags were all deleted shows "no tags" and no ports.
func TestConstellationNoTags(t *testing.T) {
	f := newFixture(t)
	l := newLab(f)
	c := f.constellation(l.rootID, store.Constellation{Name: "Firewalls", Tags: []uint16{l.fw}})
	if got := constPorts(l.root.get("/c/" + c).Body.String()); len(got) != 3 {
		t.Fatalf("before: %v", got)
	}
	if err := tags.Delete(f.db, l.rootID, l.fw); err != nil {
		t.Fatal(err)
	}
	body := l.root.get("/c/" + c).Body.String()
	if got := constPorts(body); len(got) != 0 {
		t.Fatalf("after its tags went: %v", got)
	}
	wantIn(t, body, "no tags")
	if got := listCount(t, l.root, c); got != "no tags" {
		t.Fatalf("the list's count %q", got)
	}
	if got := treeCount(t, l.root, f.root, c); got != "0 ports" {
		t.Fatalf("the tree's count %q", got)
	}
	wantIn(t, l.root.get("/c").Body.String(), "no tags")
	// It can be given a tag again.
	wantIn(t, l.root.get("/c/"+c+"/edit").Body.String(), `name="tag" value="`+strconv.Itoa(int(l.web))+`"`)
}

// The page shows each port's state as its unit answered, with the terminal the person may
// open: a link to the front page that opens the port's window there, in the same browser
// tab (a new tab would start without the windows of this one); the pinned tile shows the
// worst state: ports on an offline device.
func TestConstellationPortStatesAndTerminals(t *testing.T) {
	f := newFixture(t)
	root, rootID := f.admin("root1")
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	off := f.device("unit-2", p.lab)
	fw := f.tag(rootID, "firewall", "#c0392b")
	f.portTags(rootID, p.id, 1, fw)
	f.portTags(rootID, p.id, 2, fw)
	f.portTags(rootID, off, 4, fw)
	c := f.constellation(rootID, store.Constellation{Name: "Firewalls", Tags: []uint16{fw}, Pinned: true})

	oscar := f.person("oscar", p.operators)
	body := oscar.get("/c/" + c).Body.String()
	if got, want := constPorts(body), wantPorts(p.id, 1, p.id, 2, off, 4); !slices.Equal(got, want) {
		t.Fatalf("ports %v, want %v", got, want)
	}
	wantIn(t, body, "router", "up", "2 alerts", "idle",
		`<a class="button small" href="/?open=`+p.id+`:1">open</a>`,
		`<a class="button small" href="/?open=`+p.id+`:2">open</a>`, "<td>offline</td>")
	wantNotIn(t, body, `open=`+off+`:4`, `target="_blank"`)
	asked := p.units.requests()
	if len(asked) == 0 || asked[len(asked)-1].User != "oscar" || asked[len(asked)-1].Level != "use" {
		t.Fatalf("the unit was asked %+v", asked)
	}

	// A viewer watches.
	vera := f.person("vera", p.viewers)
	wantIn(t, vera.get("/c/"+c).Body.String(), `<a class="button small" href="/?open=`+p.id+`:1">watch</a>`)

	// The pinned tile: three ports, one on an offline device; the tree counts the ports.
	if tile := pinnedTile(t, root, c); tile.Count != "3 ports, 1 offline" || !tile.Bad {
		t.Fatalf("one offline: %+v", tile)
	}
	if got := listCount(t, root, c); got != "3 ports, 1 offline" {
		t.Fatalf("the list's count %q", got)
	}
	if got := treeCount(t, root, f.root, c); got != "3 ports" {
		t.Fatalf("the tree's count %q", got)
	}
	f.online(off, 7, link.Unit{Model: "SLC16"})
	if tile := pinnedTile(t, root, c); tile.Count != "3 ports" || tile.Bad {
		t.Fatalf("all online: %+v", tile)
	}
}

func TestConstellationEscaped(t *testing.T) {
	f := newFixture(t)
	b, id := f.admin("root1")
	fw := f.tag(id, "fw", "#000000")
	c := f.constellation(id, store.Constellation{Name: `<b>x</b>"`, Note: "<i>n</i>", Tags: []uint16{fw}, Pinned: true})
	for _, page := range []string{"/", "/c", "/c/" + c, "/c/" + c + "/edit"} {
		body := b.get(page).Body.String()
		wantNotIn(t, body, "<b>x</b>", "<i>n</i>")
		wantIn(t, body, "&lt;b&gt;x&lt;/b&gt;&#34;")
	}
}

// Editing keeps what was typed after a refusal, and pinning shows on the list.
func TestConstellationEditAndList(t *testing.T) {
	f := newFixture(t)
	l := newLab(f)
	c := f.constellation(l.rootID, store.Constellation{Name: "Webs", Tags: []uint16{l.web}, Note: "old"})
	w := l.root.get("/c/" + c + "/edit")
	wantStatus(t, w, http.StatusOK)
	wantIn(t, w.Body.String(), `value="Webs"`, ">old</textarea>", `name="tag" value="`+strconv.Itoa(int(l.web))+`" checked`)

	w = l.root.post("/c/"+c+"/edit", url.Values{"name": {"New name"}, "color": {"blue"}, "match": {"all"},
		"tag": {strconv.Itoa(int(l.fw))}})
	wantStatus(t, w, http.StatusBadRequest)
	wantIn(t, w.Body.String(), "The colour must be #rrggbb.", `value="New name"`)

	wantRedirect(t, l.root.post("/c/"+c+"/edit", url.Values{"name": {"New name"}, "color": {"#112233"},
		"match": {"all"}, "pinned": {"on"}, "tag": {strconv.Itoa(int(l.fw)), strconv.Itoa(int(l.web))},
		"scope": {l.lab}}), "/c/"+c)
	x, _ := f.getConstellation(c)
	if x.Name != "New name" || x.Color != "#112233" || x.Match != "all" || !x.Pinned || x.Scope != l.lab ||
		!slices.Equal(x.Tags, []uint16{l.fw, l.web}) || x.Note != "" {
		t.Fatalf("edited %+v", x)
	}
	list := l.root.get("/c").Body.String()
	wantIn(t, list, `href="/c/`+c+`"`, "New name", "all of", "Root › Lab", "pinned", "1 port")
	wantStatus(t, l.root.post("/c/nosuch/edit", url.Values{"name": {"x"}}), http.StatusNotFound)
	wantStatus(t, l.root.post("/c/nosuch/delete", url.Values{"confirm": {"yes"}}), http.StatusNotFound)
}

// The page waits a bounded time for the units: one that answers later is shown as not
// answering in time, and its answer serves the next look.
func TestConstellationSlowUnit(t *testing.T) {
	defer func(d time.Duration) { constAskWait = d }(constAskWait)
	constAskWait = 200 * time.Millisecond
	f := newFixture(t)
	_, rootID := f.admin("root1")
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	slow := &slowUnits{release: make(chan struct{})}
	f.srv.Units = slow
	fw := f.tag(rootID, "firewall", "#c0392b")
	f.portTags(rootID, p.id, 1, fw)
	c := f.constellation(rootID, store.Constellation{Name: "Firewalls", Tags: []uint16{fw}})
	oscar := f.person("oscar", p.operators)

	start := time.Now()
	body := oscar.get("/c/" + c).Body.String()
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the page took %v", d)
	}
	wantIn(t, body, "the unit did not answer in time")
	wantNotIn(t, body, `open=`+p.id+`:1`)
	close(slow.release)
	deadline := time.Now().Add(wsWait)
	for {
		body = oscar.get("/c/" + c).Body.String()
		if strings.Contains(body, `href="/?open=`+p.id+`:1">open</a>`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the answer never came:\n%s", body)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := slow.asked(); n != 1 {
		t.Fatalf("the unit was asked %d times, want once", n)
	}
}

// A constellation's note is shown only to people with a level on its branch, as a branch's
// note is: one who sees the branch only as the way to a branch beneath sees the tile and
// the ports they may see, not the note.
func TestConstellationNoteOnlyWithALevel(t *testing.T) {
	f := newFixture(t)
	l := newLab(f)
	inDC := f.constellation(l.rootID, store.Constellation{Name: "DC web", Tags: []uint16{l.web},
		Scope: l.dc, Note: "dc-only note"})
	atRoot := f.constellation(l.rootID, store.Constellation{Name: "Everything", Tags: []uint16{l.fw, l.web},
		Note: "root-only note"})
	vera := f.person("vera", l.primaryViewers) // Primary only: Datacenters and Root are the way there
	dana := f.person("dana", l.dcAdmins)       // admin of Datacenters, nothing on Root

	body := vera.get("/c/" + inDC).Body.String()
	if got, want := constPorts(body), wantPorts(l.dPrimary, 2); !slices.Equal(got, want) {
		t.Fatalf("vera sees %v, want %v", got, want)
	}
	wantNotIn(t, body, "dc-only note")
	body = vera.get("/c/" + atRoot).Body.String()
	if got, want := constPorts(body), wantPorts(l.dPrimary, 1, l.dPrimary, 2); !slices.Equal(got, want) {
		t.Fatalf("vera sees %v, want %v", got, want)
	}
	wantNotIn(t, body, "root-only note")
	if got := listCount(t, vera, inDC); got != "1 port" {
		t.Fatalf("vera's count of DC web %q", got)
	}

	wantIn(t, dana.get("/c/"+inDC).Body.String(), `<p class="note">dc-only note</p>`)
	wantNotIn(t, dana.get("/c/"+atRoot).Body.String(), "root-only note")
	wantIn(t, l.root.get("/c/"+inDC).Body.String(), `<p class="note">dc-only note</p>`)
	wantIn(t, l.root.get("/c/"+atRoot).Body.String(), `<p class="note">root-only note</p>`)
}

// A unit that answers with no ports (its policy now none, newer than what mothership last
// heard) shows its ports as offering none, as the device page does, not as missing.
func TestConstellationUnitOffersNoPorts(t *testing.T) {
	f := newFixture(t)
	_, rootID := f.admin("root1")
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	fw := f.tag(rootID, "firewall", "#c0392b")
	f.portTags(rootID, p.id, 1, fw)
	c := f.constellation(rootID, store.Constellation{Name: "Firewalls", Tags: []uint16{fw}})
	p.units.mu.Lock()
	p.units.ports[p.id] = []portops.Port{}
	p.units.mu.Unlock()

	body := f.person("oscar", p.operators).get("/c/" + c).Body.String()
	if got, want := constPorts(body), wantPorts(p.id, 1); !slices.Equal(got, want) {
		t.Fatalf("ports %v, want %v", got, want)
	}
	wantIn(t, body, "<td>"+template.HTMLEscapeString(noPorts)+"</td>")
	wantNotIn(t, body, "the unit has no such port", `open=`+p.id+`:1`)
}
