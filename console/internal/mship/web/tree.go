// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"slices"
	"strconv"
	"strings"

	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/bookmarks"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/tags"
	"con-ng/console/internal/portops"
	"con-ng/console/internal/portset"
)

// The Branches tree (mothership layout design, point 1), per person: GET /api/tree/{id}
// is one branch of it, its sub-branches, the constellations that stand in it and the
// ports of the units placed in it, as their units answer within constAskWait (3 s); GET
// /api/tree?q= is its filter (tree_filter.go). A branch the person sees only as the way to
// one beneath ("path-only") gives its name and its sub-branches, nothing else. Units are
// asked through the ports cache (ports.go), never another way.

// treePort is a port in the tree. Label is "Device – Port name (N)" (portLabel); State is
// the unit's, or why there is none ("no answer yet", "offline since …"); Access is the
// unit's answer, "" when it was not asked.
type treePort struct {
	N          int       `json:"n"`
	Name       string    `json:"name"`
	Label      string    `json:"label"`
	State      string    `json:"state"`
	Alert      bool      `json:"alert"`
	Access     string    `json:"access"`
	Tags       []tagJSON `json:"tags"`
	Bookmarked bool      `json:"bookmarked"`
	Kind       string    `json:"kind,omitempty"` // "system" for a defined system (101-116): no tags, no bookmark; "usb" for a USB console
	USB        string    `json:"usb,omitempty"`  // a USB console's id: pages name it by that ("usb-ID")
}

// treeBranch is a sub-branch in the tree; Count is "online/total" of the ports of the
// units beneath it that the person may see, each unit counted by its last hello; Admin says
// the person administers it (its ⚙, before it is opened).
type treeBranch struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Color    string `json:"color"` // #rrggbb, "" for a path-only branch
	PathOnly bool   `json:"path_only"`
	Admin    bool   `json:"admin"`
	Count    string `json:"count"`
}

// treeConst is a constellation in the tree: Count is "N ports" the person may see.
type treeConst struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Count string `json:"count"`
}

// treeUnit is a unit in the tree. Since is when it came online or went offline ("" if
// it has not linked since mothership started); Answered says its ports are as it answered.
type treeUnit struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Online   bool       `json:"online"`
	Since    string     `json:"since"`
	Answered bool       `json:"answered"`
	Ports    []treePort `json:"ports"`
}

// treeNode is one branch of the tree.
type treeNode struct {
	ID             string       `json:"id"`
	Name           string       `json:"name"`
	Color          string       `json:"color"` // "" for a path-only branch
	PathOnly       bool         `json:"path_only"`
	Admin          bool         `json:"admin"` // the person administers it (the tree's ⚙)
	Note           string       `json:"note"`  // "" for a path-only branch
	Branches       []treeBranch `json:"branches"`
	Constellations []treeConst  `json:"constellations"`
	Units          []treeUnit   `json:"units"`
}

// noAnswer is the state of the ports of a unit whose answer has not come in time.
const noAnswer = "no answer yet"

// unitView is what the tree needs of a unit, gathered in one look at the database: the
// device, its link, whether to ask its unit and at which level, its ports' tags, the
// person's bookmarks of them, and the ports with alerts open on mothership (openPorts).
type unitView struct {
	d       store.Device
	live    registry.Live
	ask     constDevice
	tags    map[int][]tagJSON
	usbTags map[string][]tagJSON
	marks   portMarks
	open    openCount
}

// portMarks is a person's bookmarks on a device: of ports by number, of USB consoles by id.
type portMarks struct {
	ports map[int]bool
	usb   map[string]bool
}

func unitViewOf(v *store.View, sc *scope, d store.Device, live registry.Live, marks portMarks, open openCount) unitView {
	u := unitView{d: d, live: live, ask: constDeviceOf(d, live, sc.level[d.Branch]), tags: map[int][]tagJSON{},
		usbTags: map[string][]tagJSON{}, marks: marks, open: open}
	tagsOf := func(ids []uint16) (out []tagJSON) {
		var chips []chip
		for _, id := range ids {
			if t, ok := v.Tag(id); ok {
				chips = append(chips, chipOf(t))
			}
		}
		sortChips(chips)
		for _, c := range chips {
			out = append(out, tagJSON{Name: c.Name, Color: c.Color, Ink: c.Ink})
		}
		return out
	}
	for n, ids := range d.PortTags {
		if t := tagsOf(ids); t != nil {
			u.tags[n] = t
		}
	}
	for _, p := range d.USB {
		if t := tagsOf(p.Tags); t != nil {
			u.usbTags[p.ID] = t
		}
	}
	return u
}

// bookmarksOf is the person's bookmarks, by device.
func bookmarksOf(v *store.View, userID string) map[string]portMarks {
	out := map[string]portMarks{}
	of := func(dev string) portMarks {
		if _, ok := out[dev]; !ok {
			out[dev] = portMarks{ports: map[int]bool{}, usb: map[string]bool{}}
		}
		return out[dev]
	}
	for _, b := range bookmarks.Visible(v, userID) {
		of(b.Device).ports[b.Port] = true
	}
	for _, b := range bookmarks.VisibleUSB(v, userID) {
		of(b.Device).usb[b.USB] = true
	}
	return out
}

// helloPorts is how many ports the unit's last hello counted (0 before any).
func helloPorts(l registry.Live) int {
	if l.Hello == nil {
		return 0
	}
	return min(max(l.Hello.Unit.Ports, 0), maxUnitPorts)
}

// knownPorts are the unit's ports without its answer: those its last hello counted, and
// any beyond them with tags or with alerts open on mothership (a unit not heard from since
// mothership started keeps its marks).
func (u unitView) knownPorts() []int {
	n := helloPorts(u.live)
	var out []int
	for i := 1; i <= n; i++ {
		out = append(out, i)
	}
	for p := range u.tags {
		if p > n {
			out = append(out, p)
		}
	}
	for p := range u.open.ports {
		if p > n && p <= maxUnitPorts && u.tags[p] == nil {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

// port is a port of the unit in the tree; it is marked when the unit's answer has alerts
// waiting (alert) or mothership has some open for it.
func (u unitView) port(n int, name, state string, alert bool, access string) treePort {
	t := u.tags[n]
	if t == nil {
		t = []tagJSON{}
	}
	p := treePort{N: n, Name: name, Label: portLabel(u.d.Name, n, name), State: state, Alert: alert || u.open.ports[n] > 0,
		Access: access, Tags: t, Bookmarked: u.marks.ports[n]}
	if portset.IsSystem(n) {
		p.Kind = portops.System
	}
	return p
}

// usbPort is a USB console of the unit's answer in the tree.
func (u unitView) usbPort(p portops.Port) treePort {
	t := treePort{N: p.N, Name: p.Name, Label: portLabel(u.d.Name, p.N, p.Name), State: p.State,
		Alert: p.Alert.Count > 0 || u.open.usb[p.ID] > 0, Access: p.Access, Tags: u.usbTags[p.ID],
		Bookmarked: u.marks.usb[p.ID], Kind: portops.USBKind, USB: p.ID}
	if t.Tags == nil {
		t.Tags = []tagJSON{}
	}
	return t
}

// usbPortOf is the USB console of the id in the unit's answer; false when it is not there, or
// there is no answer.
func (u unitView) usbPortOf(a portsAnswer, got bool, usb string) (treePort, bool) {
	if unansweredWhy(u, a, got) != "" {
		return treePort{}, false
	}
	p, ok := usbByID(a.ports, usb)
	if !ok {
		return treePort{}, false
	}
	return u.usbPort(p), true
}

// unansweredWhy is why the unit's ports are not as it answered (a is its answer, got
// whether it came in time), "" when they are.
func unansweredWhy(u unitView, a portsAnswer, got bool) string {
	switch {
	case u.ask.level == mpolicy.None:
		return u.ask.why
	case !got:
		return noAnswer
	case a.err != nil:
		return "the unit could not be asked: " + unitText(a.err.Error())
	case len(a.ports) == 0: // the unit's policy, newer than what mothership last heard
		return noPorts
	}
	return ""
}

// treePortsOf is the unit's ports in the tree, and whether they are as its unit answered
// (a is its answer, got whether it came in time); without an answer, its known ports, each
// with the reason as its state, named from a fresh answer in the ports cache if there is
// one.
func (s *Server) treePortsOf(u unitView, a portsAnswer, got bool) ([]treePort, bool) {
	out := []treePort{}
	why := unansweredWhy(u, a, got)
	if why == "" {
		for _, p := range a.ports {
			if p.Kind == portops.USBKind {
				out = append(out, u.usbPort(p))
				continue
			}
			out = append(out, u.port(p.N, unitText(p.Name), unitText(p.State), p.Alert.Count > 0, p.Access))
		}
		return out, true
	}
	for _, n := range u.knownPorts() {
		out = append(out, u.port(n, unitText(s.cachedPortName(u.d.ID, n)), why, false, ""))
	}
	return out, false
}

// asksOf is which units to ask, and at which level.
func asksOf(units []unitView) map[string]constDevice {
	out := map[string]constDevice{}
	for _, u := range units {
		if u.ask.level != mpolicy.None {
			out[u.d.ID] = u.ask
		}
	}
	return out
}

// branchCounts is "online/total" of the ports beneath each of the branches given, of the
// units the person may see.
func (s *Server) branchCounts(v *store.View, sc *scope, branches []store.Branch) map[string]string {
	type tally struct{ online, total int }
	shown := map[string]*tally{}
	for _, b := range branches {
		shown[b.ID] = &tally{}
	}
	for _, d := range v.Devices() {
		if sc.level[d.Branch] == rights.None {
			continue
		}
		live := s.Reg.Live(d.ID)
		n := helloPorts(live)
		sc.up(d.Branch, func(a string) {
			if t := shown[a]; t != nil {
				t.total += n
				if live.Online {
					t.online += n
				}
			}
		})
	}
	out := map[string]string{}
	for id, t := range shown {
		out[id] = strconv.Itoa(t.online) + "/" + strconv.Itoa(t.total)
	}
	return out
}

// treeNodeOf is the branch's node for the person, with its units to ask, or false if the
// person may not see the branch. The units' ports are filled in once they answered.
func (s *Server) treeNodeOf(v *store.View, sc *scope, id string) (treeNode, []unitView, bool) {
	b, ok := v.Branch(id)
	if !ok || !sc.canView(id) {
		return treeNode{}, nil, false
	}
	level := sc.level[id]
	n := treeNode{ID: id, Name: b.Name, PathOnly: level == rights.None, Admin: level == rights.Admin,
		Branches: []treeBranch{}, Constellations: []treeConst{}, Units: []treeUnit{}}
	if !n.PathOnly {
		n.Color, n.Note = safeColor(b.Color), b.Note
	}
	branches, devices := rights.VisibleChildren(v, sc.user, id) // no devices for a path-only branch
	counts := s.branchCounts(v, sc, branches)
	for _, c := range branches {
		t := treeBranch{ID: c.ID, Name: c.Name, PathOnly: sc.level[c.ID] == rights.None,
			Admin: sc.level[c.ID] == rights.Admin, Count: counts[c.ID]}
		if !t.PathOnly {
			t.Color = safeColor(c.Color)
		}
		n.Branches = append(n.Branches, t)
	}
	if !n.PathOnly {
		for _, c := range v.Constellations() {
			if sc.constBranch(c) == id {
				n.Constellations = append(n.Constellations, treeConst{ID: c.ID, Name: c.Name,
					Count: count(len(tags.MatchingPorts(v, sc.user, c, s.usbThere)), "port")})
			}
		}
	}
	marks := bookmarksOf(v, sc.user)
	open := s.openPorts()
	var units []unitView
	for _, d := range devices {
		live := s.Reg.Live(d.ID)
		units = append(units, unitViewOf(v, sc, d, live, marks[d.ID], open[d.ID]))
		n.Units = append(n.Units, treeUnit{ID: d.ID, Name: d.Name, Online: live.Online, Since: sinceText(live), Ports: []treePort{}})
	}
	return n, units, true
}

// sinceText is when the unit came online or went offline, "" if it has not linked since
// mothership started.
func sinceText(l registry.Live) string {
	if l.Since.IsZero() {
		return ""
	}
	return stamp(l.Since)
}

// treeAPI is GET /api/tree/{id}: the branch's node, 404 for one the person may not see.
func (s *Server) treeAPI(w http.ResponseWriter, r *http.Request, me string) {
	var node treeNode
	var units []unitView
	var ok bool
	s.DB.View(func(v *store.View) { node, units, ok = s.treeNodeOf(v, scopeOf(v, me), r.PathValue("id")) })
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such branch"})
		return
	}
	answers := s.askUnits(asksOf(units), s.nameOf(me))
	for i, u := range units {
		a, got := answers[u.d.ID]
		node.Units[i].Ports, node.Units[i].Answered = s.treePortsOf(u, a, got)
	}
	writeJSON(w, http.StatusOK, node)
}

// matchesText says whether s contains q (already lower case), case ignored.
func matchesText(s, q string) bool { return strings.Contains(strings.ToLower(s), q) }
