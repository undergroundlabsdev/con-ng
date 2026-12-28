// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"con-ng/console/internal/portlabel"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/tags"
	"con-ng/console/internal/portops"
)

// Constellations (design 10.1): saved selections of ports by their tags, any or all of
// them, optionally within a branch. A constellation grants nothing: each person sees only
// the matching ports of devices their branch rights show (tags.MatchingPorts).
//
// Who sees one: whoever may see its branch (Root's when it has none), as a level on it or
// on a branch beneath it. It stands in the tree under that branch (tree.go; for a person
// with a level on the branch) and, pinned, as a tile in the front page's strip. Its page
// lists the matching ports with the state their unit gives and, for the terminal the
// person may open, a link that opens its window on the front page (/?open=ID:N, in the
// same browser tab, with that tab's windows); the list (GET /c, the top bar's
// "Constellations") every one the person sees. Who may make, edit and delete one is
// checked by package tags: Root's admins any, a branch's admins those within a branch they
// administer.

// constTile is a constellation in the strip and on the list: how many of its ports the
// person may see, and Bad when one of them is on a device that is not online (neither asks
// the units: their ports' states are on the constellation's page).
type constTile struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Color string `json:"color"` // #rrggbb
	Count string `json:"count"` // "3 ports", "3 ports, 1 offline", "no tags"
	Bad   bool   `json:"bad"`
}

// count is a number of things: "1 port", "2 ports".
func count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return strconv.Itoa(n) + " " + what + "s"
}

// constBranch is the branch a constellation stands in: its scope, or Root's when it has
// none (or one that is not there: package tags refuses to leave one).
func (sc *scope) constBranch(c store.Constellation) string {
	if _, ok := sc.byID[c.Scope]; ok {
		return c.Scope
	}
	return sc.root
}

// seesConstellation says whether the user may see the constellation: they may see its
// branch, by a level on it or on a branch beneath it.
func (sc *scope) seesConstellation(c store.Constellation) bool {
	return sc.visible[sc.constBranch(c)]
}

// constTileOf is the constellation's tile for the user.
func (s *Server) constTileOf(v *store.View, sc *scope, c store.Constellation) constTile {
	t := constTile{ID: c.ID, Name: c.Name, Color: safeColor(c.Color)}
	if len(c.Tags) == 0 {
		t.Count = "no tags"
		return t
	}
	ports := tags.MatchingPorts(v, sc.user, c, s.usbThere)
	online := map[string]bool{}
	offline := 0
	for _, p := range ports {
		on, ok := online[p.DeviceID]
		if !ok {
			on = s.Reg.Live(p.DeviceID).Online
			online[p.DeviceID] = on
		}
		if !on {
			offline++
		}
	}
	t.Count = count(len(ports), "port")
	if offline > 0 {
		t.Count += fmt.Sprintf(", %d offline", offline)
		t.Bad = true
	}
	return t
}

// pinnedConstellations are the pinned constellations the user sees: the front page's strip
// has them after the bookmarks.
func (s *Server) pinnedConstellations(v *store.View, sc *scope) []constTile {
	out := []constTile{}
	for _, c := range v.Constellations() {
		if c.Pinned && sc.seesConstellation(c) {
			out = append(out, s.constTileOf(v, sc, c))
		}
	}
	return out
}

// constOf is the constellation the path names, if the user may see it.
func constOf(v *store.View, sc *scope, id string) (store.Constellation, bool) {
	c, ok := v.Constellation(id)
	return c, ok && sc.seesConstellation(c)
}

// ruleOf is a constellation's tags as chips, by name.
func ruleOf(v *store.View, c store.Constellation) []chip {
	var out []chip
	for _, id := range c.Tags {
		if t, ok := v.Tag(id); ok {
			out = append(out, chipOf(t))
		}
	}
	sortChips(out)
	return out
}

func sortChips(c []chip) {
	slices.SortFunc(c, func(a, b chip) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
}

// whereOf is where a constellation gathers ports, in words.
func whereOf(v *store.View, c store.Constellation) string {
	if c.Scope == "" {
		return "anywhere"
	}
	return "within " + pathText(v, c.Scope)
}

// --- The list (GET /c) ---

// constRow is a constellation on the list.
type constRow struct {
	Tile  constTile
	Match string // "any" or "all"
	Rule  []chip
	Where string
	Pin   bool
}

func (s *Server) constellationsPage(w http.ResponseWriter, r *http.Request, me string) {
	data := map[string]any{"Me": s.viewerOf(me)}
	s.DB.View(func(v *store.View) {
		sc := scopeOf(v, me)
		var list []constRow
		for _, c := range v.Constellations() {
			if sc.seesConstellation(c) {
				list = append(list, constRow{Tile: s.constTileOf(v, sc, c), Match: c.Match, Rule: ruleOf(v, c),
					Where: whereOf(v, c), Pin: c.Pinned})
			}
		}
		data["List"], data["MayMake"] = list, len(scopesFor(v, sc)) > 0
	})
	render(w, http.StatusOK, "constellations.html", data)
}

// --- A constellation's page (GET /c/{id}) ---

// constPort is a port on a constellation's page. State, Alerts and Link are the unit's
// answer, or say why there is none.
type constPort struct {
	DeviceID, Device, Branch string // the device's id, its name, its branch's path
	N                        int
	USB                      string // a USB console's id
	Name                     string // the port's name, as the unit answered ("port N" else)
	Tags                     []chip
	State, Alerts            string
	Link                     string // "open", "watch" or "": the terminal the person may open
}

// constDevice is what the page needs of a device with matching ports: whether to ask its
// unit, at which level, or why not.
type constDevice struct {
	level   mpolicy.Level // asked at; None: not asked
	serial  mpolicy.Level // the offer on the unit's serial ports (unitPortsWith)
	systems mpolicy.Level // the offer on its defined systems
	why     string        // why not asked: the device's link state, or the offer's reason
}

// constDeviceOf is whether to ask the device's unit, at which level, for a person at
// level on its branch, or why not: it is offline, or offers the person no ports.
func constDeviceOf(d store.Device, live registry.Live, level rights.Level) constDevice {
	o := offerOf(level, live)
	switch {
	case !live.Online:
		return constDevice{why: stateText(d, live)}
	case o.ask() == mpolicy.None:
		return constDevice{why: o.Why}
	}
	return constDevice{level: o.ask(), serial: o.Level, systems: o.Systems}
}

// constAskWait bounds how long a constellation's page and the tree (tree.go) wait for
// their units' answers, asked at once: a unit that answers later is shown as not answering
// in time (its answer is used again by the next look within 2 s, portsFresh).
var constAskWait = 3 * time.Second

type portsAnswer struct {
	ports []portops.Port
	err   error
}

// askUnits asks each device's unit for its ports at the level given, all at once, and
// gives the answers that came within constAskWait.
func (s *Server) askUnits(devs map[string]constDevice, name string) map[string]portsAnswer {
	waiting := map[string]chan portsAnswer{}
	for id, d := range devs {
		if d.level == mpolicy.None {
			continue
		}
		ch := make(chan portsAnswer, 1)
		waiting[id] = ch
		go func(id string, d constDevice) {
			p, err := s.unitPortsWith(id, name, d.serial, d.systems)
			ch <- portsAnswer{p, err}
		}(id, d)
	}
	got := map[string]portsAnswer{}
	timer := time.NewTimer(constAskWait)
	defer timer.Stop()
	late := false
	for id, ch := range waiting {
		if !late {
			select {
			case a := <-ch:
				got[id] = a
			case <-timer.C:
				late = true
			}
			continue
		}
		select {
		case a := <-ch:
			got[id] = a
		default:
		}
	}
	return got
}

// Ref is the port in addresses; Called, its number as it is shown ("USB-1").
func (p constPort) Ref() string    { return portRef(p.N, p.USB) }
func (p constPort) Called() string { return portlabel.Label(p.N) }

// fill puts the unit's answer for its port into p.
func (p *constPort) fill(d constDevice, a portsAnswer, answered bool) {
	switch {
	case d.level == mpolicy.None:
		p.State = d.why
		return
	case !answered:
		p.State = "the unit did not answer in time"
		return
	case a.err != nil:
		p.State = "the unit could not be asked: " + unitText(a.err.Error())
		return
	case len(a.ports) == 0: // the unit's policy, newer than what mothership last heard
		p.State = noPorts
		return
	}
	u, ok := portByNumber(a.ports, p.N)
	if !ok {
		p.State = "the unit has no such port"
		return
	}
	if u.Label != "" {
		p.Name = unitText(u.Label)
	}
	p.State = unitText(u.State)
	if n := u.Alert.Count; n > 0 {
		p.Alerts = count(n, "alert")
		if u.Alert.Last != "" {
			p.Alerts += ": " + unitText(u.Alert.Last)
		}
	}
	p.Link = openWord(levelOf(u.Access))
}

func (s *Server) constellationPage(w http.ResponseWriter, r *http.Request, me string) {
	data := map[string]any{"Me": s.viewerOf(me)}
	var ports []constPort
	devs := map[string]constDevice{}
	found := false
	s.DB.View(func(v *store.View) {
		sc := scopeOf(v, me)
		c, ok := constOf(v, sc, r.PathValue("id"))
		if !ok {
			return
		}
		found = true
		data["C"], data["Tile"], data["Rule"], data["Where"] = c, s.constTileOf(v, sc, c), ruleOf(v, c), whereOf(v, c)
		data["Manage"] = tags.MayManage(v, me, c.Scope)
		data["Path"] = pathOf(v, sc.constBranch(c))
		// A branch shown only as the way to one beneath gives its constellations' notes no
		// more than its own (tree.go).
		if sc.level[sc.constBranch(c)] > rights.None {
			data["Note"] = c.Note
		}
		for _, m := range tags.MatchingPorts(v, me, c, func(string, string) bool { return true }) {
			d, _ := v.Device(m.DeviceID)
			if _, seen := devs[d.ID]; !seen {
				devs[d.ID] = constDeviceOf(d, s.Reg.Live(d.ID), sc.level[d.Branch])
			}
			p := constPort{DeviceID: d.ID, Device: d.Name, Branch: pathText(v, d.Branch), N: m.Port, USB: m.USB,
				Name: "port " + strconv.Itoa(m.Port)}
			ids := d.PortTags[m.Port]
			if m.USB != "" {
				ids = tags.USBTags(d, m.USB)
			}
			for _, id := range ids {
				if t, ok := v.Tag(id); ok {
					p.Tags = append(p.Tags, chipOf(t))
				}
			}
			sortChips(p.Tags)
			ports = append(ports, p)
		}
	})
	if !found {
		http.NotFound(w, r)
		return
	}
	answers := s.askUnits(devs, s.nameOf(me))
	open := s.openPorts()
	// A USB console is a port only while its unit lists it.
	ports = slices.DeleteFunc(ports, func(p constPort) bool {
		_, there := usbByID(answers[p.DeviceID].ports, p.USB)
		return p.USB != "" && !there
	})
	s.DB.View(func(v *store.View) { // counted again: the answers may have told of USB consoles
		data["Tile"] = s.constTileOf(v, scopeOf(v, me), data["C"].(store.Constellation))
	})
	for i := range ports {
		if ports[i].USB != "" {
			u, _ := usbByID(answers[ports[i].DeviceID].ports, ports[i].USB)
			ports[i].N, ports[i].Name = u.N, calledPort(u.N)
		}
		a, ok := answers[ports[i].DeviceID]
		ports[i].fill(devs[ports[i].DeviceID], a, ok)
		// Without the unit's own count (offline, say), mothership's open alerts mark it.
		if n := open[ports[i].DeviceID].of(ports[i].N, ports[i].USB); n > 0 && ports[i].Alerts == "" {
			ports[i].Alerts = count(n, "alert") + " open on mothership"
		}
	}
	data["Ports"] = ports
	render(w, http.StatusOK, "constellation.html", data)
}

// --- Making, editing and deleting ---

// constForm is the form of a constellation.
type constForm struct {
	Name, Note, Color, Match, Scope string
	Pinned                          bool
	Tags                            []uint16
}

func constFormOf(c store.Constellation) constForm {
	return constForm{Name: c.Name, Note: c.Note, Color: c.Color, Match: c.Match, Scope: c.Scope, Pinned: c.Pinned, Tags: c.Tags}
}

// postedConst reads the form; a tag that is not a number is refused.
func postedConst(r *http.Request) (constForm, error) {
	f := constForm{Name: r.PostFormValue("name"), Note: r.PostFormValue("note"), Color: r.PostFormValue("color"),
		Match: r.PostFormValue("match"), Scope: r.PostFormValue("scope"), Pinned: r.PostFormValue("pinned") != ""}
	for _, x := range r.PostForm["tag"] {
		n, err := strconv.ParseUint(x, 10, 16)
		if err != nil {
			return f, badForm("There is no such tag.")
		}
		f.Tags = append(f.Tags, uint16(n))
	}
	return f, nil
}

func (f constForm) record(id string) store.Constellation {
	return store.Constellation{ID: id, Name: f.Name, Note: f.Note, Color: f.Color, Pinned: f.Pinned,
		Tags: f.Tags, Match: f.Match, Scope: f.Scope}
}

// scopesFor lists the branches the user may scope a constellation to: "" (anywhere) and
// every branch for Root's admins; for anyone else, the branches they administer.
func scopesFor(v *store.View, sc *scope) []option {
	var out []option
	for _, b := range v.Branches() {
		if sc.level[b.ID] == rights.Admin {
			out = append(out, option{b.ID, pathText(v, b.ID)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	if sc.level[sc.root] == rights.Admin {
		out = append([]option{{"", "anywhere"}}, out...)
	}
	return out
}

// constEditView draws the form of a new constellation (id "") or of one to edit, with an
// error from the last form if there is one.
func (s *Server) constEditView(w http.ResponseWriter, status int, me, id string, f constForm, errText string) {
	if f.Color == "" {
		f.Color = defaultColor
	}
	if f.Match == "" {
		f.Match = "any"
	}
	data := map[string]any{"Me": s.viewerOf(me), "ID": id, "Form": f, "Error": errText}
	s.DB.View(func(v *store.View) {
		// Its own branch is among them: only who may manage it edits it.
		data["Scopes"] = scopesFor(v, scopeOf(v, me))
		var all []chip
		for _, t := range v.Tags() {
			c := chipOf(t)
			c.On = slices.Contains(f.Tags, t.ID)
			all = append(all, c)
		}
		data["Tags"] = all
	})
	render(w, status, "constellation-edit.html", data)
}

// constDone answers a form: on to the page given on success (and the change logged), the
// form again with the refusal otherwise.
func (s *Server) constDone(w http.ResponseWriter, r *http.Request, me, id string, f constForm, err error, what, to string) {
	if err = tagRefusal(err); err != nil {
		s.constEditView(w, statusOf(err), me, id, f, err.Error())
		return
	}
	s.logf("web: %s (by %s from %s)", what, s.nameOf(me), addrOf(r))
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// makesAny says whether the user may make a constellation anywhere at all.
func (s *Server) makesAny(me string) bool {
	var ok bool
	s.DB.View(func(v *store.View) { ok = len(scopesFor(v, scopeOf(v, me))) > 0 })
	return ok
}

func (s *Server) newConstellationPage(w http.ResponseWriter, r *http.Request, me string) {
	if !s.makesAny(me) {
		http.Error(w, "this needs administrator rights on a branch", http.StatusForbidden)
		return
	}
	s.constEditView(w, http.StatusOK, me, "", constForm{}, "")
}

func (s *Server) createConstellation(w http.ResponseWriter, r *http.Request, me string) {
	if !s.makesAny(me) {
		http.Error(w, "this needs administrator rights on a branch", http.StatusForbidden)
		return
	}
	err := form(w, r)
	var f constForm
	if err == nil {
		f, err = postedConst(r)
	}
	var id string
	if err == nil {
		id, err = tags.CreateConstellation(s.saving(r), me, f.record(""))
	}
	s.constDone(w, r, me, "", f, err, "constellation "+strings.TrimSpace(f.Name)+" made", "/c/"+id)
}

// constManaged is the constellation the path names, if the user may manage it; it answers
// for the request if not: 404 for one the user may not see (as for one that does not
// exist), 403 for one the user may see but not manage.
func (s *Server) constManaged(w http.ResponseWriter, r *http.Request, me string) (store.Constellation, bool) {
	var c store.Constellation
	var seen, may bool
	s.DB.View(func(v *store.View) {
		if c, seen = constOf(v, scopeOf(v, me), r.PathValue("id")); seen {
			may = tags.MayManage(v, me, c.Scope)
		}
	})
	switch {
	case !seen:
		http.NotFound(w, r)
	case !may:
		http.Error(w, "this needs administrator rights on the constellation's branch", http.StatusForbidden)
	}
	return c, seen && may
}

func (s *Server) editConstellationPage(w http.ResponseWriter, r *http.Request, me string) {
	if c, ok := s.constManaged(w, r, me); ok {
		s.constEditView(w, http.StatusOK, me, c.ID, constFormOf(c), "")
	}
}

func (s *Server) editConstellation(w http.ResponseWriter, r *http.Request, me string) {
	c, ok := s.constManaged(w, r, me)
	if !ok {
		return
	}
	err := form(w, r)
	var f constForm
	if err == nil {
		f, err = postedConst(r)
	}
	if err == nil {
		err = tags.EditConstellation(s.saving(r), me, f.record(c.ID))
	}
	s.constDone(w, r, me, c.ID, f, err, "constellation "+c.Name+" edited (now "+strings.TrimSpace(f.Name)+")", "/c/"+c.ID)
}

func (s *Server) deleteConstellation(w http.ResponseWriter, r *http.Request, me string) {
	c, ok := s.constManaged(w, r, me)
	if !ok {
		return
	}
	err := form(w, r)
	if err == nil && r.PostFormValue("confirm") != "yes" {
		err = badForm("Tick the box to confirm the deletion.")
	}
	if err == nil {
		err = tags.DeleteConstellation(s.saving(r), me, c.ID)
	}
	s.constDone(w, r, me, c.ID, constFormOf(c), err, "constellation "+c.Name+" deleted", "/c")
}
