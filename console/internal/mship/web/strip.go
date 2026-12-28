// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
)

// The front page (mothership layout design): the top bar's Branches button slides down the
// tree (tree.go's APIs, drawn by static/home.js), and the strip holds the person's
// bookmarked ports, then the pinned constellations. The page draws the strip; home.js draws
// the bookmarks again every 10 s from GET /api/bookmarks. A branch's old page, /b/{id},
// opens the front page with the tree open at it.

// crumb is one branch of a path.
type crumb struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// deviceTile is a device as the Devices page lists it and its API (GET /api/d/{id}) gives
// it. Model, Version, Bank and Internet are from the unit's last hello (empty, 0 or false
// before the first); Internet marks a unit that reaches mothership over the Internet
// (design 12.1.7).
type deviceTile struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Model    string `json:"model"`
	Version  string `json:"version"`
	Bank     int    `json:"bank"`
	Internet bool   `json:"internet"`
	Online   bool   `json:"online"`
	State    string `json:"state"`  // "online", "offline since …", …
	From     string `json:"from"`   // where the link comes from: "from ADDR since …", "last from ADDR", ""
	Health   string `json:"health"` // the age of the last health report
}

// refusalWarnAt is the number of the link listener's refusals in the last minute from
// which the strip warns of them (design 12.1.4).
const refusalWarnAt = 50

// refusalWarning is the strip's warning of the link listener's refusals, for a user who
// is an admin on Root: empty while they are below refusalWarnAt.
func (s *Server) refusalWarning(sc *scope) string {
	if s.LinkRefusals == nil || sc.level[sc.root] != rights.Admin {
		return ""
	}
	st := s.LinkRefusals()
	if st.LastMinute < refusalWarnAt {
		return ""
	}
	w := fmt.Sprintf("Link refusals running high: %d in the last minute", st.LastMinute)
	if len(st.Busiest) > 0 {
		w += " (busiest: " + strings.Join(st.Busiest, ", ") + ")"
	}
	return w
}

// defaultColor stands in for a colour that is not #rrggbb (rights checks every colour
// written, so only a damaged database has one).
const defaultColor = "#4a5262"

var colorRE = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

func safeColor(c string) string {
	if colorRE.MatchString(c) {
		return strings.ToLower(c)
	}
	return defaultColor
}

// maxDepth bounds every walk up the tree (as rights does), so a damaged database cannot
// loop.
const maxDepth = 1000

// scope is what one user may see: the level on every branch, and the branches shown to
// the user (a level on them or on something beneath, so the way there can be walked).
type scope struct {
	user    string
	root    string
	byID    map[string]store.Branch
	level   map[string]rights.Level
	visible map[string]bool
}

func scopeOf(v *store.View, user string) *scope {
	sc := &scope{user: user, root: v.Meta().RootID, byID: map[string]store.Branch{},
		level: map[string]rights.Level{}, visible: map[string]bool{}}
	for _, b := range v.Branches() {
		sc.byID[b.ID] = b
	}
	for id := range sc.byID {
		l := rights.LevelOn(v, user, id)
		sc.level[id] = l
		if l > rights.None {
			sc.up(id, func(a string) { sc.visible[a] = true })
		}
	}
	return sc
}

// up calls fn on the branch and each of its ancestors.
func (sc *scope) up(id string, fn func(id string)) {
	for i := 0; id != "" && i < maxDepth; i++ {
		b, ok := sc.byID[id]
		if !ok {
			return
		}
		fn(id)
		id = b.Parent
	}
}

// canView says whether the user may open the branch's page. Root's is open to everyone
// with a login (empty for a user without rights).
func (sc *scope) canView(id string) bool {
	return sc.visible[id] || (id == sc.root && id != "")
}

// pathOf is the branch's path, Root first.
func pathOf(v *store.View, id string) []crumb {
	var out []crumb
	for _, b := range rights.Path(v, id) {
		out = append(out, crumb{ID: b.ID, Name: b.Name})
	}
	return out
}

// pathText is the branch's path as one line: Root › Lab › Rack 1.
func pathText(v *store.View, id string) string {
	var names []string
	for _, c := range pathOf(v, id) {
		names = append(names, c.Name)
	}
	return strings.Join(names, " › ")
}

func deviceTileOf(d store.Device, l registry.Live, now time.Time) deviceTile {
	t := deviceTile{ID: d.ID, Name: d.Name, Online: l.Online, State: stateText(d, l), Health: "no health report"}
	if l.Hello != nil {
		t.Model, t.Version, t.Bank = l.Hello.Unit.Model, l.Hello.Unit.Version, l.Hello.Unit.Bank
		t.Internet = l.Hello.Internet
	}
	t.From = fromText(l, "")
	if l.Health != nil {
		t.Health = "health " + ago(now.Sub(l.HealthAt))
	}
	return t
}

// fromText is where the device's link comes from, in words, with verb before "from":
// "from ADDR since …" online, "last from ADDR" offline, "" before any link.
func fromText(l registry.Live, verb string) string {
	switch {
	case l.Addr == "":
		return ""
	case l.Online:
		return verb + "from " + l.Addr + " since " + stamp(l.Since)
	}
	return "last " + verb + "from " + l.Addr
}

// stateText is the state of a device's link in words.
func stateText(d store.Device, l registry.Live) string {
	switch {
	case l.Online:
		return "online"
	case !d.Enrolled:
		return "not joined yet"
	case !l.Since.IsZero():
		return "offline since " + stamp(l.Since)
	}
	return "offline"
}

// stamp is a time as the pages show it, in UTC to the minute.
func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

// secondStamp is a time to the second, as events are listed.
func secondStamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") }

// ago is how long ago, roughly: "40 s ago", "4 min ago", "3 h ago", "2 days ago".
func ago(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < 90*time.Second:
		return fmt.Sprintf("%d s ago", int(d/time.Second))
	case d < 90*time.Minute:
		return fmt.Sprintf("%d min ago", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d/time.Hour))
	}
	return fmt.Sprintf("%d days ago", int(d/(24*time.Hour)))
}

// homeData is the front page: the tree's top (Root, named), whether to open the tree at
// once (?tree=) and along which branches (the path of ?tree=ID, ids separated by spaces),
// the strip's bookmarks and pinned constellations, and the link refusals' warning.
type homeData struct {
	Root    crumb
	Show    bool
	Open    string
	Marks   []bookmarkJSON
	Pinned  []constTile
	Warning string
}

func (s *Server) homePage(w http.ResponseWriter, r *http.Request, me string) {
	var data homeData
	s.DB.View(func(v *store.View) {
		sc := scopeOf(v, me)
		root, _ := v.Branch(sc.root)
		data = homeData{Root: crumb{ID: root.ID, Name: root.Name},
			Pinned: s.pinnedConstellations(v, sc), Warning: s.refusalWarning(sc)}
		if q := r.URL.Query(); q.Has("tree") {
			data.Show = true
			if id := q.Get("tree"); id != "" && sc.canView(id) {
				var ids []string
				for _, c := range pathOf(v, id) {
					ids = append(ids, c.ID)
				}
				data.Open = strings.Join(ids, " ")
			}
		}
	})
	data.Marks = s.bookmarkList(me, false)
	render(w, http.StatusOK, "home.html", map[string]any{"Me": s.viewerOf(me), "Title": "Home", "H": data,
		"Notice": s.takeNote(me, homeNote).notice})
}

// branchPage is a branch's old page: the front page with the tree open at the branch.
func (s *Server) branchPage(w http.ResponseWriter, r *http.Request, me string) {
	id := r.PathValue("id")
	var ok bool
	s.DB.View(func(v *store.View) { ok = scopeOf(v, me).canView(id) })
	if !ok {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/?tree="+url.QueryEscape(id), http.StatusSeeOther)
}
