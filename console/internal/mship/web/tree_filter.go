// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"con-ng/console/internal/portlabel"
	"net/http"
	"strconv"
	"strings"

	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
)

// The tree's filter (mothership layout design, point 1): GET /api/tree?q=TEXT gives the
// ports of the units the person may see whose unit name, port name, port number or tag
// names match, case ignored, each with its branch's path. A unit's name, its ports'
// numbers and tags match without asking it; its ports' names need its answer, so one search
// asks at most filterAskMost units (those whose name or tags match first), and gives at
// most filterMatchMost ports.

const (
	filterAskMost   = 32
	filterMatchMost = 200
	filterTooMany   = "More units than one search asks: narrow the filter"
)

type filterUnitJSON struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type filterMatch struct {
	Path []crumb        `json:"path"`
	Unit filterUnitJSON `json:"unit"`
	Port treePort       `json:"port"`
}

type filterAnswer struct {
	Matches []filterMatch `json:"matches"`
	More    bool          `json:"more"` // more ports matched than were given
	Note    string        `json:"note"` // filterTooMany when units were left unasked
}

// filterUnit is a unit the person may see, with its branch's path; named says its name
// matches (all its ports do).
type filterUnit struct {
	unitView
	path  []crumb
	named bool
}

// tagged says whether one of its ports has a tag that matches.
func (u filterUnit) tagged(q string) bool {
	for _, list := range u.usbTags {
		for _, t := range list {
			if matchesText(t.Name, q) {
				return true
			}
		}
	}
	for _, list := range u.tags {
		for _, t := range list {
			if matchesText(t.Name, q) {
				return true
			}
		}
	}
	return false
}

// portNumberIn is the port number q gives, as "2" or "(2)"; 0 if none.
func portNumberIn(q string) int {
	n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(q, "("), ")"))
	if err != nil || n < 1 {
		return 0
	}
	return n
}

// portMatches says whether the port's number, name or one of its tags matches.
func portMatches(p treePort, q string, num int) bool {
	if p.USB != "" && matchesText(portlabel.Label(p.N), q) { // "usb-1", as it is shown
		return true
	}
	if p.USB == "" && p.N == num || matchesText(p.Name, q) {
		return true
	}
	for _, t := range p.Tags {
		if matchesText(t.Name, q) {
			return true
		}
	}
	return false
}

// filterAsks is which units one search asks: those offering the person their ports, the
// ones whose name or tags match first, at most filterAskMost; and the note when any was
// left out.
func filterAsks(units []filterUnit, q string) (map[string]constDevice, string) {
	asks := map[string]constDevice{}
	note := ""
	for _, first := range []bool{true, false} {
		for _, u := range units {
			if u.ask.level == mpolicy.None || (u.named || u.tagged(q)) != first {
				continue
			}
			if len(asks) == filterAskMost {
				note = filterTooMany
				continue
			}
			asks[u.d.ID] = u.ask
		}
	}
	return asks, note
}

// treeFilter is GET /api/tree?q=TEXT. A blank q matches nothing.
func (s *Server) treeFilter(w http.ResponseWriter, r *http.Request, me string) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	out := filterAnswer{Matches: []filterMatch{}}
	if q == "" {
		writeJSON(w, http.StatusOK, out)
		return
	}
	var units []filterUnit
	open := s.openPorts()
	s.DB.View(func(v *store.View) {
		sc := scopeOf(v, me)
		marks := bookmarksOf(v, me)
		paths := map[string][]crumb{}
		for _, d := range v.Devices() { // by name
			if sc.level[d.Branch] == rights.None {
				continue
			}
			if _, ok := paths[d.Branch]; !ok {
				paths[d.Branch] = pathOf(v, d.Branch)
			}
			units = append(units, filterUnit{unitView: unitViewOf(v, sc, d, s.Reg.Live(d.ID), marks[d.ID], open[d.ID]),
				path: paths[d.Branch], named: matchesText(d.Name, q)})
		}
	})
	var asks map[string]constDevice
	asks, out.Note = filterAsks(units, q)
	answers := s.askUnits(asks, s.nameOf(me))
	num := portNumberIn(q)
	for _, u := range units {
		a, got := answers[u.d.ID]
		ports, _ := s.treePortsOf(u.unitView, a, got)
		for _, p := range ports {
			if !u.named && !portMatches(p, q, num) {
				continue
			}
			if len(out.Matches) == filterMatchMost {
				out.More = true
				writeJSON(w, http.StatusOK, out)
				return
			}
			out.Matches = append(out.Matches, filterMatch{Path: u.path, Unit: filterUnitJSON{ID: u.d.ID, Name: u.d.Name}, Port: p})
		}
	}
	writeJSON(w, http.StatusOK, out)
}
