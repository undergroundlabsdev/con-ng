// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"errors"
	"net/http"

	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/bookmarks"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/portlabel"
)

// Bookmarks (mothership layout design, point 4): GET /api/bookmarks lists the person's
// bookmarks of ports they may see now, each with its port's state as its unit answers
// (asked as the tree asks: through the ports cache, all at once, within constAskWait);
// POST /api/bookmarks sets or clears one, without asking a unit.

// bookmarkJSON is a bookmark as the page reads it, its port as the tree has it (treePort):
// Label is "Device – Port name (N)" (portLabel); State the unit's, or why there is none
// ("no answer yet", "offline since …", "the unit has no such port"); Access the unit's
// answer, "" when the port cannot be opened now.
type bookmarkJSON struct {
	Device string    `json:"device"`
	Unit   string    `json:"unit"`
	Port   int       `json:"port"`
	USB    string    `json:"usb,omitempty"` // a USB console's id: pages name it by that ("usb-ID")
	Label  string    `json:"label"`
	Online bool      `json:"online"`
	State  string    `json:"state"`
	Alert  bool      `json:"alert"`
	Access string    `json:"access"`
	Tags   []tagJSON `json:"tags"`
}

// Ref is the port in addresses.
func (b bookmarkJSON) Ref() string { return portRef(b.Port, b.USB) }

type tagJSON struct {
	Name  string `json:"name"`
	Color string `json:"color"`
	Ink   string `json:"ink"`
}

// portLabel is the label of a port: "Device – Port name (N)", with "port N" for the name
// of a port that has none; a defined system's N is its label, NET-A to NET-P (portlabel),
// so that a serial port and a system of one name are told apart.
func portLabel(device string, n int, name string) string {
	if name == "" {
		name = portlabel.Called(n)
	}
	return device + " – " + name + " (" + portlabel.Label(n) + ")"
}

// cachedPortName is the name of a port from a fresh answer in the ports cache (any
// level), "" when there is none: it never asks the unit. It looks the device's entries up
// by their keys (unitPorts's: portsKey), not by scanning the cache.
func (s *Server) cachedPortName(deviceID string, n int) string {
	now := s.now()
	s.portsMu.Lock()
	defer s.portsMu.Unlock()
	for _, l := range []mpolicy.Level{mpolicy.Manage, mpolicy.Use, mpolicy.Watch, mpolicy.None} {
		for _, sys := range []mpolicy.Level{mpolicy.None, mpolicy.Use, mpolicy.Watch} {
			e, ok := s.portsCache[portsKey(deviceID, l, sys)]
			if !ok || e.at.IsZero() || e.err != nil || now.Sub(e.at) >= portsFresh {
				continue
			}
			if p, ok := portByNumber(e.ports, n); ok && p.Name != "" {
				return p.Name
			}
		}
	}
	return ""
}

// bookmarkList is the person's bookmarks of ports they may see now, in the order made:
// what GET /api/bookmarks gives (ask: their units asked) and the front page's strip draws
// (not ask: only answers fresh in the ports cache, so that the page never waits on a unit).
func (s *Server) bookmarkList(me string, ask bool) []bookmarkJSON {
	var marks []store.Bookmark
	var usb []store.USBBookmark
	units := map[string]unitView{}
	var order []unitView
	open := s.openPorts()
	s.DB.View(func(v *store.View) {
		sc := scopeOf(v, me)
		marks, usb = bookmarks.Visible(v, me), bookmarks.VisibleUSB(v, me)
		add := func(id string) {
			if _, ok := units[id]; ok {
				return
			}
			d, ok := v.Device(id)
			if !ok {
				return
			}
			u := unitViewOf(v, sc, d, s.Reg.Live(d.ID), portMarks{}, open[d.ID])
			units[d.ID] = u
			order = append(order, u)
		}
		for _, b := range marks {
			add(b.Device)
		}
		for _, b := range usb {
			add(b.Device)
		}
	})
	var answers map[string]portsAnswer
	if ask {
		answers = s.askUnits(asksOf(order), s.nameOf(me))
	} else {
		answers = s.cachedAnswers(asksOf(order))
	}
	out := []bookmarkJSON{}
	for _, b := range marks {
		u, ok := units[b.Device]
		if !ok {
			continue
		}
		a, got := answers[u.d.ID]
		p := s.bookmarkPort(u, a, got, b.Port)
		out = append(out, bookmarkJSON{Device: u.d.ID, Unit: u.d.Name, Port: b.Port, Label: p.Label,
			Online: u.live.Online, State: p.State, Alert: p.Alert, Access: p.Access, Tags: p.Tags})
	}
	for _, b := range usb { // those that are there now, after the others
		u := units[b.Device]
		a, got := answers[b.Device]
		if p, ok := u.usbPortOf(a, got, b.USB); ok {
			out = append(out, bookmarkJSON{Device: u.d.ID, Unit: u.d.Name, Port: p.N, USB: p.USB, Label: p.Label,
				Online: u.live.Online, State: p.State, Alert: p.Alert, Access: p.Access, Tags: p.Tags})
		}
	}
	return out
}

// bookmarkPort is a bookmarked port as the tree would show it: as its unit answered, or
// with the reason there is no answer (named from a fresh answer in the ports cache).
func (s *Server) bookmarkPort(u unitView, a portsAnswer, got bool, n int) treePort {
	if why := unansweredWhy(u, a, got); why != "" {
		return u.port(n, unitText(s.cachedPortName(u.d.ID, n)), why, false, "")
	}
	for _, p := range a.ports {
		if p.N == n {
			return u.port(n, unitText(p.Name), unitText(p.State), p.Alert.Count > 0, p.Access)
		}
	}
	return u.port(n, "", "the unit has no such port", false, "")
}

// cachedAnswers are the answers fresh in the ports cache for the units given: it never
// asks a unit.
func (s *Server) cachedAnswers(asks map[string]constDevice) map[string]portsAnswer {
	now := s.now()
	out := map[string]portsAnswer{}
	s.portsMu.Lock()
	defer s.portsMu.Unlock()
	for id, d := range asks {
		e, ok := s.portsCache[portsKey(id, d.serial, d.systems)]
		if ok && !e.at.IsZero() && now.Sub(e.at) < portsFresh {
			out[id] = portsAnswer{e.ports, e.err}
		}
	}
	return out
}

func (s *Server) bookmarksList(w http.ResponseWriter, r *http.Request, me string) {
	writeJSON(w, http.StatusOK, s.bookmarkList(me, true))
}

// pinnedList is GET /api/pinned: the pinned constellations the person sees, as the front
// page's strip draws them again with its bookmarks.
func (s *Server) pinnedList(w http.ResponseWriter, r *http.Request, me string) {
	var out []constTile
	s.DB.View(func(v *store.View) { out = s.pinnedConstellations(v, scopeOf(v, me)) })
	writeJSON(w, http.StatusOK, out)
}

// bookmarksSet is POST /api/bookmarks with {"device":ID,"port":N,"on":bool}, a USB console's port
// being "usb-ID": 204, or 400
// with the reason (403 for a request not from mothership's own pages).
func (s *Server) bookmarksSet(w http.ResponseWriter, r *http.Request, me string) {
	var req struct {
		Device string   `json:"device"`
		Port   jsonPort `json:"port"`
		On     bool     `json:"on"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.Device == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "That is not a bookmark: it needs a unit, a port and on or off."})
		return
	}
	set := func() error { return bookmarks.Set(s.saving(r), me, req.Device, req.Port.n, req.On) }
	if usb := req.Port.usb; usb != "" {
		if d, l, ok := s.deviceLevel(me, req.Device); ok && req.On {
			o := offerOf(l, s.Reg.Live(d.ID))
			if _, err := s.findUSB(d.ID, s.nameOf(me), o, usb); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": sentence(unitText(err.Error()))})
				return
			}
		}
		set = func() error { return bookmarks.SetUSB(s.saving(r), me, req.Device, usb, req.On) }
	}
	switch err := set(); {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, bookmarks.ErrTooMany), errors.Is(err, bookmarks.ErrBadPort), errors.Is(err, bookmarks.ErrNoUSB),
		errors.Is(err, bookmarks.ErrNoDevice), errors.Is(err, bookmarks.ErrNoRights):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "The bookmark could not be saved."})
	}
}
