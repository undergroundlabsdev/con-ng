// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"con-ng/console/internal/portlabel"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/tags"
)

// Tags (design 10): the Tags page, where Root's admins make, edit and delete tags, and a
// port's tags on its device's page, set by the admins of the device's branch with a picker.
// Who may do what is checked by package tags; the routes check it too, so that a refusal is
// a 403 before any form is read.

// --- Chips ---

var hexColor = regexp.MustCompile(`^#[0-9a-f]{6}$`)

// chip is a tag as a page shows it: its name on its colour, in the ink that reads on it.
type chip struct {
	ID                    uint16
	Name, Comment         string
	Color, Ink            string // #rrggbb both: they go into a style attribute
	On                    bool   // a picker's box is ticked
	Ports, Constellations int    // what uses it (the Tags page)
}

// chipOf is a tag's chip. Its colour is the stored one only if it is #rrggbb (package tags
// stores no other), so that nothing else can reach a style attribute.
func chipOf(t store.Tag) chip {
	c := strings.ToLower(t.Color)
	if !hexColor.MatchString(c) {
		c = defaultColor
	}
	return chip{ID: t.ID, Name: t.Name, Comment: t.Comment, Color: c, Ink: inkOn(c)}
}

// inkOn is black or white, whichever has the more contrast with the colour (by WCAG's
// relative luminance: black from 0.179 up).
func inkOn(c string) string {
	lin := func(hex string) float64 {
		v, _ := strconv.ParseUint(hex, 16, 8)
		s := float64(v) / 255
		if s <= 0.04045 {
			return s / 12.92
		}
		return math.Pow((s+0.055)/1.055, 2.4)
	}
	l := 0.2126*lin(c[1:3]) + 0.7152*lin(c[3:5]) + 0.0722*lin(c[5:7])
	if l > 0.179 {
		return "#000000"
	}
	return "#ffffff"
}

// --- Refusals ---

// tagRefusal turns a refusal of package tags into one to show on a form: 403 without the
// rights, 404 for a tag or constellation that is not there, 409 for a name taken or the
// most tags there can be, 400 for the rest. Other errors are kept as they are (500).
func tagRefusal(err error) error {
	var fe *formError
	if err == nil || errors.As(err, &fe) {
		return err
	}
	rest, ok := strings.CutPrefix(err.Error(), "tags: ")
	if !ok {
		return err
	}
	status := http.StatusBadRequest
	switch {
	case errors.Is(err, tags.ErrNoRights):
		status = http.StatusForbidden
	case errors.Is(err, tags.ErrNameTaken), errors.Is(err, tags.ErrTooMany):
		status = http.StatusConflict
	case err == tags.ErrNoTag: // the tag edited or deleted is gone (a list naming none is a 400)
		status = http.StatusNotFound
	case errors.Is(err, tags.ErrNoConstellation):
		status = http.StatusNotFound
	}
	return &formError{status, sentence(rest)}
}

// --- The Tags page (Root's admins) ---

// tagForm is what the new-tag form holds.
type tagForm struct{ Name, Color, Comment string }

// tagsView draws the Tags page, with the new-tag form as given and an error from the last
// form if there is one.
func (s *Server) tagsView(w http.ResponseWriter, status int, me string, nf tagForm, errText string) {
	if nf.Color == "" {
		nf.Color = defaultColor
	}
	data := map[string]any{"Me": s.viewerOf(me), "Error": errText, "New": nf, "Max": tags.MaxTags, "MaxOnPort": tags.MaxOnPort}
	s.DB.View(func(v *store.View) {
		var rows []chip
		for _, t := range v.Tags() {
			c := chipOf(t)
			c.Ports, c.Constellations = tags.Uses(v, t.ID, s.usbThere)
			rows = append(rows, c)
		}
		data["Tags"] = rows
	})
	render(w, status, "tags.html", data)
}

func (s *Server) tagsPage(w http.ResponseWriter, r *http.Request, me string) {
	s.tagsView(w, http.StatusOK, me, tagForm{}, "")
}

// tagDone answers a form of the Tags page: back to it on success (and the change logged),
// the page with the refusal otherwise.
func (s *Server) tagDone(w http.ResponseWriter, r *http.Request, me string, nf tagForm, err error, what string) {
	if err = tagRefusal(err); err != nil {
		s.tagsView(w, statusOf(err), me, nf, err.Error())
		return
	}
	s.logf("web: %s (by %s from %s)", what, s.nameOf(me), addrOf(r))
	http.Redirect(w, r, "/tags", http.StatusSeeOther)
}

func (s *Server) createTag(w http.ResponseWriter, r *http.Request, me string) {
	err := form(w, r)
	nf := tagForm{Name: r.PostFormValue("name"), Color: r.PostFormValue("color"), Comment: r.PostFormValue("comment")}
	if err == nil {
		_, err = tags.Create(s.saving(r), me, nf.Name, nf.Color, nf.Comment)
	}
	s.tagDone(w, r, me, nf, err, "tag "+strings.TrimSpace(nf.Name)+" made")
}

// tagOf is the tag the path names; false if there is none.
func (s *Server) tagOf(r *http.Request) (store.Tag, bool) {
	n, err := strconv.ParseUint(r.PathValue("id"), 10, 16)
	if err != nil {
		return store.Tag{}, false
	}
	var t store.Tag
	var ok bool
	s.DB.View(func(v *store.View) { t, ok = v.Tag(uint16(n)) })
	return t, ok
}

func (s *Server) editTag(w http.ResponseWriter, r *http.Request, me string) {
	t, ok := s.tagOf(r)
	if !ok {
		s.tagDone(w, r, me, tagForm{}, notFound("There is no such tag (any more)."), "")
		return
	}
	err := form(w, r)
	name := r.PostFormValue("name")
	if err == nil {
		err = tags.Edit(s.saving(r), me, t.ID, name, r.PostFormValue("color"), r.PostFormValue("comment"))
	}
	s.tagDone(w, r, me, tagForm{}, err, "tag "+t.Name+" edited (now "+strings.TrimSpace(name)+")")
}

func (s *Server) deleteTag(w http.ResponseWriter, r *http.Request, me string) {
	t, ok := s.tagOf(r)
	if !ok {
		s.tagDone(w, r, me, tagForm{}, notFound("There is no such tag (any more)."), "")
		return
	}
	err := form(w, r)
	if err == nil && r.PostFormValue("confirm") != "yes" {
		err = badForm("Tick the box to confirm the deletion.")
	}
	if err == nil {
		err = tags.Delete(s.saving(r), me, t.ID)
	}
	s.tagDone(w, r, me, tagForm{}, err, "tag "+t.Name+" deleted")
}

// --- A port's tags (the device's page and its picker) ---

// portTagRow is a port's line in the device page's port tags.
type portTagRow struct {
	N    int
	USB  string // a USB console's id
	Tags []chip
}

// Ref is the port in addresses; Called, its number as it is shown ("USB-1").
func (r portTagRow) Ref() string    { return portRef(r.N, r.USB) }
func (r portTagRow) Called() string { return portlabel.Label(r.N) }

// portTagRows lists a device's ports with their tags: every port of the unit, as its last
// hello counted them (none known: none), and any port beyond them that carries tags.
func portTagRows(v *store.View, d store.Device, unitPorts int) []portTagRow {
	unitPorts = min(max(unitPorts, 0), tags.MaxPort)
	var rows []portTagRow
	for p := 1; p <= tags.MaxPort; p++ {
		if p > unitPorts && len(d.PortTags[p]) == 0 {
			continue
		}
		rows = append(rows, portTagRow{N: p, Tags: chipsOf(v, d.PortTags[p])})
	}
	return rows
}

func chipsOf(v *store.View, ids []uint16) (out []chip) {
	for _, id := range ids {
		if t, ok := v.Tag(id); ok {
			out = append(out, chipOf(t))
		}
	}
	sortChips(out)
	return out
}

// usbTagRows are the unit's USB consoles that are there, as far as its last answer tells.
func (s *Server) usbTagRows(v *store.View, d store.Device) []portTagRow {
	var rows []portTagRow
	s.usbMu.Lock()
	seen := maps.Clone(s.usbSeen[d.ID].there)
	s.usbMu.Unlock()
	for id, n := range seen {
		if s.usbThere(d.ID, id) {
			rows = append(rows, portTagRow{N: n, USB: id, Tags: chipsOf(v, tags.USBTags(d, id))})
		}
	}
	slices.SortFunc(rows, func(a, b portTagRow) int { return a.N - b.N })
	return rows
}

// tagPort is the port that a form or a query of the tag picker names: a serial port, or a USB
// console that is there now.
func (s *Server) tagPort(me string, d store.Device, text string) (n int, usb string, err error) {
	if _, usb, ok := parsePort(text); ok && usb != "" {
		p, err := s.findUSB(d.ID, s.nameOf(me), offerOf(rights.Admin, s.Reg.Live(d.ID)), usb)
		if err != nil {
			return 0, "", badForm(sentence(unitText(err.Error())))
		}
		return p.N, usb, nil
	}
	n, err = portNumber(text)
	return n, "", err
}

// portNumber reads a port's number from a form or query: 1 to 48.
func portNumber(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, badForm(fmt.Sprintf("The port is a number from 1 to %d.", tags.MaxPort))
	}
	if n < 1 || n > tags.MaxPort {
		return 0, badForm(fmt.Sprintf("There is no port %d (ports are 1 to %d).", n, tags.MaxPort))
	}
	return n, nil
}

// pickerView draws a port's tag picker: every tag, those in on ticked, with an error from
// the last form if there is one.
func (s *Server) pickerView(w http.ResponseWriter, status int, me string, d store.Device, port int, usb string, on []uint16, errText string) {
	data := map[string]any{"Me": s.viewerOf(me), "Error": errText, "Called": calledPort(port), "Ref": portRef(port, usb), "USB": usb != "", "Max": tags.MaxOnPort,
		"ID": d.ID, "Name": d.Name}
	s.DB.View(func(v *store.View) {
		data["Path"] = pathOf(v, d.Branch)
		var all []chip
		for _, t := range v.Tags() {
			c := chipOf(t)
			c.On = slices.Contains(on, t.ID)
			all = append(all, c)
		}
		data["Tags"] = all
	})
	render(w, status, "port-tags.html", data)
}

// portTagsAdmin checks that the user administers the device's branch, answering for the
// request if not: 404 for a device the user may not see (as for one that does not exist),
// 403 for one the user may see but not manage.
func (s *Server) portTagsAdmin(w http.ResponseWriter, r *http.Request, me string) (store.Device, bool) {
	d, l, ok := s.deviceLevel(me, r.PathValue("id"))
	if !ok {
		http.NotFound(w, r)
		return d, false
	}
	if l < rights.Admin {
		http.Error(w, "this needs administrator rights on the device's branch", http.StatusForbidden)
		return d, false
	}
	return d, true
}

// portTagsPage is GET /d/{id}/tags?port=N: the picker of port N's tags.
func (s *Server) portTagsPage(w http.ResponseWriter, r *http.Request, me string) {
	d, ok := s.portTagsAdmin(w, r, me)
	if !ok {
		return
	}
	port, usb, err := s.tagPort(me, d, r.URL.Query().Get("port"))
	if err != nil {
		s.deviceView(w, r, statusOf(err), me, d.ID, err.Error())
		return
	}
	on := d.PortTags[port]
	if usb != "" {
		on = tags.USBTags(d, usb)
	}
	s.pickerView(w, http.StatusOK, me, d, port, usb, on, "")
}

// setPortTags is POST /d/{id}/tags: port N's tags are the ticked ones (none: no tags).
func (s *Server) setPortTags(w http.ResponseWriter, r *http.Request, me string) {
	d, ok := s.portTagsAdmin(w, r, me)
	if !ok {
		return
	}
	err := form(w, r)
	var port int
	var usb string
	if err == nil {
		port, usb, err = s.tagPort(me, d, r.PostFormValue("port"))
	}
	if err != nil {
		s.deviceView(w, r, statusOf(err), me, d.ID, err.Error())
		return
	}
	var ids []uint16
	for _, x := range r.PostForm["tag"] {
		n, perr := strconv.ParseUint(x, 10, 16)
		if perr != nil {
			err = badForm("There is no such tag.")
			break
		}
		ids = append(ids, uint16(n))
	}
	if err == nil {
		if usb != "" {
			err = tagRefusal(tags.SetUSBTags(s.saving(r), me, d.ID, usb, ids))
		} else {
			err = tagRefusal(tags.SetPortTags(s.saving(r), me, d.ID, port, ids))
		}
	}
	if err != nil {
		s.pickerView(w, statusOf(err), me, d, port, usb, ids, err.Error())
		return
	}
	var names []string
	s.DB.View(func(v *store.View) {
		x, _ := v.Device(d.ID)
		set := x.PortTags[port]
		if usb != "" {
			set = tags.USBTags(x, usb)
		}
		for _, id := range set {
			t, _ := v.Tag(id)
			names = append(names, t.Name)
		}
	})
	what := "none"
	if len(names) > 0 {
		what = strings.Join(names, ", ")
	}
	s.logf("web: tags of %s of %s set: %s (by %s from %s)", calledPort(port), d.Name, what, s.nameOf(me), addrOf(r))
	http.Redirect(w, r, "/d/"+d.ID, http.StatusSeeOther)
}
