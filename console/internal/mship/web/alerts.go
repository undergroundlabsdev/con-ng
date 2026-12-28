// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"con-ng/console/internal/mpolicy"
	mevents "con-ng/console/internal/mship/events"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/portset"
)

// The alerts nobody has acknowledged (events design 4.2, 4.3): the Alerts page (/alerts),
// grouped per port with Acknowledge for those who may; the count in the top bar; the
// summary every page polls (/api/alerts/summary) for the count and the browser
// notification (static/alerts.js); and the red marks of ports with open alerts in the tree,
// the strip and the Devices page. A person sees the alerts of the devices they may see
// (viewer or above on the device's branch); mothership's own not about a device only
// Root's admins. events_page.go is a device's history.

// EventStore is mothership's store of events and open alerts (events.Store).
type EventStore interface {
	OpenAlerts() []mevents.OpenAlert
	Dropped(device string, port int) int
	Close(device string, port int, ids []uint64, by string) (int, error)
	Cursor(device string) (run string, next uint64)
	Search(q mevents.Query) ([]mevents.Stored, bool)
}

// heldWait is how long an alert acknowledged on its unit waits for the unit's ack event
// before mothership closes it itself.
var heldWait = 60 * time.Second

// heldAck is an alert being acknowledged on its unit: the request went, the unit's ack
// event has not yet closed it here.
type heldAck struct {
	device string
	port   int
	by     string
	sent   time.Time
}

// shownAlert is an open alert a person may see, with the name of its device ("" for
// mothership's own), the person's level there (on Root for mothership's own), and whether
// it is being acknowledged on its unit (held: shown, but neither counted nor offered).
type shownAlert struct {
	mevents.OpenAlert
	name  string
	level rights.Level
	held  bool
}

// openAlerts is the store's open alerts, newest first, and which of them are held. It first
// lets go of the held alerts the unit's ack event closed, and closes on mothership, in the
// name of who acknowledged them, those the unit has not acknowledged within heldWait.
func (s *Server) openAlerts() ([]mevents.OpenAlert, map[uint64]bool) {
	if s.Events == nil {
		return nil, nil
	}
	open := s.Events.OpenAlerts()
	there := map[uint64]bool{}
	for _, a := range open {
		there[a.ID] = true
	}
	type portBy struct {
		device string
		port   int
		by     string
	}
	late := map[portBy][]uint64{}
	held := map[uint64]bool{}
	now := s.now()
	s.heldMu.Lock()
	for id, h := range s.held {
		switch {
		case !there[id]:
			delete(s.held, id)
		case now.Sub(h.sent) >= heldWait:
			delete(s.held, id)
			k := portBy{h.device, h.port, h.by}
			late[k] = append(late[k], id)
		default:
			held[id] = true
		}
	}
	s.heldMu.Unlock()
	if len(late) == 0 {
		return open, held
	}
	for k, ids := range late {
		n, err := s.Events.Close(k.device, k.port, ids, k.by)
		switch {
		case err != nil:
			s.logf("web: %s's alerts on port %d, not acknowledged by the unit, could not be closed: %v", k.device, k.port, err)
		case n > 0:
			s.logf("web: the unit of %s did not acknowledge %s on port %d within %s: closed on mothership",
				k.device, count(n, "alert"), k.port, heldWait)
		}
	}
	return s.Events.OpenAlerts(), held
}

// hold keeps alerts as being acknowledged on their unit, from now.
func (s *Server) hold(ids []uint64, device string, port int, by string) {
	now := s.now()
	s.heldMu.Lock()
	defer s.heldMu.Unlock()
	if s.held == nil {
		s.held = map[uint64]heldAck{}
	}
	for _, id := range ids {
		s.held[id] = heldAck{device, port, by, now}
	}
}

// unheld are the alerts given but those held.
func unheld(all []shownAlert) []shownAlert {
	var out []shownAlert
	for _, a := range all {
		if !a.held {
			out = append(out, a)
		}
	}
	return out
}

// alertsFor are the open alerts the person may see, newest first, held ones included. A
// device that is no longer there shows none.
func (s *Server) alertsFor(me string) []shownAlert {
	if s.Events == nil {
		return nil
	}
	open, held := s.openAlerts()
	var out []shownAlert
	s.DB.View(func(v *store.View) {
		root := rights.LevelOn(v, me, v.Meta().RootID)
		type seen struct {
			name  string
			level rights.Level
		}
		devs := map[string]seen{}
		for _, a := range open {
			if a.Device == "" {
				if root == rights.Admin {
					out = append(out, shownAlert{a, "", root, held[a.ID]})
				}
				continue
			}
			d, ok := devs[a.Device]
			if !ok {
				if dev, there := v.Device(a.Device); there {
					d = seen{dev.Name, rights.LevelOn(v, me, dev.Branch)}
				}
				devs[a.Device] = d
			}
			if d.level >= rights.Viewer {
				out = append(out, shownAlert{a, d.name, d.level, held[a.ID]})
			}
		}
	})
	return out
}

// openCount is how many alerts are open on a device's ports, by number, and on its USB consoles,
// by id.
type openCount struct {
	ports map[int]int
	usb   map[string]int
}

func (c openCount) of(n int, usb string) int {
	if usb != "" {
		return c.usb[usb]
	}
	return c.ports[n]
}

// openPorts is how many alerts are open on each port (1 and up) of each device, for the
// marks, held ones left out: the person's rights are the caller's to apply.
func (s *Server) openPorts() map[string]openCount {
	out := map[string]openCount{}
	open, held := s.openAlerts()
	for _, a := range open {
		if a.Device == "" || a.Port < 1 || held[a.ID] {
			continue
		}
		if _, ok := out[a.Device]; !ok {
			out[a.Device] = openCount{map[int]int{}, map[string]int{}}
		}
		switch {
		case a.USB != "":
			out[a.Device].usb[a.USB]++
		case !portset.IsUSB(a.Port): // of an adapter nobody knows: in the list of alerts alone
			out[a.Device].ports[a.Port]++
		}
	}
	return out
}

// openByDevice is how many alerts are open on each device, its port 0 included, held ones
// left out.
func (s *Server) openByDevice() map[string]int {
	out := map[string]int{}
	open, held := s.openAlerts()
	for _, a := range open {
		if a.Device != "" && !held[a.ID] {
			out[a.Device]++
		}
	}
	return out
}

// alertLabel names where an alert is: "Device – Port name (N)" as the tree names ports
// (the name from a fresh answer in the ports cache, never a new request), "Device – the
// unit (0)" for the unit itself, "mothership" for mothership's own. A USB console's name is the
// one its unit last gave; one that is known to be away says so.
func (s *Server) alertLabel(device, name string, port int, usb string) string {
	switch {
	case portset.IsUSB(port):
		l := portLabel(name, port, "")
		if usb != "" {
			l = portLabel(name, port, s.usbName(device, usb))
		}
		if there, known := s.usbState(device, usb); usb != "" && known && !there {
			l += ", " + usbAway
		}
		return l
	case device == "":
		return "mothership"
	case port == 0:
		return portLabel(name, 0, "the unit")
	}
	return portLabel(name, port, unitText(s.cachedPortName(device, port)))
}

// eventText is a text a unit gave, fit to be shown: valid UTF-8, one line, at most 300
// bytes (as the unit's ring keeps it).
func eventText(t string) string {
	t = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(t, ""))
	if len(t) > 300 {
		cut := 297
		for cut > 0 && !utf8.RuneStart(t[cut]) {
			cut--
		}
		t = t[:cut] + "..."
	}
	return t
}

// mayAck says whether a person at level on the device's branch (on Root, for mothership's
// own: device "") may acknowledge the alerts of the port, or why not. A port of a unit
// needs manage on it, as the port's settings page does: an administrator of the device's
// branch, and the unit's policy letting mothership manage (as the unit last told it; a
// unit not heard from since mothership started is acknowledged on mothership only, which
// asks nothing of it). Port 0, the unit itself, and a defined system, for which the unit
// keeps no mark, are acknowledged on mothership only, by the branch's administrators.
func mayAck(device string, port int, level rights.Level, live registry.Live) (bool, string) {
	switch {
	case device == "" && level < rights.Admin:
		return false, "Only administrators of Root acknowledge mothership's own alerts."
	case device == "":
		return true, ""
	case level < rights.Admin:
		return false, "Only administrators of the device's branch acknowledge its alerts."
	case port == 0 || portset.IsSystem(port) || live.Hello == nil:
		return true, ""
	case !has(live.Hello.Can, "manage"):
		return false, "This unit's version does not let mothership acknowledge its alerts."
	}
	p, _ := unitPolicy(live.Hello)
	switch p.PortLevel() {
	case mpolicy.Manage:
		return true, ""
	case mpolicy.None:
		return false, "This unit's policy offers no ports to mothership."
	}
	return false, "This unit's policy allows " + p.PortLevel().String() + " only: its alerts are acknowledged on the unit."
}

// ackHere says whether the alerts of a USB console are closed on mothership alone: it is not
// there now (or which one it was is not known), so its unit can take no acknowledgement for it.
// The branch's administrators do that, whatever the unit's policy.
func (s *Server) ackHere(device string, port int, usb string) bool {
	return portset.IsUSB(port) && !s.usbThere(device, usb)
}

// mayAckNow is mayAck, for a USB console too.
func (s *Server) mayAckNow(device string, port int, usb string, level rights.Level) (bool, string) {
	if s.ackHere(device, port, usb) {
		port = 0
	}
	return mayAck(device, port, level, s.Reg.Live(device))
}

// --- The Alerts page ---

// alertGroup is a port's open alerts on the Alerts page.
type alertGroup struct {
	Device  string // "" for mothership's own
	Port    int
	USB     string // a USB console's id
	Label   string
	Alerts  []alertLine
	Dropped int    // the oldest, dropped past 50
	IDs     string // the alerts shown, for Acknowledge, but those held
	Held    int    // those being acknowledged on the unit
	CanAck  bool
	Why     string // why not
	History string // the device's events, "" for mothership's own
	Open    string // "open", "watch" or "": the terminal the person may open
}

type alertLine struct {
	Time time.Time
	Text string
	Held bool // being acknowledged on the unit
}

// Count is the group's alerts in words.
func (g alertGroup) Count() string { return count(len(g.Alerts)+g.Dropped, "alert") }

// Ref is the group's port in the form.
func (g alertGroup) Ref() string { return portRef(g.Port, g.USB) }

// alertOpen is the word for a terminal on an alert's port, by the person's rights and what the
// unit last told, without asking it: "" for mothership's own alerts and the unit's.
func (s *Server) alertOpen(a shownAlert) string {
	if a.Device == "" || a.Port == 0 {
		return ""
	}
	live := s.Reg.Live(a.Device)
	o := offerOf(a.level, live)
	switch {
	case portset.IsSystem(a.Port):
		return openWord(o.Systems)
	case portset.IsUSB(a.Port) && (!usbOffered(live) || !s.usbThere(a.Device, a.USB)):
		return ""
	}
	return openWord(o.Level)
}

// alertGroups are the person's open alerts per port, the port of the newest first; only: of
// that device alone ("": of all).
func (s *Server) alertGroups(me, only string) []alertGroup {
	var out []alertGroup
	at := map[string]int{}
	told := map[string]bool{}
	for _, a := range s.alertsFor(me) {
		if only != "" && a.Device != only {
			continue
		}
		k := a.Device + " " + strconv.Itoa(a.Port) + " " + a.USB
		i, ok := at[k]
		if !ok {
			g := alertGroup{Device: a.Device, Port: a.Port, USB: a.USB, Label: s.alertLabel(a.Device, a.name, a.Port, a.USB)}
			// The count of those dropped is the number's, whatever adapters it had: told once.
			if n := a.Device + " " + strconv.Itoa(a.Port); !told[n] {
				told[n] = true
				g.Dropped = s.Events.Dropped(a.Device, a.Port)
			}
			if a.Device != "" {
				g.History = "/d/" + a.Device + "/events"
			}
			g.Open = s.alertOpen(a)
			g.CanAck, g.Why = s.mayAckNow(a.Device, a.Port, a.USB, a.level)
			i = len(out)
			at[k] = i
			out = append(out, g)
		}
		g := &out[i]
		g.Alerts = append(g.Alerts, alertLine{a.Time, eventText(a.Text), a.held})
		if a.held {
			g.Held++
			continue
		}
		if g.IDs != "" {
			g.IDs += " "
		}
		g.IDs += strconv.FormatUint(a.ID, 10)
	}
	return out
}

const alertsNote = "alerts" // the Alerts page's key among the flashes

// alertsPage is GET /alerts: all that the person may see, or with device=ID that unit's.
func (s *Server) alertsPage(w http.ResponseWriter, r *http.Request, me string) {
	only, of := r.URL.Query().Get("device"), ""
	if only != "" {
		d, _, ok := s.deviceLevel(me, only)
		if !ok {
			http.NotFound(w, r)
			return
		}
		of = d.Name
	}
	note := s.takeNote(me, alertsNote)
	render(w, http.StatusOK, "alerts.html", map[string]any{
		"Me": s.viewerOf(me), "Title": "Alerts", "Groups": s.alertGroups(me, only), "Only": only, "Of": of, "None": s.Events == nil,
		"Notice": note.notice, "Error": note.err})
}

// --- Acknowledge ---

// maxAckIDs bounds the ids one Acknowledge names: a port keeps at most 50 open.
const maxAckIDs = 1000

// ackIDs reads the ids posted: each field ids holds one or more, apart by spaces or commas.
func ackIDs(r *http.Request) ([]uint64, bool) {
	var out []uint64
	for _, f := range r.PostForm["ids"] {
		for _, w := range strings.FieldsFunc(f, func(r rune) bool { return r == ' ' || r == ',' }) {
			id, err := strconv.ParseUint(w, 10, 64)
			if err != nil || id == 0 || len(out) == maxAckIDs {
				return nil, false
			}
			out = append(out, id)
		}
	}
	return out, len(out) > 0
}

// ackAlerts is POST /alerts/ack: fields device ("" for mothership's own), port and ids, the
// alerts the person was shown. Those of the port are closed on mothership, as the person's
// acknowledgement. With the unit online, those its present run raised are acknowledged on
// it (ack, seen = their number): its ack event then closes them here, the oldest of its
// run, which are those shown; were mothership to close them first, that event would close
// as many newer ones. When the unit cannot be told they are closed here all the same, and
// the page says so; with the unit offline, its own mark stays until acknowledged there.
func (s *Server) ackAlerts(w http.ResponseWriter, r *http.Request, me string) {
	e := form(w, r)
	device := r.PostFormValue("device")
	port, usb, isPort := parsePort(r.PostFormValue("port"))
	if n, err := strconv.Atoi(r.PostFormValue("port")); err == nil && portset.IsUSB(n) {
		port, isPort = n, true // alerts without an id
	}
	ids, ok := ackIDs(r)
	switch {
	case e != nil || !isPort || port < 0 || port > maxUnitPorts && !portset.IsSystem(port) && !portset.IsUSB(port) ||
		(device == "" && (port != 0 || usb != "")):
		http.Error(w, "That is not a port's alerts.", http.StatusBadRequest)
		return
	case !ok:
		http.Error(w, "No alerts were named.", http.StatusBadRequest)
		return
	case s.Events == nil:
		http.Error(w, "mothership keeps no events.", http.StatusServiceUnavailable)
		return
	}
	var level rights.Level
	var dev store.Device
	there := true
	s.DB.View(func(v *store.View) {
		if device == "" {
			level = rights.LevelOn(v, me, v.Meta().RootID)
			return
		}
		if dev, there = v.Device(device); there {
			level = rights.LevelOn(v, me, dev.Branch)
		}
	})
	if !there || (device != "" && level == rights.None) {
		http.NotFound(w, r)
		return
	}
	live := s.Reg.Live(device)
	name := s.nameOf(me)
	if usb != "" {
		// The number is the alerts' own; whether the adapter is there now, the unit's list says.
		if port = s.usbAlertPort(device, usb); port == 0 {
			http.Error(w, "Those alerts are no longer there.", http.StatusNotFound)
			return
		}
		s.findUSB(device, name, offerOf(level, live), usb)
	}
	if ok, why := s.mayAckNow(device, port, usb, level); !ok {
		http.Error(w, why, http.StatusForbidden)
		return
	}
	what := "mothership's own"
	if device != "" {
		what = dev.Name + " " + portlabel.Called(port)
	}
	if !s.still(r, s.ackNeed(device, port, usb)) {
		return
	}
	all, current := s.ackSplit(device, port, usb, ids)
	closeIDs := all
	note := pageNote{notice: "The alerts were acknowledged."}
	switch {
	case len(all) == 0:
		note.notice = "Those alerts were already acknowledged."
	case device == "" || port == 0 || portset.IsSystem(port) || s.ackHere(device, port, usb):
	case live.Hello == nil:
		note.notice = "This unit has not linked since mothership started: its alerts were closed here only; the unit's own mark stays."
	case !live.Online:
		note.notice += " The unit's own mark stays until its alerts are acknowledged there."
	case len(current) > 0:
		if why := s.tellUnit(r, device, name, port, usb, len(current)); why == "it refused: "+noUSB {
			// Unplugged in the meantime: closed here alone.
		} else if why != "" {
			s.logf("web: %s's acknowledgement of %s's alerts could not be sent to the unit: %s", name, what, why)
			note = pageNote{err: "The alerts were acknowledged on mothership, but the unit could not be told (" + why +
				"): its own mark stays until its alerts are acknowledged there."}
		} else {
			// The unit's ack event closes the rest; until then they are held, so that a second
			// Acknowledge does not ask the unit for newer ones nobody saw.
			closeIDs = without(all, current)
			s.hold(current, device, port, name)
		}
	}
	if _, err := s.Events.Close(device, port, closeIDs, name); err != nil {
		s.logf("web: %s could not acknowledge %s's alerts: %v", name, what, err)
		note = pageNote{err: "The alerts could not be acknowledged: " + err.Error()}
	} else if len(all) > 0 {
		s.logf("web: %s acknowledged %s of %s (from %s)", name, count(len(all), "alert"), what, addrOf(r))
	}
	s.setNote(me, alertsNote, note)
	back := "/alerts"
	if device != "" && r.PostFormValue("only") == device { // from that unit's list
		back += "?device=" + url.QueryEscape(device)
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// ackSplit is which of the ids are open alerts of the device's port, but those held (their
// unit was already asked), and of those which came from the unit's present run (the run of
// its stream as the store last began it).
func (s *Server) ackSplit(device string, port int, usb string, ids []uint64) (all, current []uint64) {
	want := map[uint64]bool{}
	for _, id := range ids {
		want[id] = true
	}
	run := ""
	if device != "" {
		run, _ = s.Events.Cursor(device)
	}
	open, held := s.openAlerts()
	for _, a := range open {
		if a.Device != device || a.Port != port || a.USB != usb || !want[a.ID] || held[a.ID] {
			continue
		}
		all = append(all, a.ID)
		if run != "" && a.Run == run {
			current = append(current, a.ID)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	return all, current
}

// tellUnit acknowledges seen alerts of the port on the unit, in the person's name: "" when
// it did, else why not.
func (s *Server) tellUnit(r *http.Request, device, name string, port int, usb string, seen int) string {
	if s.Units == nil {
		return "mothership reaches no unit"
	}
	rep, err := s.control(r.Context(), device, link.Msg{Op: "ack", User: name, Level: mpolicy.Manage.String(), Port: port, USB: usb, Seen: seen})
	switch {
	case err != nil:
		return unitText(err.Error())
	case rep.Error != "":
		return "it refused: " + unitText(rep.Error)
	}
	return ""
}

// usbAlertPort is the number under which alerts of the USB console wait; 0: none do.
func (s *Server) usbAlertPort(device, usb string) int {
	for _, a := range s.Events.OpenAlerts() {
		if a.Device == device && a.USB == usb {
			return a.Port
		}
	}
	return 0
}

func without(all, drop []uint64) []uint64 {
	gone := map[uint64]bool{}
	for _, id := range drop {
		gone[id] = true
	}
	var out []uint64
	for _, id := range all {
		if !gone[id] {
			out = append(out, id)
		}
	}
	return out
}

// --- The summary every page polls ---

// alertSummary is GET /api/alerts/summary: the number of open alerts the person may see,
// the newest of them (null for none), and how many others came after the id given as
// after (all others without it): the browser notification's "and N more".
type alertSummary struct {
	Count  int           `json:"count"`
	Newest *summaryAlert `json:"newest"`
	More   int           `json:"more"`
}

type summaryAlert struct {
	ID     uint64 `json:"id"`
	Device string `json:"device"`
	Port   int    `json:"port"`
	USB    string `json:"usb,omitempty"`
	Label  string `json:"label"`
	Text   string `json:"text"`
}

func (s *Server) alertsSummary(w http.ResponseWriter, r *http.Request, me string) {
	var after uint64
	if a := r.URL.Query().Get("after"); a != "" {
		var err error
		if after, err = strconv.ParseUint(a, 10, 64); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "after is an alert's number."})
			return
		}
	}
	shown := unheld(s.alertsFor(me))
	out := alertSummary{Count: len(shown)}
	if len(shown) > 0 {
		n := shown[0]
		out.Newest = &summaryAlert{ID: n.ID, Device: n.Device, Port: n.Port, USB: n.USB, Label: s.alertLabel(n.Device, n.name, n.Port, n.USB),
			Text: eventText(n.Text)}
		for _, a := range shown[1:] {
			if a.ID > after {
				out.More++
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// alertsCount is the top bar's number: the open alerts the person may see.
func (s *Server) alertsCount(me string) int { return len(unheld(s.alertsFor(me))) }

// notes: what the Alerts page tells the person after an Acknowledge, once (post, redirect,
// get), kept as the port's settings page keeps its flashes.
func (s *Server) setNote(me, page string, n pageNote) {
	s.setFlashKey(me+" "+page, n)
}

func (s *Server) takeNote(me, page string) pageNote {
	return s.takeFlashKey(me + " " + page)
}
