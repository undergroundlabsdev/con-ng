// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"time"

	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portops"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/unitid"
)

// A unit's ports on mothership (design 4.2, 5.1, 5.2): the device's page lists them from the
// unit's answer to a ports request; a port's terminal is the unit's own page (webterm),
// whose WebSocket mothership bridges to a port stream on the unit's link, for the person at
// their level on the device's branch (viewer: watch, operator: use, admin: manage), capped
// by the unit's policy as its hello (or its latest policy message) gave it. The unit
// enforces its policy itself; mothership offers no more than it allows.
//
// A unit's defined systems (ports 101-116) are listed after its serial ports and opened as
// they are, from a unit whose hello offers them (it has the setting systems), at the lower
// of the person's access, the unit's setting systems and use: nothing else is done on a system
// here (no settings, tags, bookmarks, alerts or break), and its host is shown only to those
// asked about at manage (the branch's administrators, where the unit's policy lets manage).
//
// This file: what a person is offered on a device's ports, and the list of them;
// terminal.go: a port's terminal.

// Units reaches the units over their links: mothership's link server (linkserver.Server).
type Units interface {
	// OpenPort opens a port stream for a person and gives it once the unit answered ok.
	OpenPort(deviceID string, h link.PortHeader) (net.Conn, error)
	// Control sends a port request and gives the unit's answer.
	Control(deviceID string, req link.Msg) (link.Msg, error)
}

// accessOf is the access on a port that a level on the device's branch gives.
func accessOf(l rights.Level) mpolicy.Level {
	switch l {
	case rights.Viewer:
		return mpolicy.Watch
	case rights.Operator:
		return mpolicy.Use
	case rights.Admin:
		return mpolicy.Manage
	}
	return mpolicy.None
}

// The reasons a person is offered no terminal.
const (
	notOffered = "not offered by this unit's version"
	noPorts    = "this unit's policy offers no ports to mothership"
	watchOnly  = "this unit's policy lets mothership only watch its ports"
)

// unitPolicy is the unit's policy for mothership as it last told it, checked as the link
// server checks a policy message: a unit that sent none, or one that is not a policy, is
// taken as the closed policy. note says which, "" for a good one.
func unitPolicy(h *link.Hello) (p mpolicy.Policy, note string) {
	if h == nil || len(h.Policy) == 0 {
		return mpolicy.Closed(), "none sent: taken as the closed policy"
	}
	p, err := mpolicy.FromMap(h.Policy)
	if err != nil {
		return p, "what the unit sent is not a policy (" + err.Error() + "): taken as the closed policy"
	}
	return p, ""
}

// portOffer is what mothership offers a person on a device's ports.
type portOffer struct {
	Level   mpolicy.Level // the access a serial port's terminal is opened at; None: none
	Systems mpolicy.Level // the access a defined system's terminal is opened at (at most use)
	Why     string        // why none, or what caps it; "" when nothing does
}

// ask is the level the unit is asked for its ports at: the higher of the two (the unit caps
// each kind by its own setting, and mothership caps each port again: askPorts); None: the
// person is offered no port, and the unit is not asked.
func (o portOffer) ask() mpolicy.Level { return max(o.Level, o.Systems) }

// systemsOf is the access the person is offered on the unit's defined systems: none unless
// the unit is online and its hello offers port streams and systems (its setting systems,
// which only such a unit sends), else the lower of the person's access, that setting and use.
func systemsOf(person rights.Level, live registry.Live) mpolicy.Level {
	h := live.Hello
	if h == nil || !live.Online || !has(h.Can, "port") || h.Systems == "" {
		return mpolicy.None
	}
	return min(accessOf(person), mpolicy.SystemsLevel(h.Systems), mpolicy.Use)
}

// offerOf is the person's offer, from their level on the device's branch and the unit's
// last hello: none for a unit whose version has no port streams, one offline, or one whose
// policy offers none; else the lower of the person's access and the policy's.
func offerOf(person rights.Level, live registry.Live) portOffer {
	switch {
	case live.Hello == nil:
		return portOffer{Why: "the unit has not linked since mothership started"}
	case !has(live.Hello.Can, "port"):
		return portOffer{Why: notOffered}
	}
	p, _ := unitPolicy(live.Hello)
	policy := p.PortLevel()
	sys := systemsOf(person, live)
	switch {
	case policy == mpolicy.None && sys == mpolicy.None:
		return portOffer{Why: noPorts}
	case !live.Online:
		return portOffer{Why: "the unit is offline"}
	}
	o := portOffer{Level: min(accessOf(person), policy), Systems: sys}
	o.Why = offerNote(policy, sys != mpolicy.None && mpolicy.SystemsLevel(live.Hello.Systems) == mpolicy.Watch, sys != mpolicy.None)
	return o
}

// offerNote is what caps the offer, in words, for the note beside the list: the unit's ports
// policy (none or watch) and, where the person is offered systems (systems), whether the
// unit's setting lets mothership only watch them (sysWatch). Without systems, as before.
func offerNote(policy mpolicy.Level, sysWatch, systems bool) string {
	switch {
	case !systems && policy == mpolicy.Watch:
		return watchOnly
	case !systems:
		return ""
	case policy == mpolicy.None && sysWatch:
		return "this unit's policy offers mothership its systems, none of its serial ports, and lets it only watch the systems"
	case policy == mpolicy.None:
		return "this unit's policy offers mothership its systems, none of its serial ports"
	case policy == mpolicy.Watch && sysWatch:
		return "this unit's policy lets mothership only watch its serial ports and its systems"
	case policy == mpolicy.Watch:
		return "this unit's policy lets mothership only watch its serial ports"
	case sysWatch:
		return "this unit's policy lets mothership only watch its systems"
	}
	return ""
}

// --- The ports list ---

// portsFresh is how long a unit's answer to a ports request (or the failure to get one) is
// used again: the device's page asks every 5 s, each terminal window on screen every 5 s, the
// tree and the strip every 10 s, and the unit has no need to answer each of them.
const portsFresh = 2 * time.Second

// portsEntry is a ports request for a device and a level: under way until done is closed,
// then its answer and when it came.
type portsEntry struct {
	done  chan struct{}
	at    time.Time
	ports []portops.Port
	err   error
}

// unitPorts asks the unit for its ports at the level given, in the person's name: its
// serial ports, port N at index N-1, then its defined systems by number (look a port up by
// its number: portByNumber), each with a list of who is on it (empty, never null), as the
// unit's own list has it, and the access it gives the person. One request at a time per device and level: who
// asks while one is under way waits for its answer, and an answer (or a failure) of the
// last 2 s is used again, so that pages and terminals polling a slow unit cannot fill its
// link's request slots.
func (s *Server) unitPorts(deviceID, name string, level mpolicy.Level) ([]portops.Port, error) {
	return s.unitPortsWith(deviceID, name, level, mpolicy.None)
}

// unitPortsWith is unitPorts with the person's offer on the defined systems: the unit is
// asked at the higher of level (the serial ports') and systems, the serial ports are listed
// at most at level (none: not listed), the systems after them at most at systems (none: not
// listed).
func (s *Server) unitPortsWith(deviceID, name string, level, systems mpolicy.Level) ([]portops.Port, error) {
	if s.Units == nil {
		return nil, errors.New("mothership reaches no unit")
	}
	key := portsKey(deviceID, level, systems)
	now := s.now()
	s.portsMu.Lock()
	if s.portsCache == nil {
		s.portsCache = map[string]*portsEntry{}
	}
	for k, e := range s.portsCache { // the cache holds only what is under way or fresh
		if !e.at.IsZero() && now.Sub(e.at) >= portsFresh {
			delete(s.portsCache, k)
		}
	}
	e, ok := s.portsCache[key]
	if !ok {
		e = &portsEntry{done: make(chan struct{})}
		s.portsCache[key] = e
	}
	s.portsMu.Unlock()
	if ok {
		<-e.done // bounded by Control's own timeouts
		return e.ports, e.err
	}
	// The entry is finished in a defer: were the request to panic, those waiting on it would
	// get a failure (used again for 2 s) instead of waiting for ever.
	var ports []portops.Port
	err := errors.New("the unit's ports could not be asked")
	defer func() {
		s.portsMu.Lock()
		e.ports, e.err, e.at = ports, err, s.now()
		s.portsMu.Unlock()
		close(e.done)
	}()
	ports, err = s.askPorts(deviceID, name, level, systems)
	return ports, err
}

// portsKey is a ports request's key in the cache: the device and the offer on the serial
// ports ("ID LEVEL"), and the offer on the defined systems when there is one ("ID LEVEL
// systems LEVEL").
func portsKey(deviceID string, level, systems mpolicy.Level) string {
	key := deviceID + " " + level.String()
	if systems != mpolicy.None {
		key += " systems " + systems.String()
	}
	return key
}

// maxUnitPorts bounds the serial port numbers taken from a unit: three I/O boards of 16.
const maxUnitPorts = 48

// portByNumber is port n of a list unitPorts gave; false when the unit listed none.
func portByNumber(ports []portops.Port, n int) (portops.Port, bool) {
	for _, p := range ports {
		if p.N == n {
			return p, true
		}
	}
	return portops.Port{}, false
}

// askPorts is one ports request: the unit's answer, by number, within the level asked: the
// serial ports 1 to the highest it listed, then the defined systems it listed (101-116, at
// most systems, the offer on them, and none without it; the host only at manage). The serial
// ports are at most at level, and none are listed at none.
func (s *Server) askPorts(deviceID, name string, level, systems mpolicy.Level) ([]portops.Port, error) {
	ask := max(level, systems)
	live := s.Reg.Live(deviceID)
	rep, err := s.Units.Control(deviceID, link.Msg{Op: "ports", User: name, Level: ask.String()})
	if err != nil {
		return nil, err
	}
	if rep.Error != "" {
		return nil, errors.New(rep.Error)
	}
	var got []portops.Port
	if err := json.Unmarshal(rep.Ports, &got); err != nil {
		return nil, fmt.Errorf("the unit's list of ports: %w", err)
	}
	// By number, from 1; the USB consoles after, then the systems.
	ports := []portops.Port{}
	var sys []portops.Port
	for _, p := range got {
		switch {
		case portset.IsSystem(p.N):
			if _, dup := portByNumber(sys, p.N); dup || p.Kind != portops.System || systems == mpolicy.None {
				continue
			}
			p.Access = min(levelOf(p.Access), systems, mpolicy.Use).String()
			if ask < mpolicy.Manage {
				p.Host = "" // for the branch's administrators only
			}
			p.ID = unitid.Valid(p.ID)
			if p.Protocol != portops.Telnet {
				p.Protocol = "" // SSH
			}
			p.Name, p.Label, p.State, p.Host = unitText(p.Name), unitText(p.Label), unitText(p.State), unitText(p.Host)
			p.Line, p.Settings, p.CTS, p.DSR = "", port.Settings{}, false, false // it has no line
			sys = append(sys, p)
			continue
		case p.Kind == portops.USBKind || p.N < 1 || p.N > maxUnitPorts || level == mpolicy.None:
			continue
		}
		p.Kind, p.Host, p.USB, p.ID = portops.Serial, "", nil, ""
		for len(ports) < p.N {
			n := len(ports) + 1
			ports = append(ports, portops.Port{N: n, Kind: portops.Serial, Label: "port " + strconv.Itoa(n)})
		}
		ports[p.N-1] = p
	}
	if level != mpolicy.None && usbOffered(live) {
		usb := usbOf(got, level)
		s.sawUSB(deviceID, live.Conn, usb, rep.USBKnown)
		ports = append(ports, usb...)
	}
	slices.SortFunc(sys, func(a, b portops.Port) int { return a.N - b.N })
	ports = append(ports, sys...)
	for i := range ports {
		// The access each port gives the person: the lower of the level asked and what the
		// unit answered (it knows its policy now); none for an answer no version gives. A
		// serial port's is at most level, whatever the systems are asked at.
		most := level
		if portset.IsSystem(ports[i].N) {
			most = systems // capped above already
		}
		ports[i].Access = min(most, levelOf(ports[i].Access)).String()
		if ports[i].Attached == nil {
			ports[i].Attached = []portops.Attached{}
		}
		if ports[i].Alerts == nil {
			ports[i].Alerts = []string{}
		}
	}
	return ports, nil
}

// portsAPI is GET /api/d/{id}/ports: the unit's ports for the person, as unitPorts gives
// them (the device's page polls it), with the offer's note in the header
// X-Ports-Note ("" for none). 409 with the reason when the person is offered no ports
// (the unit's answer included), 502 when the unit could not be asked.
func (s *Server) portsAPI(w http.ResponseWriter, r *http.Request, me string) {
	var dd deviceData
	var ok bool
	s.DB.View(func(v *store.View) { dd, ok = s.deviceOf(v, me, r.PathValue("id")) })
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such device"})
		return
	}
	o := offerOf(dd.level, s.Reg.Live(dd.device.ID))
	if o.ask() == mpolicy.None {
		writeJSON(w, http.StatusConflict, map[string]string{"error": o.Why})
		return
	}
	ports, err := s.unitPortsWith(dd.device.ID, s.nameOf(me), o.Level, o.Systems)
	switch {
	case err != nil:
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	case len(ports) == 0: // the unit's policy, newer than what mothership last heard
		writeJSON(w, http.StatusConflict, map[string]string{"error": noPorts})
		return
	}
	// What caps the offer (the policy's watch), for the page to show beside the list.
	w.Header().Set("X-Ports-Note", o.Why)
	writeJSON(w, http.StatusOK, ports)
}

// openWord is what the button to a port's terminal says at an access; "": there is none.
func openWord(l mpolicy.Level) string {
	switch l {
	case mpolicy.Watch:
		return "watch"
	case mpolicy.Use, mpolicy.Manage:
		return "open"
	}
	return ""
}

// levelOf reads an access in words; one no version gives is none.
func levelOf(access string) mpolicy.Level {
	switch access {
	case "watch":
		return mpolicy.Watch
	case "use":
		return mpolicy.Use
	case "manage":
		return mpolicy.Manage
	}
	return mpolicy.None
}
