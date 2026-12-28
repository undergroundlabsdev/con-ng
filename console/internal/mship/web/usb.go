// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"

	uev "con-ng/console/internal/events"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/bookmarks"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/tags"
	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/portops"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/unitid"
)

// A unit's USB consoles (design of the mothership round, section 14): listed after its serial
// ports, and only while the unit lists them: one that is unplugged is in no list, tree, tag page,
// constellation, bookmark list, search or count. What mothership keeps of one (tags, bookmarks,
// alerts) hangs on its permanent id, never on its number, which another adapter may get. A page
// names one as "usb-ID", so that an address kept from before finds nothing rather than another
// adapter.

// noUSB is what a unit answers about a USB console that is not there, and mothership with it. The
// terminal windows know it and unplugged (static/mlogic.js, M.isAway): they ask again.
const (
	noUSB     = "this USB console is not there"
	unplugged = "unplugged"
	usbAway   = "not plugged in now"
)

const usbPrefix = "usb-"

// parsePort reads a port as a page names it: a number as written by strconv, or "usb-ID".
func parsePort(s string) (n int, usb string, ok bool) {
	if id, is := strings.CutPrefix(s, usbPrefix); is {
		id = unitid.Valid(id)
		return 0, id, id != ""
	}
	n, err := strconv.Atoi(s)
	if err != nil || strconv.Itoa(n) != s || portset.IsUSB(n) {
		return 0, "", false
	}
	return n, "", true
}

// portRef is how a page names a port: its number, or a USB console's id.
func portRef(n int, usb string) string {
	if usb != "" {
		return usbPrefix + usb
	}
	return strconv.Itoa(n)
}

// jsonPort is a port in a request's JSON: a number, or "usb-ID".
type jsonPort struct {
	n   int
	usb string
}

func (p *jsonPort) UnmarshalJSON(b []byte) error {
	if json.Unmarshal(b, &p.n) == nil {
		return nil // out of range is refused by who uses it
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	_, usb, ok := parsePort(s)
	if !ok || usb == "" {
		return errors.New("not a port")
	}
	p.n, p.usb = 0, usb
	return nil
}

// usbOffered says whether the unit tells mothership of its USB consoles now: it is online, says the
// word (its own switch is on), and its policy offers its ports.
func usbOffered(live registry.Live) bool {
	if live.Hello == nil || !live.Online || !has(live.Hello.Can, link.CanUSB) {
		return false
	}
	p, _ := unitPolicy(live.Hello)
	return p.PortLevel() != mpolicy.None
}

// usbList is the USB consoles in a unit's last answer on a link, by id. It is for what is counted
// and marked without asking the unit; a list and a terminal go by an answer.
type usbList struct {
	conn  uint64
	there map[string]int // the numbers
}

// usbNamesMost is how many names of a unit's USB consoles are kept, for their alerts.
const usbNamesMost = 2 * store.MaxUSBPorts

// usbOf takes the USB consoles out of a unit's answer to ports, at most at level: only good ones,
// each number and id once.
func usbOf(got []portops.Port, level mpolicy.Level) []portops.Port {
	var out []portops.Port
	for _, p := range got {
		id := unitid.Valid(p.ID)
		if !portset.IsUSB(p.N) || p.Kind != portops.USBKind || id == "" ||
			slices.ContainsFunc(out, func(o portops.Port) bool { return o.N == p.N || o.ID == id }) {
			continue
		}
		p.ID, p.USB, p.Host, p.Protocol = id, nil, "", ""
		p.Name, p.Label, p.State, p.Line = unitText(p.Name), unitText(p.Label), unitText(p.State), unitText(p.Line)
		p.Access = min(levelOf(p.Access), level).String()
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b portops.Port) int { return a.N - b.N })
	return out
}

// sawUSB notes the USB consoles of an answer that came on the device's link conn, and drops the
// tags and bookmarks of those the unit no longer remembers. An answer of a link that is no longer
// the device's changes nothing.
func (s *Server) sawUSB(deviceID string, conn uint64, ports []portops.Port, known *[]string) {
	if live := s.Reg.Live(deviceID); !live.Online || live.Conn != conn {
		return
	}
	l := usbList{conn: conn, there: map[string]int{}}
	s.usbMu.Lock()
	if s.usbSeen == nil {
		s.usbSeen, s.usbNames = map[string]usbList{}, map[string]map[string]string{}
	}
	names := s.usbNames[deviceID]
	if len(names)+len(ports) > usbNamesMost {
		names = nil
	}
	if names == nil {
		names = map[string]string{}
	}
	for _, p := range ports {
		l.there[p.ID] = p.N
		names[p.ID] = p.Name
	}
	s.usbSeen[deviceID] = l
	if len(names) > 0 {
		s.usbNames[deviceID] = names
	}
	s.usbMu.Unlock()
	if known == nil {
		return // the unit is not sure
	}
	ids := *known
	if len(ids) > store.MaxUSBPorts || slices.ContainsFunc(ids, func(id string) bool { return unitid.Valid(id) == "" }) {
		return // not a list a unit gives
	}
	s.dropUSB(deviceID, ids)
}

// dropUSB drops the tags and bookmarks of the device's USB consoles but the known ones. The
// database is written only if there are any.
func (s *Server) dropUSB(deviceID string, known []string) {
	stale := false
	s.DB.View(func(v *store.View) {
		d, _ := v.Device(deviceID)
		for _, p := range d.USB {
			stale = stale || !slices.Contains(known, p.ID)
		}
		for _, u := range v.Users() {
			for _, b := range u.USBBookmarks {
				stale = stale || b.Device == deviceID && !slices.Contains(known, b.USB)
			}
		}
	})
	if !stale {
		return
	}
	err := s.DB.Update("mothership", func(tx *store.Tx) error {
		if err := tags.KeepUSBTx(tx, deviceID, known); err != nil {
			return err
		}
		return bookmarks.KeepUSBTx(tx, deviceID, known)
	})
	if err != nil {
		s.logf("web: the tags and bookmarks of USB consoles that a unit forgot could not be dropped: %v", err)
	}
}

// SawEvent is told each event a unit sent, once it is stored: one that says a USB console was
// unplugged takes it out of the counts before the next answer does.
func (s *Server) SawEvent(deviceID string, e uev.Event) {
	if e.USB == "" || !portset.IsUSB(e.Port) || e.Kind != uev.Activity || !strings.HasSuffix(e.Text, unplugged) {
		return
	}
	s.usbMu.Lock()
	defer s.usbMu.Unlock()
	delete(s.usbSeen[deviceID].there, e.USB)
}

// usbState says whether the USB console was in the unit's last answer on its present link, and
// whether there has been one. It asks nothing.
func (s *Server) usbState(deviceID, usb string) (there, known bool) {
	live := s.Reg.Live(deviceID)
	if live.Hello == nil {
		return false, false
	}
	if !usbOffered(live) {
		return false, true
	}
	s.usbMu.Lock()
	defer s.usbMu.Unlock()
	l, ok := s.usbSeen[deviceID]
	if !ok || l.conn != live.Conn {
		return false, false
	}
	_, there = l.there[usb]
	return there, true
}

// usbThere is usbState for the counts (tags.USBThere).
func (s *Server) usbThere(deviceID, usb string) bool {
	there, _ := s.usbState(deviceID, usb)
	return there
}

func (s *Server) usbName(deviceID, usb string) string {
	s.usbMu.Lock()
	defer s.usbMu.Unlock()
	return s.usbNames[deviceID][usb]
}

// findUSB is the USB console of the id as the unit lists it now for a person offered level on its
// ports (through the ports cache); an error with noUSB when it is not there.
func (s *Server) findUSB(deviceID, name string, o portOffer, usb string) (portops.Port, error) {
	if o.Level == mpolicy.None || !usbOffered(s.Reg.Live(deviceID)) {
		return portops.Port{}, errors.New(noUSB)
	}
	ports, err := s.unitPortsWith(deviceID, name, o.Level, o.Systems)
	if err != nil {
		return portops.Port{}, err
	}
	if p, ok := usbByID(ports, usb); ok {
		return p, nil
	}
	return portops.Port{}, errors.New(noUSB)
}

func usbByID(ports []portops.Port, usb string) (portops.Port, bool) {
	for _, p := range ports {
		if usb != "" && p.Kind == portops.USBKind && p.ID == usb {
			return p, true
		}
	}
	return portops.Port{}, false
}

// usbLabel is portLabel for a USB console whose number may not be known (n 0).
func usbLabel(device string, n int, name string) string {
	if n != 0 {
		return portLabel(device, n, name)
	}
	if name == "" {
		return device + " – USB console"
	}
	return device + " – " + name + " (USB)"
}

// calledPort is a port in the log and in a page's title: "port 3", "NET-A", "USB-1".
func calledPort(n int) string { return portlabel.Called(n) }
