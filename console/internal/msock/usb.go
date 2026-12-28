// SPDX-License-Identifier: GPL-2.0-only

package msock

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/portops"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/usbport"
)

// The USB consoles for a mothership that knows them, while the unit's switch shows them there:
// each is a port like a serial one, but only while it is plugged in and open, and by its id. It
// follows the adapter (usbport.Def.MID): what was meant for one adapter never reaches another
// that has the number since. What the adapter is, its serial number, socket and vendor stay on
// the unit. (docs/superpowers/specs/2026-12-24-mothership-round-design.md, 14)

const (
	// notThere is the one answer to a request without an id, with an old one, and for one that is
	// not plugged in or not open. mothership's page asks again on it, and on unplugged.
	notThere = "this USB console is not there"
	// unplugged is why a session ends when its adapter goes.
	unplugged = "unplugged"
	// notShown is why it ends when the switch is turned off.
	notShown = "the unit does not show its USB consoles on mothership any more"
	// usbTaken stands for a refusal that names another port, which mothership may not be shown.
	usbTaken = "its name or its TCP port is in use on the unit"
)

var errNotThere = errors.New(notThere)

// showsUSB says whether the unit's mothership is shown its USB consoles.
func (s *Server) showsUSB() bool { return s.USB != nil && s.switched(mpolicy.USB) }

// offersUSB says whether req is about a USB console's number, by a mothership that is shown
// them. To any other there is no such port.
func (s *Server) offersUSB(req Request) bool {
	return req.USBOK && portset.IsUSB(req.Port) && s.showsUSB()
}

// usbSeen gives whether an events stream's mothership is given what is about USB consoles now.
func (s *Server) usbSeen(knows bool) func() bool {
	if !knows || s.USB == nil {
		return func() bool { return false }
	}
	return seldom(s, func() bool { return s.showsUSB() && s.policyLevel() != mpolicy.None })
}

// usbPort is USB console n as a port of the list; false unless it is open, and the one with that
// id ("": whichever it is).
func (s *Server) usbPort(n int, id string) (portops.Port, bool) {
	d, ok := s.USB.Def(n)
	if !ok || id != "" && d.MID != id {
		return portops.Port{}, false
	}
	p, _ := portops.OfUSB(s.Hubs, s.USB, n)
	if _, ok := s.USB.Reach(n, d.MID); !ok || p.State != "open" { // after it: p is that one's
		return portops.Port{}, false
	}
	return shownUSB(p, d), true
}

// shownUSB is p, port d, without what only the unit is to know: the adapter, whose own words
// name an unnamed port on the unit.
func shownUSB(p portops.Port, d usbport.Def) portops.Port {
	p.ID, p.USB, p.Label = d.MID, nil, usbName(d.Config, d.N)
	return p
}

func usbName(c portcfg.Config, n int) string {
	if c.Name != "" {
		return c.Name
	}
	return portlabel.Label(n)
}

// portsFor is the answer to ports: the list, with the USB consoles for a mothership that is shown
// them.
func (s *Server) portsFor(req Request, level, asked mpolicy.Level) portsReply {
	r := s.ports(level, asked, req.Systems)
	if !req.USBOK || level == mpolicy.None || !s.showsUSB() {
		return r
	}
	for _, d := range s.USB.Defs() {
		if p, ok := s.usbPort(d.N, ""); ok {
			p.Access = level.String()
			r.Ports = append(r.Ports, p)
		}
	}
	if ids, ok := s.USB.Known(); ok {
		r.USBKnown = &ids
	}
	return r
}

// attachUSB joins the session of the USB console req names, for the person, and carries it as a
// serial port's until its adapter goes.
func (s *Server) attachUSB(c net.Conn, br *bufio.Reader, req Request, asked, level mpolicy.Level) {
	n := req.Port
	what := "terminal on " + portset.Called(n)
	refuse := func(why string) {
		s.recordRefusal(req.User, what, why, n)
		s.refuse(c, why)
	}
	if level == mpolicy.None {
		refuse(noPorts)
		return
	}
	left, ok := s.USB.Reach(n, req.USB)
	h, there := s.Hubs.Get(n)
	if !ok || !there {
		refuse(notThere)
		return
	}
	cfg, _ := s.USB.Config(n)
	s.carry(c, br, req, h, level, sessionKind{what: what, name: usbName(cfg, n), none: noPorts,
		granted: func() mpolicy.Level { return s.granted(asked) },
		lowered: "\r\n[the unit's policy now lets mothership only watch this port: what you type is not sent]\r\n",
		left:    left,
		ends: func() string {
			if !s.showsUSB() {
				return notShown
			}
			if _, ok := s.USB.Reach(n, req.USB); !ok {
				return unplugged
			}
			return ""
		}})
}

// manageUSB is manage for the USB console req names, the levels being looked at already.
func (s *Server) manageUSB(c net.Conn, req Request, fail func(string) Reply) Reply {
	n, by := req.Port, req.User+" via mothership"
	left, ok := s.USB.Reach(n, req.USB)
	h, there := s.Hubs.Get(n)
	if !ok || !there {
		return fail(notThere)
	}
	switch req.Op {
	case "set":
		if r := s.setUSB(req, by, fail); r != nil {
			return *r
		}
	case "disconnect":
		done, err := portops.Disconnect(h, n, req.ID, by)
		if err != nil {
			return fail(err.Error())
		}
		s.record(req.User, done, n)
	case "findspeed":
		return s.speedOfUSB(c, req, h, left, by, fail)
	case "ack":
		if done := portops.Ack(s.USB, n, by, req.Seen); done != "" {
			s.Audit.RecordOnly(by, "", by+": "+done)
		}
	}
	d, _ := s.USB.Def(n)
	p, ok := portops.OfUSB(s.Hubs, s.USB, n)
	if !ok || d.MID != req.USB {
		return fail(notThere)
	}
	p = shownUSB(p, d)
	p.Access = mpolicy.Manage.String()
	r := Reply{OK: true, Port: &p}
	if req.Op == "settings" {
		r.Settings = &d.Config
	}
	return r
}

// setUSB gives the USB console new settings; nil: done.
func (s *Server) setUSB(req Request, by string, fail func(string) Reply) *Reply {
	refused := func(why string) *Reply { r := fail(why); return &r }
	if len(req.Settings) > portops.MaxSettings {
		return refused("the settings are too large")
	}
	defer s.sets.Add(-1) // after the change and its record
	if s.sets.Add(1) > maxSets {
		return refused(busyText)
	}
	cfg, err := s.USB.SetOf(req.Port, req.USB, by, func() (func(), error) { return func() {}, nil },
		func(now portcfg.Config) (portcfg.Config, error) {
			c, err := portops.DecodeSettings(bytes.NewReader(req.Settings), now)
			if err != nil {
				err = fmt.Errorf("not port settings: %w", err)
			}
			c.SSHOff, c.SSHPort = now.SSHOff, now.SSHPort // the unit's own matter, whatever is sent
			return c, err
		})
	switch {
	case errors.Is(err, usbport.ErrNoPort):
		return refused(notThere)
	case errors.Is(err, usbport.ErrTaken): // it names the other: for the unit's own record alone
		fail(err.Error())
		return &Reply{Error: usbTaken}
	case err != nil:
		return refused(err.Error())
	}
	s.Audit.Change(false, req.Port, by, "", by+": "+portops.SettingsRecord(req.Port, cfg), audit.About(req.Port))
	return nil
}

// speedOfUSB finds the USB console's speed; given up when its adapter goes.
func (s *Server) speedOfUSB(c net.Conn, req Request, h *hub.Hub, left <-chan struct{}, by string, fail func(string) Reply) Reply {
	ctx, cancel := whileThere(c)
	defer cancel()
	go func() {
		select {
		case <-left:
			cancel()
		case <-ctx.Done():
		}
	}()
	found, done, err := portops.FindSpeed(ctx, h, req.Port, s.SpeedWait, by)
	if _, ok := s.USB.Reach(req.Port, req.USB); !ok {
		return fail(notThere)
	}
	if err != nil {
		return fail(err.Error())
	}
	s.Audit.Event(by, "", by+": "+done, audit.About(req.Port)) // no session: for the unit alone
	return Reply{OK: true, Found: &found}
}
