// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/portops"
)

// A unit's ports on mothership (design 4.2, 5.1, 5.2): the device's page lists them from the
// unit's answer to a ports request; a port's terminal is the unit's own page (webterm),
// whose WebSocket mothership bridges to a port stream on the unit's link, for the person at
// their level on the device's branch (viewer: watch, operator: use, admin: manage), capped
// by the unit's policy as its hello (or its latest policy message) gave it. The unit
// enforces its policy itself; mothership offers no more than it allows.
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
	Level mpolicy.Level // the access a terminal is opened at; None: no terminal, no list
	Why   string        // why none, or what caps it; "" when nothing does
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
	switch {
	case policy == mpolicy.None:
		return portOffer{Why: noPorts}
	case !live.Online:
		return portOffer{Why: "the unit is offline"}
	}
	o := portOffer{Level: min(accessOf(person), policy)}
	if policy == mpolicy.Watch {
		o.Why = watchOnly
	}
	return o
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

// unitPorts asks the unit for its ports at the level given, in the person's name: port N
// at index N-1, each with a list of who is on it (empty, never null), as the unit's
// own list has it, and the access it gives the person. One request at a time per device and level: who
// asks while one is under way waits for its answer, and an answer (or a failure) of the
// last 2 s is used again, so that pages and terminals polling a slow unit cannot fill its
// link's request slots.
func (s *Server) unitPorts(deviceID, name string, level mpolicy.Level) ([]portops.Port, error) {
	if s.Units == nil {
		return nil, errors.New("mothership reaches no unit")
	}
	key := deviceID + " " + level.String()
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
	ports, err = s.askPorts(deviceID, name, level)
	return ports, err
}

// maxUnitPorts bounds the port numbers taken from a unit: it has at most a few dozen.
const maxUnitPorts = 256

// askPorts is one ports request: the unit's answer, by number, within the level asked.
func (s *Server) askPorts(deviceID, name string, level mpolicy.Level) ([]portops.Port, error) {
	rep, err := s.Units.Control(deviceID, link.Msg{Op: "ports", User: name, Level: level.String()})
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
	// By number, from 1.
	ports := []portops.Port{}
	for _, p := range got {
		if p.N < 1 || p.N > maxUnitPorts {
			continue
		}
		for len(ports) < p.N {
			n := len(ports) + 1
			ports = append(ports, portops.Port{N: n, Label: "port " + strconv.Itoa(n)})
		}
		ports[p.N-1] = p
	}
	for i := range ports {
		// The access each port gives the person: the lower of the level asked and what the
		// unit answered (it knows its policy now); none for an answer no version gives.
		ports[i].Access = min(level, levelOf(ports[i].Access)).String()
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
	if o.Level == mpolicy.None {
		writeJSON(w, http.StatusConflict, map[string]string{"error": o.Why})
		return
	}
	ports, err := s.unitPorts(dd.device.ID, s.nameOf(me), o.Level)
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
