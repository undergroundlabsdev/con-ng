// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"errors"
	"net"
	"net/http"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/power"
	"con-ng/console/internal/ups"
)

// The restart and the safe shutdown (Settings › Restart and reset), for administrators, as package power asks
// for them.
//
//	GET  /api/power   {"name":HOST,"state":S,"action":A,"error":E}: S is "" (nothing asked),
//	                  "asked", "going" or "refused" (the last one, E says why)
//	POST /api/power   {"action":"restart"|"shutdown","name":HOST}: the name, typed by a person,
//	                  for a shutdown only. 202 as GET: asked, not done
//	POST /api/power/hold  see holdStart (start.go)

type powerJSON struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Action string `json:"action"`
	Error  string `json:"error"`
}

// Power is the unit's restart and shutdown, which its mothership's restart and the UPS's shutdown
// go through too.
func (s *Server) Power() *power.Unit {
	s.powerOnce.Do(func() {
		s.power = &power.Unit{Run: s.PowerRun, SysRoot: s.SysRoot, Now: s.clock, Blocked: func() string {
			switch {
			case s.updating.Get().Busy:
				return "an update is under way; wait until it has ended"
			case s.restored.Load():
				return "the settings were just restored and the service starts again; try again in a minute"
			}
			return ""
		}, Battery: s.OnBattery}
	})
	return s.power
}

func (s *Server) powerJSON(st power.State) powerJSON {
	return powerJSON{Name: s.hostName(), State: st.State, Action: st.Action, Error: st.Error}
}

func (s *Server) getPower(w http.ResponseWriter, r *http.Request, user string) {
	writeJSON(w, http.StatusOK, s.powerJSON(s.Power().State()))
}

func (s *Server) postPower(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Action string `json:"action"`
		Name   string `json:"name"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Action != "restart" && req.Action != "shutdown" {
		fail(w, http.StatusBadRequest, "action: restart or shutdown")
		return
	}
	if req.Action == "shutdown" && req.Name != s.hostName() {
		fail(w, http.StatusBadRequest, "name: not this unit's name: nothing was done")
		return
	}
	addr, _, _ := net.SplitHostPort(r.RemoteAddr)
	st, err := s.Power().Ask(req.Action, user, addr, func() {
		s.record(r, audit.AdminChange, user, req.Action+" (web page)")
	})
	if refused := power.Refused(""); errors.As(err, &refused) {
		fail(w, http.StatusConflict, err.Error())
		return
	} else if err != nil {
		if errors.As(err, new(power.NotBegun)) {
			s.record(r, audit.AdminChange, user, req.Action+" not begun: "+err.Error())
		}
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, s.powerJSON(st))
}

// PowerForUPS asks for the safe shutdown at a low battery of the UPS; again: to start again after
// 30 minutes. PowerNow says how that stands (ups.Manager).
//
// An image that is only coming from the mothership gives way: nothing is lost by it, for the bank it goes to
// is not started before it is whole. One that is sent to the page does not: somebody is there.
func (s *Server) PowerForUPS(again bool) error {
	if s.FromMothership != nil {
		s.FromMothership.GiveWay(ups.GoingDown, 5*time.Second)
	}
	return s.Power().ForUPS(again)
}

// OnBattery says why a mothership may bring no update and restart nothing now (ups.Engine.OnBattery), or "".
func (s *Server) OnBattery() string {
	if s.UPS == nil {
		return ""
	}
	return s.UPS.OnBattery()
}

// PowerNow is the state of the last request: "", "asked", "going", or "refused" and why.
func (s *Server) PowerNow() (state, why string) {
	st := s.Power().State()
	return st.State, st.Error
}
