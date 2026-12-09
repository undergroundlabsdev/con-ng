// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"errors"
	"net"
	"net/http"
	"strconv"

	"con-ng/console/internal/hub"
	"con-ng/console/internal/portops"
)

// manage wraps a handler on one port ({n} in the path) for those who manage it: from our
// own pages only; administrators, and users given the port to manage.
func (s *Server) manage(h func(http.ResponseWriter, *http.Request, string)) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, user string) {
		if !sameOrigin(r) {
			fail(w, http.StatusForbidden, "not from the SLC16's own pages")
			return
		}
		n, _, ok := s.hubOf(r)
		if !ok {
			fail(w, http.StatusNotFound, "no such port")
			return
		}
		if !s.mayManage(user, n) {
			fail(w, http.StatusForbidden, "only someone who manages the port may do that")
			return
		}
		h(w, r, user)
	}
}

// mayManage says whether user may manage port n: its settings, its sessions, its speed.
func (s *Server) mayManage(user string, n int) bool {
	u, ok := s.Users.Lookup(user)
	return ok && u.MayManage(n)
}

// disconnect ends one session on a port.
func (s *Server) disconnect(w http.ResponseWriter, r *http.Request, user string) {
	n, h, _ := s.hubOf(r)
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		fail(w, http.StatusNotFound, "no such session")
		return
	}
	what, err := portops.Disconnect(h, n, id, user)
	if err != nil {
		fail(w, http.StatusNotFound, err.Error())
		return
	}
	s.record(r, user, what)
	writeJSON(w, http.StatusOK, s.portOf(n))
}

// findSpeed tries the speeds on a port and says which reads as text. Nothing is saved:
// the page asks, and saves the speed as a port setting.
func (s *Server) findSpeed(w http.ResponseWriter, r *http.Request, user string) {
	n, h, _ := s.hubOf(r)
	found, what, err := portops.FindSpeed(r.Context(), h, n, s.SpeedWait, user)
	switch {
	case errors.Is(err, hub.ErrBusy):
		fail(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.record(r, user, what)
	writeJSON(w, http.StatusOK, found)
}

// ackAlerts acknowledges a port's alerts: its mark goes.
func (s *Server) ackAlerts(w http.ResponseWriter, r *http.Request, user string) {
	n, _, _ := s.hubOf(r)
	var req struct {
		Seen int `json:"seen"` // how many the page showed (0: all)
	}
	if r.ContentLength != 0 && !decode(w, r, &req) {
		return
	}
	// The ring has its own ack event (portcfg.Manager.OnAck): no activity copy.
	if what := portops.Ack(s.Ports, n, user, req.Seen); what != "" {
		addr, _, _ := net.SplitHostPort(r.RemoteAddr)
		s.Audit.RecordOnly(user, addr, what)
	}
	writeJSON(w, http.StatusOK, s.portOf(n))
}
