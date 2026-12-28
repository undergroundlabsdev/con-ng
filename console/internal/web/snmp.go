// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"fmt"
	"net/http"
	"strings"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/snmptrap"
)

// The SNMP traps' setting (administrators; package snmptrap): what is sent, to whom, and how
// it does. The passwords go in and never come out.

func (s *Server) withTraps(h func(http.ResponseWriter, *http.Request, string)) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, user string) {
		if s.Traps == nil {
			fail(w, http.StatusNotFound, "this unit does not send SNMP traps")
			return
		}
		h(w, r, user)
	}
}

func (s *Server) getSNMP(w http.ResponseWriter, r *http.Request, user string) {
	writeJSON(w, http.StatusOK, s.Traps.Status())
}

func (s *Server) putSNMP(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		snmptrap.Config
		AuthPassword string `json:"auth_password"`
		PrivPassword string `json:"priv_password"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := s.Traps.Set(req.Config, req.AuthPassword, req.PrivPassword); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	what := "SNMP traps: off"
	if req.On {
		what = fmt.Sprintf("SNMP traps: on, to %s, user %s, for %s", strings.Join(req.Receivers, ", "), req.User, strings.Join(req.Events, ", "))
	}
	if req.AuthPassword != "" {
		what += "; new passwords"
	}
	s.record(r, audit.AdminChange, user, what)
	writeJSON(w, http.StatusOK, s.Traps.Status())
}

func (s *Server) testSNMP(w http.ResponseWriter, r *http.Request, user string) {
	if err := s.Traps.Test(); err != nil {
		fail(w, http.StatusBadGateway, "the test trap was not sent: "+err.Error())
		return
	}
	s.recordEvent(r, user, "SNMP traps: a test trap sent", audit.Mark{})
	writeJSON(w, http.StatusOK, s.Traps.Status())
}
