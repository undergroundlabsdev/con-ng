// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"strconv"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/ups"
)

// A UPS at a NUT server (package ups), for administrators: its setting, the password for the
// server (told to the unit, never told back), a test, the server's certificate, and the wait
// before a safe shutdown. The server's address is not in the activity record, which goes to
// mothership too.

// withUPS answers 404 on a unit that follows none.
func (s *Server) withUPS(h func(http.ResponseWriter, *http.Request, string)) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, user string) {
		if s.UPS == nil {
			fail(w, http.StatusNotFound, "this unit follows no UPS")
			return
		}
		h(w, r, user)
	}
}

func (s *Server) getUPS(w http.ResponseWriter, r *http.Request, user string) {
	writeJSON(w, http.StatusOK, s.UPS.Page())
}

// upsChange makes a change of the files, unless a restore has just put others there.
func (s *Server) upsChange(w http.ResponseWriter, r *http.Request, user string, change func() error, what func() string) {
	s.upsMu.Lock()
	defer s.upsMu.Unlock()
	if s.restored.Load() {
		fail(w, http.StatusConflict, auth.ErrRestored.Error())
		return
	}
	if err := change(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.record(r, audit.AdminChange, user, what())
	s.getUPS(w, r, user)
}

// putUPS takes the setting whole (ups.Config). A certificate in it counts for nothing: only
// acceptUPS takes one.
func (s *Server) putUPS(w http.ResponseWriter, r *http.Request, user string) {
	c := ups.Default()
	if !decode(w, r, &c) {
		return
	}
	s.upsChange(w, r, user, func() error { return s.UPS.Set(c) }, func() string { return "UPS: " + s.UPS.Config().String() })
}

// upsNumber is the route's {n}: 0 for none, which no UPS has.
func upsNumber(r *http.Request) int {
	n, _ := strconv.Atoi(r.PathValue("n"))
	return n
}

func (s *Server) putUPSPassword(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Password *string `json:"password"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Password == nil {
		fail(w, http.StatusBadRequest, `password: the server's, or "" to forget it`)
		return
	}
	n, what := upsNumber(r), "set"
	if *req.Password == "" {
		what = "removed"
	}
	s.upsChange(w, r, user, func() error { return s.UPS.SetPassword(n, *req.Password) }, func() string { return "UPS " + strconv.Itoa(n) + ": password " + what })
}

func (s *Server) testUPS(w http.ResponseWriter, r *http.Request, user string) {
	t, err := s.UPS.Test(r.Context(), upsNumber(r))
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) acceptUPS(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Fingerprint string `json:"fingerprint"`
	}
	if !decode(w, r, &req) {
		return
	}
	n := upsNumber(r)
	s.upsChange(w, r, user, func() error { return s.UPS.Accept(n, req.Fingerprint) }, func() string {
		return "UPS " + strconv.Itoa(n) + ": the server's certificate accepted, SHA-384 " + req.Fingerprint[:16] + "..."
	})
}

func (s *Server) stopUPS(w http.ResponseWriter, r *http.Request, user string) {
	if err := s.UPS.Stop(); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	s.record(r, audit.AdminChange, user, "UPS: the safe shutdown stopped")
	s.getUPS(w, r, user)
}

func (s *Server) allowUPS(w http.ResponseWriter, r *http.Request, user string) {
	if !s.UPS.Allow() {
		fail(w, http.StatusConflict, "the safe shutdown is not stopped")
		return
	}
	s.record(r, audit.AdminChange, user, "UPS: the safe shutdown allowed again")
	s.getUPS(w, r, user)
}
