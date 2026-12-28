// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"errors"
	"net/http"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/offbox"
	"con-ng/console/internal/offboxcfg"
)

// The off-box backup (package offbox), for administrators: its setting, what it logs in
// with (told to the unit, never told back), the server's host key, and a copy sent now.

// withOffbox answers 404 on a unit that sends no copies.
func (s *Server) withOffbox(h func(http.ResponseWriter, *http.Request, string)) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, user string) {
		if s.Offbox == nil {
			fail(w, http.StatusNotFound, "this unit sends no off-box backups")
			return
		}
		h(w, r, user)
	}
}

func (s *Server) getOffbox(w http.ResponseWriter, r *http.Request, user string) {
	v, err := s.Offbox.View()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// offboxDone answers a change: the error, or the setting as it is now.
func (s *Server) offboxDone(w http.ResponseWriter, r *http.Request, user string, err error, what string) {
	switch {
	case errors.Is(err, offbox.ErrBusy):
		fail(w, http.StatusConflict, err.Error())
	case err != nil:
		fail(w, http.StatusBadRequest, err.Error())
	default:
		s.record(r, audit.AdminChange, user, what)
		s.getOffbox(w, r, user)
	}
}

// putOffbox takes the setting whole (offboxcfg.Config).
func (s *Server) putOffbox(w http.ResponseWriter, r *http.Request, user string) {
	var c offboxcfg.Config
	if !decode(w, r, &c) {
		return
	}
	s.offboxDone(w, r, user, s.Offbox.Set(c), "off-box backup: "+c.String())
}

func (s *Server) putOffboxPassword(w http.ResponseWriter, r *http.Request, user string) {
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
	what := "off-box backup: password set"
	if *req.Password == "" {
		what = "off-box backup: password removed"
	}
	s.offboxDone(w, r, user, s.Offbox.SetPassword(*req.Password), what)
}

func (s *Server) makeOffboxKey(w http.ResponseWriter, r *http.Request, user string) {
	_, err := s.Offbox.MakeKey()
	s.offboxDone(w, r, user, err, "off-box backup: login key made")
}

func (s *Server) removeOffboxKey(w http.ResponseWriter, r *http.Request, user string) {
	s.offboxDone(w, r, user, s.Offbox.RemoveKey(), "off-box backup: login key removed")
}

// fetchOffboxHostKey shows the host key of the server named; nothing is kept until it is
// put into the setting.
func (s *Server) fetchOffboxHostKey(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Host == "" {
		fail(w, http.StatusBadRequest, "the server is needed")
		return
	}
	key, fp, err := s.Offbox.FetchHostKey(r.Context(), req.Host, req.Port)
	if err != nil {
		fail(w, http.StatusBadGateway, "no host key: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"host_key": key, "fingerprint": fp})
}

// runOffbox starts a copy; the setting's view says how it went.
func (s *Server) runOffbox(w http.ResponseWriter, r *http.Request, user string) {
	if err := s.Offbox.Start(user); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"running": true})
}
