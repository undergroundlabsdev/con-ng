// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"path/filepath"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/port1"
)

// Port1 is port 1 as the unit's own console, on a unit that has that setting.
type Port1 struct {
	Root string // where dev/ is ("" for /; tests give their own)
}

// port1JSON is the setting as the page gets it.
type port1JSON struct {
	Console bool   `json:"console"`         // what is set: in force from the next restart on
	Now     bool   `json:"now"`             // port 1 is the console since this start
	RAM     bool   `json:"ram"`             // the system runs from RAM: nothing can be set
	Error   string `json:"error,omitempty"` // the setting's file could not be used: a device port
}

// withPort1 answers 404 on a unit without the setting.
func (s *Server) withPort1(h func(http.ResponseWriter, *http.Request, string)) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, user string) {
		if s.Port1 == nil {
			fail(w, http.StatusNotFound, "this unit's port 1 is always a device port")
			return
		}
		h(w, r, user)
	}
}

func (s *Server) getPort1(w http.ResponseWriter, r *http.Request, user string) {
	on, err := port1.Load(s.NetDir)
	j := port1JSON{Console: on, Now: port1.Now(s.Port1.Root), RAM: port1.RAM(s.Port1.Root)}
	if err != nil {
		j.Error = "the setting of port 1 could not be read (" + err.Error() + "): it counts as a device port until it is set again"
	}
	writeJSON(w, http.StatusOK, j)
}

// putPort1 sets it ({"console":BOOL}), for the next restart. The page has asked.
func (s *Server) putPort1(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Console *bool `json:"console"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Console == nil {
		fail(w, http.StatusBadRequest, "console: true or false")
		return
	}
	if port1.RAM(s.Port1.Root) {
		fail(w, http.StatusConflict, port1.ErrRAM.Error())
		return
	}
	if err := writeFile(filepath.Join(s.NetDir, port1.File), port1.Encode(*req.Console)); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.record(r, audit.AdminChange, user, port1.Changed(*req.Console))
	s.getPort1(w, r, user)
}
