// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"fmt"
	"io"
	"net/http"

	"con-ng/console/internal/answers"
	"con-ng/console/internal/portlog"
	"con-ng/console/internal/portset"
)

// The port logs: read by those who may use the port.

// maxLogRead is the most a read of a log gives.
const maxLogRead = 1 << 20

// logPort checks the port of a log request; false if it has answered.
func (s *Server) logPort(w http.ResponseWriter, r *http.Request, user string) (int, bool) {
	n, _, ok := s.hubOf(r)
	if !ok || s.hidden(user, n) {
		fail(w, http.StatusNotFound, "no such port")
		return 0, false
	}
	if !s.mayWatch(user, n) {
		fail(w, http.StatusForbidden, "you may not use this port")
		return 0, false
	}
	if !s.logHeldAt(n) {
		return n, true
	}
	if s.Hubs.IsUSB(n) {
		fail(w, http.StatusConflict, fmt.Sprintf("the log at %s may hold a former port's sessions and could not be set aside: an administrator moves or deletes the folder port-%02d in the log storage", portset.Label(n), n))
		return 0, false
	}
	fail(w, http.StatusConflict, fmt.Sprintf("the log at %s may hold a former system's sessions and could not be set aside: an administrator moves or deletes the folder port-%02d in the log storage", portset.Label(n), n))
	return 0, false
}

// logHeldAt says whether the log at n may hold a former port's sessions: it is not shown then.
func (s *Server) logHeldAt(n int) bool {
	return s.Hubs.IsUSB(n) && s.USB.LogHeld(n) || s.Hubs.IsSystem(n) && s.LogHeld != nil && s.LogHeld(n)
}

func (s *Server) logDays(w http.ResponseWriter, r *http.Request, user string) {
	n, ok := s.logPort(w, r, user)
	if !ok {
		return
	}
	dir := s.Ports.LogDir()
	cfg, _ := s.settingsOf(n)
	logOff := cfg.LogOff
	if s.Hubs.IsSystem(n) {
		// A system's own setting (its definition), never a serial port's.
		logOff = true
		if s.Systems != nil {
			if d, ok := s.Systems.Def(n); ok {
				logOff = d.LogOff
			}
		}
	}
	type day struct {
		Day   string `json:"day"`
		Bytes int64  `json:"bytes"`
	}
	out := []day{}
	if dir != "" {
		days, err := portlog.Days(dir, n)
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		for _, d := range days {
			out = append(out, day{d.Name, d.Bytes})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": dir != "" && !logOff, "storage": dir != "", "days": out})
}

func (s *Server) logDay(w http.ResponseWriter, r *http.Request, user string) {
	n, ok := s.logPort(w, r, user)
	if !ok {
		return
	}
	dir := s.Ports.LogDir()
	if dir == "" {
		fail(w, http.StatusNotFound, "the unit has no log storage")
		return
	}
	log, err := portlog.Open(dir, n, r.PathValue("day"), r.URL.Query().Get("q"), maxLogRead)
	if err != nil {
		fail(w, http.StatusNotFound, err.Error())
		return
	}
	// In pieces, while the browser takes them (direct).
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if r.Method == http.MethodHead {
		return
	}
	for {
		text, err := log.Next(answers.GivenUp(w))
		if err == io.EOF {
			return
		}
		if err != nil {
			panic(http.ErrAbortHandler) // not to be taken for the whole log
		}
		if text != "" {
			io.WriteString(w, text)
		}
		// Finding the next piece may take long.
		if answers.Pause(w) != nil {
			return
		}
	}
}
