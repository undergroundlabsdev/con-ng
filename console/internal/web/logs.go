// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"strconv"

	"con-ng/console/internal/portlog"
)

// The port logs: read by those who may use the port.

// maxLogRead is the most a read of a log gives.
const maxLogRead = 1 << 20

// logPort checks the port of a log request; false if it has answered.
func (s *Server) logPort(w http.ResponseWriter, r *http.Request, user string) (int, bool) {
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || n < 1 || n > len(s.Hubs) || strconv.Itoa(n) != r.PathValue("n") {
		fail(w, http.StatusNotFound, "no such port")
		return 0, false
	}
	if !s.mayWatch(user, n) {
		fail(w, http.StatusForbidden, "you may not use this port")
		return 0, false
	}
	return n, true
}

func (s *Server) logDays(w http.ResponseWriter, r *http.Request, user string) {
	n, ok := s.logPort(w, r, user)
	if !ok {
		return
	}
	dir := s.Ports.LogDir()
	cfg, _ := s.Ports.Get(n)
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
	writeJSON(w, http.StatusOK, map[string]any{"enabled": dir != "" && !cfg.LogOff, "storage": dir != "", "days": out})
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
	text, err := portlog.Read(dir, n, r.PathValue("day"), r.URL.Query().Get("q"), maxLogRead)
	if err != nil {
		fail(w, http.StatusNotFound, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte(text))
}
