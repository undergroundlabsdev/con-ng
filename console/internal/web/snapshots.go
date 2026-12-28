// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"con-ng/console/internal/answers"
	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/snapshot"
)

// The alert snapshots (package snapshot): read by those who may read the port's log, deleted by
// those who manage the port, set by administrators.

func (s *Server) withSnapshots(h func(http.ResponseWriter, *http.Request, string)) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, user string) {
		if s.Snapshots == nil {
			fail(w, http.StatusNotFound, "this unit keeps no alert snapshots")
			return
		}
		h(w, r, user)
	}
}

// alertSnapshot names in a the snapshot of port n's last alert. The log at n may be a former
// port's: nothing then.
func (s *Server) alertSnapshot(n int, a *portcfg.Pending) {
	if s.Snapshots == nil || a.Count == 0 || s.logHeldAt(n) {
		return
	}
	if a.Snapshot, a.Why = s.Snapshots.Of(n); a.Why != "" {
		a.Snapshot = "none"
	}
}

// listSnapshots gives those of the ports whose log the person may read.
func (s *Server) listSnapshots(w http.ResponseWriter, r *http.Request, user string) {
	st := s.Snapshots.Status()
	writeJSON(w, http.StatusOK, map[string]any{"reading": st.Reading, "slow": st.Slow,
		"snapshots": s.Snapshots.List(func(n int) bool {
			_, there := s.Hubs.Get(n)
			return there && s.mayWatch(user, n) && !s.logHeldAt(n)
		})})
}

// snapshotOf is the port and the snapshot asked for; false if it has answered.
func (s *Server) snapshotOf(w http.ResponseWriter, r *http.Request, user string) (int, string, bool) {
	n, ok := s.logPort(w, r, user)
	if !ok {
		return 0, "", false
	}
	id := r.PathValue("id")
	if !snapshot.ID.MatchString(id) {
		fail(w, http.StatusNotFound, snapshot.ErrNone.Error())
		return 0, "", false
	}
	return n, id, true
}

func failSnapshot(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, snapshot.ErrNone):
		fail(w, http.StatusNotFound, err.Error())
	case errors.Is(err, snapshot.ErrRunning):
		fail(w, http.StatusConflict, err.Error())
	case errors.Is(err, snapshot.ErrSlow):
		fail(w, http.StatusServiceUnavailable, err.Error())
	default: // its words may name the storage's folder
		fail(w, http.StatusInternalServerError, "the storage did not give it")
	}
}

func (s *Server) getSnapshot(w http.ResponseWriter, r *http.Request, user string) {
	n, id, ok := s.snapshotOf(w, r, user)
	if !ok {
		return
	}
	buf := make([]byte, 16<<10)
	m, err := s.Snapshots.Read(n, id, buf, 0)
	if err != nil {
		failSnapshot(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", snapshotFile(s.hostName(), n, id)))
	}
	if r.Method == http.MethodHead {
		return
	}
	for at := int64(0); m > 0; { // in pieces, while the browser takes them
		if _, err := w.Write(buf[:m]); err != nil || answers.Pause(w) != nil {
			return
		}
		at += int64(m)
		if m, err = s.Snapshots.Read(n, id, buf, at); err != nil {
			panic(http.ErrAbortHandler) // not to be taken for all of it
		}
	}
}

// snapshotFile is a download's name: HOST-port-03-ID.txt.
func snapshotFile(host string, n int, id string) string {
	host = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' {
			return r
		}
		return '-'
	}, host)
	return fmt.Sprintf("%s-port-%02d-%s.txt", host, n, id)
}

func (s *Server) deleteSnapshot(w http.ResponseWriter, r *http.Request, user string) {
	n, id, ok := s.snapshotOf(w, r, user)
	if !ok {
		return
	}
	if err := s.Snapshots.Delete(n, id); err != nil {
		failSnapshot(w, err)
		return
	}
	s.recordMarked(r, audit.Other, user, fmt.Sprintf("alert snapshot %s of %s deleted", id, portset.Called(n)), audit.About(n))
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) getAutomation(w http.ResponseWriter, r *http.Request, _ string) {
	writeJSON(w, http.StatusOK, map[string]any{"snapshots": s.Snapshots.Status()})
}

func (s *Server) putAutomation(w http.ResponseWriter, r *http.Request, user string) {
	req := struct {
		Snapshots snapshot.Config `json:"snapshots"`
	}{s.Snapshots.Config()}
	if !decode(w, r, &req) {
		return
	}
	c := req.Snapshots
	if err := c.Validate(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.automationMu.Lock()
	defer s.automationMu.Unlock()
	if s.restored.Load() {
		fail(w, http.StatusConflict, auth.ErrRestored.Error())
		return
	}
	if err := snapshot.Save(s.NetDir, c); err != nil {
		fail(w, http.StatusInternalServerError, "the setting was not kept: "+err.Error())
		return
	}
	s.Snapshots.Set(c)
	what := "alert snapshots: off"
	if c.On {
		what = fmt.Sprintf("alert snapshots: on, %d lines before, %d s after, %d kept", c.Lines, c.Seconds, c.Keep)
	}
	s.record(r, audit.AdminChange, user, what)
	s.getAutomation(w, r, user)
}
