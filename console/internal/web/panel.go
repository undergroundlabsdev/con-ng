// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/panelcfg"
	"con-ng/console/internal/safefile"
)

// DefaultPanelStatus is where con-consoled panel (root) says what the front panel is doing,
// for the page's banner: in root's run-time directory, readable by all, written whole.
const DefaultPanelStatus = "/run/con-ng/front-panel-status.json"

// PanelEvent is the front panel's last event (a reset held, counted down, let go, refused,
// started, done or failed), as con-consoled panel writes it.
type PanelEvent struct {
	Action string    `json:"action"` // "factory reset", "reset users" or "restart"
	State  string    `json:"state"`  // holding, cancelled, refused, running, done or failed
	Text   string    `json:"text"`   // what the panel said, in words
	Left   int       `json:"left,omitempty"`
	At     time.Time `json:"at"`
}

// panelShown is how long the page shows each state after the panel said it: a hold is said
// again every second while it lasts, a reset runs for minutes at most (the unit restarts),
// the rest is news for a minute.
var panelShown = map[string]time.Duration{
	"holding":   10 * time.Second,
	"running":   15 * time.Minute,
	"cancelled": time.Minute,
	"refused":   time.Minute,
	"done":      time.Minute,
	"failed":    time.Minute,
}

func (s *Server) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// panelEvent (anyone logged in) gives the front panel's last event while it is fresh, else
// null: a reset from the panel ends every session, so every user is told.
func (s *Server) panelEvent(w http.ResponseWriter, r *http.Request, user string) {
	path := s.PanelStatus
	if path == "" {
		path = DefaultPanelStatus
	}
	var ev *PanelEvent
	if data, err := safefile.ReadMax(path, 4096); err == nil {
		var e PanelEvent
		if json.Unmarshal(data, &e) == nil {
			age := s.clock().Sub(e.At)
			if shown, ok := panelShown[e.State]; ok && age >= -time.Second && age <= shown {
				ev = &e
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"event": ev})
}

// getPanel (administrators) gives what the front panel is allowed; a file that cannot be
// used gives the defaults in force, with why.
func (s *Server) getPanel(w http.ResponseWriter, r *http.Request, user string) {
	c, err := panelcfg.Load(filepath.Join(s.NetDir, panelcfg.File))
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"factory_reset": c.FactoryReset, "reset_users": c.ResetUsers, "restart": c.Restart,
			"error": "the front panel's settings could not be read (" + err.Error() + "): what that file keeps is allowed until they are saved again"})
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// putPanel (administrators) sets them; without "restart" that one stays as it is. The panel takes
// them within 2 s.
func (s *Server) putPanel(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		FactoryReset *bool `json:"factory_reset"`
		ResetUsers   *bool `json:"reset_users"`
		Restart      *bool `json:"restart"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.FactoryReset == nil || req.ResetUsers == nil {
		fail(w, http.StatusBadRequest, "factory_reset and reset_users: each true or false")
		return
	}
	c, _ := panelcfg.Load(filepath.Join(s.NetDir, panelcfg.File))
	c.FactoryReset, c.ResetUsers = *req.FactoryReset, *req.ResetUsers
	if req.Restart != nil {
		c.Restart = *req.Restart
	}
	if err := panelcfg.Save(filepath.Join(s.NetDir, panelcfg.File), c); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.record(r, audit.AdminChange, user, "front panel settings: "+c.String())
	writeJSON(w, http.StatusOK, c)
}
