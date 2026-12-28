// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"cmp"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/power"
	"con-ng/console/internal/safefile"
)

// runPath is name in root's run-time folder.
func (s *Server) runPath(name string) string {
	return filepath.Join(cmp.Or(s.PowerRun, power.DefaultRun), name)
}

// startJSON is what boot-confirm (root's: usr/lib/con-ng/start-watch) says of a start that is not good: its file
// boot-state holds four lines, the state, an uptime, what is missing, and why. State "restart": the
// unit restarts by itself in In seconds; "held": not while someone is at work (Why; In: the seconds the
// page's own hold lasts, else 0); "stays": it does not restart by itself (Why).
type startJSON struct {
	State   string `json:"state"`
	Missing string `json:"missing"`
	Why     string `json:"why"`
	In      int    `json:"in"`
}

// uptimeSecs is the unit's uptime in seconds, -1 if it cannot be read.
func (s *Server) uptimeSecs() int {
	up, _, _ := strings.Cut(readSmall(filepath.Join(cmp.Or(s.SysRoot, "/"), "proc/uptime")), ".")
	n, err := strconv.Atoi(up)
	if err != nil {
		return -1
	}
	return n
}

// startState is nil while there is nothing to say: a start that is confirmed, or may still become good.
func (s *Server) startState() *startJSON {
	l := strings.Split(readSmall(s.runPath("boot-state")), "\n")
	if len(l) < 4 || l[0] != "restart" && l[0] != "held" && l[0] != "stays" {
		return nil
	}
	v := &startJSON{State: l[0], Missing: strings.ToValidUTF8(l[2], "?"), Why: strings.ToValidUTF8(l[3], "?")}
	if at, err := strconv.Atoi(l[1]); err == nil && at > 0 {
		v.In = max(0, at-max(0, s.uptimeSecs()))
	}
	return v
}

// holdStart: an administrator keeps the unit from restarting by itself for an hour: POST /api/power/hold,
// while boot-confirm is about to. It takes the request from this service's own folder, as con-power's.
func (s *Server) holdStart(w http.ResponseWriter, r *http.Request, user string) {
	if v := s.startState(); v == nil || v.State == "stays" {
		fail(w, http.StatusConflict, "the unit is not about to restart by itself")
		return
	}
	up := s.uptimeSecs()
	if up < 0 {
		fail(w, http.StatusInternalServerError, "the unit's uptime cannot be read")
		return
	}
	if err := safefile.Write(s.runPath("console/start.hold"), fmt.Appendf(nil, "hold %d\n", up), 0o600); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.record(r, audit.AdminChange, user, "no restart by itself for an hour, though this start is not good (web page)")
	writeJSON(w, http.StatusAccepted, struct{}{})
}

func readSmall(path string) string {
	b, _ := safefile.ReadMax(path, 1024)
	return string(b)
}
