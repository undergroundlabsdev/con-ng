// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"con-ng/console/internal/mpolicy"
)

// DefaultUplinkStatus is where con-uplink writes the state of its links: in the directory
// S70console makes for the service's account (con-uplink runs as that account, and writes
// the file beside a temporary one). It is con-uplink's default for -status as well.
const DefaultUplinkStatus = "/run/con-ng/console/uplink.json"

// DefaultUplink is con-uplink's place on the unit.
const DefaultUplink = "/usr/bin/con-uplink"

// uplinkTimeout is the longest a join, a leave or a change of the setting may take (a join
// gives up on its own after its own timeout, shorter than this).
const uplinkTimeout = 60 * time.Second

// joinedFile is the file con-uplink keeps in the service's state directory while the unit
// is enrolled (uplink's joinedFile; that package is not linked into this program).
const joinedFile = "mothership.json"

// getMothership (administrators) gives the status file con-uplink keeps, as it is, or
// {"configured": false} when the unit is not enrolled (no mothership.json in the state
// directory, whatever status file is left), or {"configured": false, "enrolled": true}
// when it is but con-uplink has not said so (no status file, or one of no enrolment: just
// after a join, or con-uplink is not running). Joining and leaving are done here (POST
// /api/mothership/join and leave) or with con-mothership on the unit.
func (s *Server) getMothership(w http.ResponseWriter, r *http.Request, user string) {
	path := s.UplinkStatus
	if path == "" {
		path = DefaultUplinkStatus
	}
	if !s.enrolled() {
		writeJSON(w, http.StatusOK, map[string]bool{"configured": false})
		return
	}
	enrolled := map[string]bool{"configured": false, "enrolled": true}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		writeJSON(w, http.StatusOK, enrolled)
		return
	}
	var st struct {
		Configured bool `json:"configured"`
	}
	if err != nil || json.Unmarshal(data, &st) != nil {
		fail(w, http.StatusInternalServerError, "the status of the link to mothership cannot be read")
		return
	}
	if !st.Configured {
		writeJSON(w, http.StatusOK, enrolled)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(data)
}

// runUplink runs con-uplink, as this service's account (it is the account con-uplink gives
// up root for), on the service's state directory, with stdin as its standard input. It
// gives the program's message, without its name before it; err is set when it failed.
func (s *Server) runUplink(stdin string, args ...string) (string, error) {
	path := s.Uplink
	if path == "" {
		path = DefaultUplink
	}
	ctx, cancel := context.WithTimeout(context.Background(), uplinkTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, append([]string{"-state", s.NetDir}, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.WaitDelay = time.Second
	out := &capped{max: maxUplinkOutput}
	cmd.Stdout, cmd.Stderr = out, out
	err := cmd.Run()
	if ctx.Err() != nil {
		return "con-uplink did not finish within a minute", ctx.Err()
	}
	msg := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out.buf.String()), "con-uplink: "))
	if out.more {
		msg += "…"
	}
	if err != nil && msg == "" {
		msg = err.Error()
	}
	return msg, err
}

// maxUplinkOutput is the most of con-uplink's output kept for its message.
const maxUplinkOutput = 4096

// capped keeps the first max bytes written to it; more says there were more.
type capped struct {
	buf  bytes.Buffer
	max  int
	more bool
}

func (c *capped) Write(p []byte) (int, error) {
	keep := min(len(p), c.max-c.buf.Len())
	c.buf.Write(p[:keep])
	if keep < len(p) {
		c.more = true
	}
	return len(p), nil
}

// uplinkAnswer gives con-uplink's message: 200, or 400 when it refused.
func (s *Server) uplinkAnswer(w http.ResponseWriter, msg string, err error) bool {
	if err != nil {
		fail(w, http.StatusBadRequest, msg)
		return false
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": msg})
	return true
}

// noSpaces is v without its spaces and tabs: a join code and a fingerprint may be typed
// in groups (mothership and con-uplink take the spaces out as well).
func noSpaces(v string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, v)
}

// plainField is a value of the join form: not empty, at most max bytes, no spaces or
// control characters (each goes to con-uplink as one argument, the code as one line).
func plainField(v string, max int) bool {
	if v == "" || len(v) > max {
		return false
	}
	for _, r := range v {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// joinMothership (administrators) enrols the unit with a mothership: con-uplink join, with
// "-" for the code and the code on its standard input, so that the code is on no command
// line (every account on the unit can read those) and in no record. console-sync (root)
// starts the link within seconds once the enrolment is there.
func (s *Server) joinMothership(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Address     string `json:"address"`
		Name        string `json:"name"`
		Code        string `json:"code"`
		Fingerprint string `json:"fingerprint"`
		Internet    bool   `json:"internet"`
	}
	if !decode(w, r, &req) {
		return
	}
	req.Code, req.Fingerprint = noSpaces(req.Code), noSpaces(req.Fingerprint)
	switch {
	case !plainField(req.Address, 300):
		fail(w, http.StatusBadRequest, "the address of mothership is needed (a name or an address, :port if not 7022)")
		return
	case !plainField(req.Name, 64):
		fail(w, http.StatusBadRequest, "the name mothership gave this unit is needed")
		return
	case !plainField(req.Code, 256):
		fail(w, http.StatusBadRequest, "the join code is needed")
		return
	case !plainField(req.Fingerprint, 256):
		fail(w, http.StatusBadRequest, "the CA's fingerprint is needed")
		return
	}
	if !s.uplinkMu.TryLock() {
		fail(w, http.StatusConflict, "a join or a leave is under way")
		return
	}
	defer s.uplinkMu.Unlock()
	args := []string{"join", req.Address, req.Name, "-", req.Fingerprint}
	if req.Internet {
		args = append(args, "--internet")
	}
	msg, err := s.runUplink(req.Code+"\n", args...)
	if s.uplinkAnswer(w, msg, err) {
		via := ""
		if req.Internet {
			via = ", over the Internet"
		}
		s.record(r, user, fmt.Sprintf("joined mothership %s as %s%s", short(req.Address), short(req.Name), via))
	}
}

// leaveMothership (administrators) forgets mothership: con-uplink leave; console-sync stops
// the link.
func (s *Server) leaveMothership(w http.ResponseWriter, r *http.Request, user string) {
	if !s.uplinkMu.TryLock() {
		fail(w, http.StatusConflict, "a join or a leave is under way")
		return
	}
	defer s.uplinkMu.Unlock()
	msg, err := s.runUplink("", "leave")
	if s.uplinkAnswer(w, msg, err) {
		s.record(r, user, "left mothership")
	}
}

// mothershipInternet (administrators) sets the unit's setting "mothership is reached over
// the Internet": con-uplink internet on|off.
func (s *Server) mothershipInternet(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		On *bool `json:"on"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.On == nil {
		fail(w, http.StatusBadRequest, `"on" (true or false) is needed`)
		return
	}
	if !s.uplinkMu.TryLock() {
		fail(w, http.StatusConflict, "a join or a leave is under way")
		return
	}
	defer s.uplinkMu.Unlock()
	v := "off"
	if *req.On {
		v = "on"
	}
	msg, err := s.runUplink("", "internet", v)
	if s.uplinkAnswer(w, msg, err) {
		s.record(r, user, "over the Internet: "+v)
	}
}

// policyJSON is the Mothership tab's policy (design 5.1): the values set ("" for one left to
// the default) and what is in force, as the unit reaches mothership over the Internet or
// not (the tab shows the one of the unit's setting). A damaged file is said, and the closed
// policy is what is in force until it is saved again.
func (s *Server) policyJSON() map[string]any {
	p, err := mpolicy.Load(filepath.Join(s.NetDir, mpolicy.File))
	out := map[string]any{"set": p, "effective": p.Effective(false), "effective_internet": p.Effective(true)}
	if err != nil {
		out["error"] = err.Error()
	}
	return out
}

// getMothershipPolicy (administrators) gives the unit's policy for mothership.
func (s *Server) getMothershipPolicy(w http.ResponseWriter, r *http.Request, user string) {
	writeJSON(w, http.StatusOK, s.policyJSON())
}

// putMothershipPolicy (administrators) sets the unit's policy for mothership, whole: each
// value, or "" to leave it to the default. con-uplink reads the file at its next look (10
// s) and, when what is in force changed, sends it to mothership on each live link: the
// links and the terminals through them go on (the console service applies the policy to
// each session itself).
// mothership has no way to this: only the unit's own administrators set it.
func (s *Server) putMothershipPolicy(w http.ResponseWriter, r *http.Request, user string) {
	var p mpolicy.Policy
	if !decode(w, r, &p) {
		return
	}
	if err := p.Validate(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := mpolicy.Save(filepath.Join(s.NetDir, mpolicy.File), p); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.record(r, user, "mothership policy: "+p.String())
	writeJSON(w, http.StatusOK, s.policyJSON())
}
