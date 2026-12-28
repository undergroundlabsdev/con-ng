// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/pushkeep"
	"con-ng/console/internal/safefile"
)

// DefaultUplinkStatus is where con-uplink writes the state of its links: in the directory
// S70console makes for its account. It is con-uplink's default for -status as well.
const DefaultUplinkStatus = "/run/con-ng/uplink/uplink.json"

// maxUplinkStatus is the most read of it: another account's file.
const maxUplinkStatus = 256 << 10

// UplinkAccount is con-uplink in an account of its own (Server.UplinkAccount). The service
// cannot become it, nor read its files: what it asks of it goes through Run, and NetDir holds
// a copy of the enrolment (package enrolment), whose mothership.json says that the unit has
// joined.
type UplinkAccount struct {
	UID uint32
	Dir string // its directory, with the enrolment
	// Run runs a program as that account, until it or ctx ends.
	Run func(ctx context.Context, stdin io.Reader, out io.Writer, args ...string) error
	// Keep copies the enrolment to NetDir (join: the unit has just joined), Forget removes
	// that copy.
	Keep   func(join bool) error
	Forget func() error
	// Leaving is the service's mark for root (S70console uplink) that the unit leaves its
	// mothership: root ends what runs as that account, removes its files, then the mark;
	// what it could not do is in Failed. RootLeaving is root's own (con-mothership leave).
	// In Held is why root keeps the link down, if it does. HeldBack is the same of the
	// service's own ("": it does not).
	Leaving, RootLeaving, Failed, Held string
	HeldBack                           func() string
	// LeaveWait is how long a leave waits for root (0: 40 s).
	LeaveWait time.Duration
}

// leaving says whether the unit is still leaving its mothership.
func (a *UplinkAccount) leaving() bool {
	for _, p := range []string{a.Leaving, a.RootLeaving} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

// held is why the link is kept down ("": it is not).
func (a *UplinkAccount) held() string {
	if b, err := safefile.ReadMax(a.Held, 1024); err == nil {
		return strings.TrimSpace(string(b))
	}
	if a.HeldBack != nil {
		return a.HeldBack()
	}
	return ""
}

// leave has root take the unit from its mothership: con-uplink's account may have been taken
// over, so nothing is asked of it. From the mark on it is given nothing here (msock).
func (a *UplinkAccount) leave() (string, error) {
	if err := safefile.Write(a.Leaving, nil, 0o600); err != nil {
		return "the unit could not leave: " + err.Error(), err
	}
	a.Forget() // one that cannot be removed: root says so
	wait := a.LeaveWait
	if wait == 0 {
		wait = 40 * time.Second
	}
	for end := time.Now().Add(wait); a.leaving(); time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			return "mothership has no access any more, but this unit's key and certificate are not removed yet: root's part of the console service (console-sync) did not answer; it goes on when that runs", errors.New("no answer")
		}
	}
	if b, err := safefile.ReadMax(a.Failed, 1024); err == nil {
		why, _, _ := strings.Cut(string(b), "\n")
		if strings.HasPrefix(why, "the record that it has joined stays") { // S70console's words
			return "mothership has no access for now, but this unit could not leave: " + why + ". After a restart of the unit the link comes back", errors.New("not left")
		}
		return "left mothership: it has no access any more. But not all was removed here (" + why + "); the next start of the unit tries that again", errors.New("not all removed")
	}
	return "left mothership: its address, CA, this unit's key and certificate removed", nil
}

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
	enrolled := map[string]any{"configured": false, "enrolled": true}
	if a := s.UplinkAccount; a != nil {
		if held := a.held(); held != "" {
			enrolled["held"] = held
			writeJSON(w, http.StatusOK, enrolled)
			return
		}
	}
	data, err := safefile.ReadMax(path, maxUplinkStatus)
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

// runUplink runs con-uplink, as its account (UplinkAccount; without one, this service's, on
// the service's state directory), with stdin as its standard input. It
// gives the program's message, without its name before it; err is set when it failed.
func (s *Server) runUplink(stdin string, args ...string) (string, error) {
	path := s.Uplink
	if path == "" {
		path = DefaultUplink
	}
	ctx, cancel := context.WithTimeout(context.Background(), uplinkTimeout)
	defer cancel()
	out := &capped{max: maxUplinkOutput}
	var err error
	if a := s.UplinkAccount; a != nil {
		err = a.Run(ctx, strings.NewReader(stdin), out, append([]string{path, "-state", a.Dir}, args...)...)
	} else {
		cmd := exec.CommandContext(ctx, path, append([]string{"-state", s.NetDir}, args...)...)
		cmd.Stdin = strings.NewReader(stdin)
		cmd.WaitDelay = time.Second
		cmd.Stdout, cmd.Stderr = out, out
		err = cmd.Run()
	}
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
		USB         *bool  `json:"usb"`
	}
	if !decode(w, r, &req) {
		return
	}
	usb := s.hasSwitch(mpolicy.USB)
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
	case usb && req.USB == nil:
		fail(w, http.StatusBadRequest, `say whether mothership is to show this unit's USB consoles: "usb", true or false`)
		return
	case !usb && req.USB != nil && *req.USB:
		fail(w, http.StatusBadRequest, noUSB)
		return
	}
	if !s.uplinkMu.TryLock() {
		fail(w, http.StatusConflict, "a join or a leave is under way")
		return
	}
	defer s.uplinkMu.Unlock()
	if s.UplinkAccount != nil && s.UplinkAccount.leaving() {
		fail(w, http.StatusConflict, "the unit is still leaving its mothership: try again in a few seconds")
		return
	}
	args := []string{"join", req.Address, req.Name, "-", req.Fingerprint}
	if req.Internet {
		args = append(args, "--internet")
	}
	msg, err := s.runUplink(req.Code+"\n", args...)
	if a := s.UplinkAccount; a != nil && err == nil {
		if err = a.Keep(true); err != nil {
			msg = fmt.Sprintf("mothership has taken the unit, but that could not be kept here (%v): leave the mothership and join again", err)
		}
	}
	shown := ""
	if err == nil && usb { // off until here: a join begins with the switches off
		shown = ", its USB consoles " + map[bool]string{true: "shown", false: "not shown"}[*req.USB] + " there"
		if serr := mpolicy.USB.Save(s.NetDir, *req.USB); serr != nil && *req.USB {
			shown = ""
			msg += fmt.Sprintf(". But its USB consoles are not shown there, as that could not be kept (%v): turn it on under \"For the mothership this unit has joined\"", serr)
		}
	}
	if s.uplinkAnswer(w, msg, err) {
		via := ""
		if req.Internet {
			via = ", over the Internet"
		}
		via += shown
		s.record(r, audit.AdminChange, user, fmt.Sprintf("joined mothership %s as %s%s", short(req.Address), short(req.Name), via))
	}
}

// leaveMothership (administrators) forgets mothership: by root when con-uplink has an account
// of its own (UplinkAccount.leave), else con-uplink leave; console-sync stops the link.
func (s *Server) leaveMothership(w http.ResponseWriter, r *http.Request, user string) {
	if !s.uplinkMu.TryLock() {
		fail(w, http.StatusConflict, "a join or a leave is under way")
		return
	}
	defer s.uplinkMu.Unlock()
	var msg string
	var err error
	if a := s.UplinkAccount; a == nil {
		msg, err = s.runUplink("", "leave")
	} else if _, kerr := os.Lstat(filepath.Join(a.Dir, joinedFile)); !s.enrolled() && errors.Is(kerr, os.ErrNotExist) {
		msg, err = "this unit has not joined a mothership", kerr
	} else {
		msg, err = a.leave()
	}
	if s.uplinkAnswer(w, msg, err) {
		s.record(r, audit.AdminChange, user, "left mothership")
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
	if s.UplinkAccount != nil && !s.enrolled() {
		fail(w, http.StatusBadRequest, "this unit has not joined a mothership")
		return
	}
	msg, err := s.runUplink("", "internet", v)
	if s.uplinkAnswer(w, msg, err) {
		s.record(r, audit.AdminChange, user, "over the Internet: "+v)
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
	// The setting systems, from its own file: set ("" for the default) and in force.
	sys, err := mpolicy.LoadSystems(filepath.Join(s.NetDir, mpolicy.SystemsFile))
	if err != nil {
		out["systems_error"] = err.Error()
		sys = "none" // nothing allowed until it is saved again
	}
	out["systems"], out["systems_effective"] = sys, mpolicy.EffectiveSystems(sys)
	// The switches: on or not, for the mothership joined now.
	on := map[string]bool{}
	for _, w := range mpolicy.Switches {
		if !s.hasSwitch(w) {
			continue
		}
		if on[w.Key], err = w.Load(s.NetDir); err != nil {
			out["switches_error"] = err.Error()
		}
	}
	out["switches"] = on
	if s.MothershipUsers != nil {
		u := map[string]any{"state": s.MothershipUsers.State()}
		if ca := mpolicy.PresentCA(s.NetDir); ca != nil {
			u["ca"] = mpolicy.CAFingerprint(ca) // to be compared before the switch is turned on
		}
		out["users"] = u
	}
	if s.hasSwitch(mpolicy.USB) && mpolicy.USB.Unasked(s.NetDir) {
		out["usb_ask"] = true // the page asks, beside the USB consoles
	}
	if out[mpolicy.TakeUpdates], err = mpolicy.LoadUpdates(s.NetDir); err != nil {
		out["switches_error"] = err.Error()
	}
	return out
}

// putMothershipSystems (administrators) sets the unit's setting systems for mothership
// ({"systems": none, watch, use, manage, or "" for the default, none}): how far a
// mothership that knows systems may go on this unit's defined systems. con-uplink reads the
// file at its next look (10 s) and tells such a mothership on each live link; the console
// service reads it at each request and every 2 s in a session.
func (s *Server) putMothershipSystems(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Systems *string `json:"systems"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Systems == nil {
		fail(w, http.StatusBadRequest, `not a request this takes: {"systems": none, watch, use, manage or ""}`)
		return
	}
	// While the unit's mothership socket does not offer its systems, a setting would promise
	// what the unit does not do: nothing is written.
	if !slices.Contains(s.offers(), "mship-systems") {
		fail(w, http.StatusConflict, "this unit does not offer its systems to a mothership")
		return
	}
	if err := mpolicy.SaveSystems(filepath.Join(s.NetDir, mpolicy.SystemsFile), *req.Systems); err != nil {
		var status = http.StatusInternalServerError
		if mpolicy.ValidSystems(*req.Systems) != nil {
			status = http.StatusBadRequest
		}
		fail(w, status, err.Error())
		return
	}
	v := *req.Systems
	if v == "" {
		v = "(default: none)"
	}
	s.record(r, audit.AdminChange, user, "mothership policy: systems "+v)
	writeJSON(w, http.StatusOK, s.policyJSON())
}

// hasSwitch says whether the unit has what the switch is about.
func (s *Server) hasSwitch(w mpolicy.Switch) bool {
	return w.Needs == "" || slices.Contains(s.offers(), w.Needs)
}

// noUSB is said where the switch for the USB consoles is asked of a unit without any.
const noUSB = "this unit has no USB consoles"

// putMothershipSwitch (administrators) turns one of the switches for the unit's mothership on or
// off ({"on":BOOL}): off by default, and on only for the mothership joined now (mpolicy.Switch).
func (s *Server) putMothershipSwitch(sw mpolicy.Switch) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, user string) {
		var req struct {
			On *bool `json:"on"`
		}
		if !decode(w, r, &req) {
			return
		}
		if req.On == nil {
			fail(w, http.StatusBadRequest, `not a request this takes: {"on": true or false}`)
			return
		}
		if !s.hasSwitch(sw) { // USB is the one that needs something
			fail(w, http.StatusConflict, noUSB)
			return
		}
		if err := sw.Save(s.NetDir, *req.On); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, mpolicy.ErrNoMothership) {
				status = http.StatusConflict
			}
			fail(w, status, err.Error())
			return
		}
		s.record(r, audit.AdminChange, user, "mothership may "+sw.What+": "+map[bool]string{true: "on", false: "off"}[*req.On])
		writeJSON(w, http.StatusOK, s.policyJSON())
	}
}

// MothershipUsers is package pushkeep's Keeper.
type MothershipUsers interface {
	State() pushkeep.State
	Set(level, fingerprint string, hold func() (release func(), err error)) error
}

// putMothershipUsers (administrators) sets whether people from mothership may log in on the unit
// ({"level": off, ordinary or administrators, "fingerprint": of the mothership's CA, as the page
// showed it and a person compared it; needed to turn it on}).
func (s *Server) putMothershipUsers(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Level       string `json:"level"`
		Fingerprint string `json:"fingerprint"`
	}
	if !decode(w, r, &req) {
		return
	}
	if s.MothershipUsers == nil {
		fail(w, http.StatusConflict, "this unit takes no users from a mothership")
		return
	}
	var no error
	err := s.MothershipUsers.Set(req.Level, req.Fingerprint, func() (func(), error) {
		_, release, err := s.hold(r, user, adminRight)
		no = err
		return release, err
	})
	if no != nil {
		notHeld(w, no)
		return
	} else if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	s.record(r, audit.AdminChange, user, "people from mothership may log in: "+req.Level)
	writeJSON(w, http.StatusOK, s.policyJSON())
}

// putMothershipUpdates (administrators) says whether mothership may bring con-ng updates to this unit
// ({"value":"off", "once" or "on"}): off by default, and for the mothership joined now only.
func (s *Server) putMothershipUpdates(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Value string `json:"value"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := mpolicy.ValidUpdates(req.Value); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := mpolicy.SaveUpdates(s.NetDir, req.Value); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, mpolicy.ErrNoMothership) {
			status = http.StatusConflict
		}
		fail(w, status, err.Error())
		return
	}
	s.record(r, audit.AdminChange, user, "mothership may update this unit: "+req.Value)
	writeJSON(w, http.StatusOK, s.policyJSON())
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
	s.record(r, audit.AdminChange, user, "mothership policy: "+p.String())
	writeJSON(w, http.StatusOK, s.policyJSON())
}
