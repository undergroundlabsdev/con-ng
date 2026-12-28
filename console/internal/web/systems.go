// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portops"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/systems"
	"con-ng/console/internal/usbport"
)

// The defined systems' API (Settings › Systems): administrators only, from our own pages
// only. No answer ever holds a system's password: only whether it is set; nor a key's
// private half: a system names its key, by name (keys.go).

const (
	fetchSlots = 2                // fetches at once
	keyKept    = 10 * time.Minute // how long a fetched key may be accepted without a new fetch
)

var errScanBusy = errors.New("host keys are being fetched already: try again in a moment")

// fetched is a host key the outbound client got, for the address and algorithms it was
// fetched with.
type fetched struct {
	at, line, fingerprint string // at: scanAt's; line: "TYPE BASE64"
	when                  time.Time
}

// keyCache is the host keys last fetched, by system.
type keyCache struct {
	mu   sync.Mutex
	keys map[int]fetched
}

var scanning atomic.Int32

// systemJSON is a system as the API shows it.
type systemJSON struct {
	systems.View
	HostKeyFingerprint string `json:"host_key_fingerprint"` // the pinned key's, "" for none
	// LoginRefused: when its login was refused, RFC 3339, while it is held for it (absent:
	// it is not).
	LoginRefused string `json:"login_refused,omitempty"`
	// KeyChanged: when it showed another host key than the accepted one, RFC 3339, until an
	// administrator has looked at it (absent: it has not).
	KeyChanged string `json:"key_changed,omitempty"`
	// LogStopped: why nothing of it is logged now (sysport's; absent: it is).
	LogStopped string `json:"log_stopped,omitempty"`
	// CertOther: the SHA-384 of another certificate than the accepted one, which the device
	// showed: nobody can open the system until an administrator has looked at it.
	CertOther string `json:"cert_other,omitempty"`
	// PortTaken: what else has the system's TCP port ("port 5"): it cannot be opened.
	PortTaken string `json:"port_taken,omitempty"`
	// CertEnds: the last day of a Windows' accepted certificate, when that is soon.
	CertEnds string `json:"cert_ends,omitempty"`
}

func (s *Server) showSystem(v systems.View) systemJSON {
	f, _ := fingerprint(v.HostKey)
	j := systemJSON{View: v, HostKeyFingerprint: f, LoginRefused: s.refusedAt(v.N), KeyChanged: at(s.KeyChanged, v.N)}
	if s.LogStopped != nil {
		j.LogStopped = s.LogStopped(v.N)
	}
	d, ok := s.Systems.Def(v.N)
	if ok {
		j.CertEnds = d.CertEnds(time.Now())
	}
	if ok && d.Proxied() {
		j.PortTaken = s.Systems.TakenBy(d.N, d.PortAt())
		if s.Proxy != nil {
			j.CertOther = s.Proxy.Another(d.N)
		}
	}
	return j
}

// refusedAt is when system n's login was refused, RFC 3339, while it is held; "" if not.
func (s *Server) refusedAt(n int) string { return at(s.LoginRefused, n) }

// at is the time that since gives for system n, RFC 3339; "" for none.
func at(since func(n int) (time.Time, bool), n int) string {
	if since == nil {
		return ""
	}
	if t, is := since(n); is {
		return t.UTC().Format(time.RFC3339)
	}
	return ""
}

// systemReq is a definition as the API takes it: never its host key (only an accepted
// fetch pins one) nor its password (PUT .../secret); its key by name (absent: none). Absent:
// SSH off, reached by SSH, on TCP port 22 (or the protocol's own). Of a screen only the login
// and view only are taken: what is accepted for it is no part of a definition (AcceptScreen).
type systemReq struct {
	N          int           `json:"n"`
	Name       string        `json:"name"`
	Host       string        `json:"host"`
	TCPPort    int           `json:"tcp_port"`
	Username   string        `json:"username"`
	SSHOff     *bool         `json:"ssh_off"`
	SSHPort    int           `json:"ssh_port"`
	LogOff     bool          `json:"log_off"`
	IdleMin    int           `json:"idle_min"`
	Alerts     []string      `json:"alerts"`
	Algorithms systems.Algos `json:"algorithms"`
	Key        string        `json:"key"`
	Protocol   string        `json:"protocol"`
	Present    string        `json:"present"`
	OpenMin    int           `json:"open_min"`
	Screen     *screenReq    `json:"screen"`
}

// screenReq is what a definition says of a screen.
type screenReq struct {
	User     string `json:"user"`
	Domain   string `json:"domain"`
	ViewOnly bool   `json:"view_only"`
}

func (q systemReq) def(n int) systems.Def {
	d := systems.Def{N: n, Name: q.Name, Host: q.Host, TCPPort: q.TCPPort, Username: q.Username, SSHOff: true,
		SSHPort: q.SSHPort, LogOff: q.LogOff, IdleMin: q.IdleMin, Alerts: q.Alerts, Algorithms: q.Algorithms, Key: q.Key, Protocol: q.Protocol,
		Present: q.Present, OpenMin: q.OpenMin}
	if q.SSHOff != nil {
		d.SSHOff = *q.SSHOff
	}
	if q.Screen != nil {
		d.Screen = &systems.Screen{User: q.Screen.User, Domain: q.Screen.Domain, ViewOnly: q.Screen.ViewOnly}
	}
	if d.TCPPort == 0 {
		d.TCPPort = systems.DefaultPort(d.Proto())
	}
	return d
}

// withSystems wraps a systems handler: without a store (systems.json could not be read at
// the start) there is nothing to show or change.
func (s *Server) withSystems(h func(http.ResponseWriter, *http.Request, string)) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, user string) {
		if s.Systems == nil {
			fail(w, http.StatusServiceUnavailable, "the defined systems could not be read when the service started (see its log)")
			return
		}
		if err := s.Systems.Err(); err != nil {
			fail(w, http.StatusServiceUnavailable, "the defined systems could not be loaded: "+err.Error())
			return
		}
		h(w, r, user)
	}
}

// systemOf is the defined system a request's path names; false if it has answered.
func (s *Server) systemOf(w http.ResponseWriter, r *http.Request) (systems.Def, bool) {
	n, err := strconv.Atoi(r.PathValue("n"))
	if err == nil && strconv.Itoa(n) == r.PathValue("n") {
		if d, ok := s.Systems.Def(n); ok {
			return d, true
		}
	}
	fail(w, http.StatusNotFound, "no such system")
	return systems.Def{}, false
}

// withLogin is systemOf for what only a system reached by SSH has: a host key, a login.
func (s *Server) withLogin(w http.ResponseWriter, r *http.Request) (systems.Def, bool) {
	d, ok := s.systemOf(w, r)
	if !ok {
		return d, false
	}
	if err := d.NoLogin(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return d, false
	}
	return d, true
}

func (s *Server) view(n int) (systemJSON, bool) {
	for _, v := range s.Systems.Views() {
		if v.N == n {
			return s.showSystem(v), true
		}
	}
	return systemJSON{}, false
}

func (s *Server) writeSystem(w http.ResponseWriter, status, n int) {
	v, ok := s.view(n)
	if !ok {
		fail(w, http.StatusNotFound, "no such system")
		return
	}
	writeJSON(w, status, v)
}

func (s *Server) listSystems(w http.ResponseWriter, r *http.Request, user string) {
	out := []systemJSON{}
	for _, v := range s.Systems.Views() {
		out = append(out, s.showSystem(v))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) systemsCatalogue(w http.ResponseWriter, r *http.Request, user string) {
	writeJSON(w, http.StatusOK, systems.Catalogue())
}

// createSystem defines a system at the number given, or at the first free one.
func (s *Server) createSystem(w http.ResponseWriter, r *http.Request, user string) {
	var req systemReq
	if !decode(w, r, &req) {
		return
	}
	s.systemsMu.Lock()
	defer s.systemsMu.Unlock()
	n := req.N
	if n == 0 {
		for m := systems.First; m <= systems.Last && n == 0; m++ {
			if _, taken := s.Systems.Def(m); !taken {
				n = m
			}
		}
		if n == 0 {
			fail(w, http.StatusConflict, fmt.Sprintf("all %d systems are defined", systems.Last-systems.First+1))
			return
		}
	} else if _, taken := s.Systems.Def(n); taken {
		fail(w, http.StatusConflict, "there is already a system "+portset.Label(n))
		return
	}
	s.setSystem(w, r, user, req.def(n), true)
}

// changeSystem sets the whole definition of system {n}, defining it if it was not.
func (s *Server) changeSystem(w http.ResponseWriter, r *http.Request, user string) {
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || strconv.Itoa(n) != r.PathValue("n") || n < systems.First || n > systems.Last {
		fail(w, http.StatusNotFound, "no such system")
		return
	}
	var req systemReq
	if !decode(w, r, &req) {
		return
	}
	if req.N != 0 && req.N != n {
		fail(w, http.StatusBadRequest, fmt.Sprintf("the request is for system %d; the path's system is %d", req.N, n))
		return
	}
	s.systemsMu.Lock()
	defer s.systemsMu.Unlock()
	_, had := s.Systems.Def(n)
	s.setSystem(w, r, user, req.def(n), !had)
}

// setSystem checks d against the serial ports (the store checks it against the other
// systems) and keeps it. A system new at its number gets no grant left there (ruling E-14).
func (s *Server) setSystem(w http.ResponseWriter, r *http.Request, user string, d systems.Def, isNew bool) {
	if d.Proxied() && s.Proxy == nil {
		fail(w, http.StatusBadRequest, noProxy)
		return
	}
	if err := d.Validate(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.clashWithSerial(d); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if isNew {
		if err := s.users(r).DropSystem(d.N); err != nil {
			fail(w, http.StatusInternalServerError, "the users' old grants of this number could not be taken away: "+err.Error())
			return
		}
	}
	// The store records "system N defined|changed: ..." itself (its Audit).
	if err := s.Systems.Set(d, user); err != nil {
		if lost := (*systems.PasswordLost)(nil); errors.As(err, &lost) {
			s.forgetKey(d.N) // the system is changed all the same
		}
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.forgetKey(d.N)
	if s.Proxy != nil {
		s.Proxy.Changed(d.N)
	}
	status := http.StatusOK
	if isNew {
		status = http.StatusCreated
	}
	s.writeSystem(w, status, d.N)
}

// clashWithSerial says whether d would have SSH on a serial port's TCP port (ruling E-11,
// in portcfg's words). A system may have a serial port's name (ruling E-22: a device's
// console and its SSH session): nothing finds a port by its name.
func (s *Server) clashWithSerial(d systems.Def) error {
	for n := 1; n <= s.Ports.Count(); n++ {
		c, _ := s.Ports.Get(n)
		if p := d.SSHAt(); p != 0 && c.SSHAt(n) == p {
			return fmt.Errorf("SSH to %s would both be on TCP port %d", portset.Pair(n, d.N), p)
		}
	}
	return s.clashWithUSB(d.N, d.SSHAt())
}

// clashWithUSB says whether port n with SSH on TCP port sshAt (0: off) would share it with a
// USB console.
func (s *Server) clashWithUSB(n, sshAt int) error {
	if s.USB == nil {
		return nil
	}
	return usbport.SSHClash(s.USB.Defs(), n, sshAt)
}

// clashWithSystems says whether serial port n with SSH on TCP port sshAt (0: off) would
// share it with a USB console, or with a defined system: the store's, or with the store broken, those on file (the
// listeners are made from them). (Names may be shared: ruling E-22.)
func (s *Server) clashWithSystems(n int, sshAt int) error {
	if err := s.clashWithUSB(n, sshAt); err != nil {
		return err
	}
	if s.Systems == nil && s.NetDir == "" {
		return nil
	}
	return systems.SSHClash(systems.DefsOf(s.Systems, s.NetDir), n, sshAt)
}

// removeSystem takes a system away, and first every user's grant of it: a system defined at
// that number later starts with none.
func (s *Server) removeSystem(w http.ResponseWriter, r *http.Request, user string) {
	s.systemsMu.Lock()
	defer s.systemsMu.Unlock()
	d, ok := s.systemOf(w, r)
	if !ok {
		return
	}
	if err := s.users(r).DropSystem(d.N); err != nil {
		fail(w, http.StatusInternalServerError, "the users' grants of the system could not be taken away: "+err.Error())
		return
	}
	if err := s.Systems.Remove(d.N, user); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.forgetKey(d.N)
	if s.Proxy != nil {
		s.Proxy.Changed(d.N)
	}
	w.WriteHeader(http.StatusNoContent)
}

// setSystemSecret sets or clears a system's password (null or absent: unchanged). It is
// never answered, quoted in an error or recorded. A key is no longer given here: it is kept
// under Keys, and named in the system's definition. "for" is what the page showed of the system
// (systems.Shown): 409 if it is another by now. A screen's password needs it; for SSH the page
// sends it, and a script may leave it out.
func (s *Server) setSystemSecret(w http.ResponseWriter, r *http.Request, user string) {
	d, ok := s.systemOf(w, r)
	if !ok {
		return
	}
	var req struct {
		Password *string         `json:"password"`
		Key      json.RawMessage `json:"key"`
		For      *systems.Shown  `json:"for"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxUserBody+systems.MaxKey))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() {
		// Go's text may quote a piece of what was sent: never shown.
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			fail(w, http.StatusRequestEntityTooLarge, "too large")
		} else {
			fail(w, http.StatusBadRequest, `not a request this takes: {"password": text, "" or null}`)
		}
		return
	}
	if req.Key != nil && string(req.Key) != "null" {
		fail(w, http.StatusBadRequest, "a key is not given here: add it under Keys (Settings › Systems), then choose it in the system's form")
		return
	}
	if err := s.Systems.SetPassword(d.N, req.Password, req.For); err != nil {
		if errors.Is(err, systems.ErrChanged) {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	switch {
	case req.Password == nil:
	case *req.Password == "":
		s.recordMarked(r, audit.AdminChange, user, fmt.Sprintf("system %s credentials changed: password cleared", portset.Label(d.N)), audit.About(d.N))
	default:
		s.recordMarked(r, audit.AdminChange, user, fmt.Sprintf("system %s credentials changed: password set", portset.Label(d.N)), audit.About(d.N))
	}
	s.writeSystem(w, http.StatusOK, d.N)
}

// fetchHostKey shows the system's host key as the outbound client gets it now, without
// pinning it.
func (s *Server) fetchHostKey(w http.ResponseWriter, r *http.Request, user string) {
	d, ok := s.withLogin(w, r)
	if !ok {
		return
	}
	k, ok := s.scanKey(w, r, d)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"fingerprint": k.fingerprint, "line": k.line})
}

// acceptHostKey pins the host key the administrator was shown: its fingerprint must be that
// of the key last fetched (from the system's address as it is now, lately), or else of one
// fetched now.
func (s *Server) acceptHostKey(w http.ResponseWriter, r *http.Request, user string) {
	d, ok := s.withLogin(w, r)
	if !ok {
		return
	}
	var req struct {
		Fingerprint string `json:"fingerprint"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !strings.HasPrefix(req.Fingerprint, "SHA256:") {
		fail(w, http.StatusBadRequest, "fingerprint: the one shown (SHA256:...)")
		return
	}
	k, ok := s.keptKey(d)
	if !ok || k.fingerprint != req.Fingerprint {
		if k, ok = s.scanKey(w, r, d); !ok {
			return
		}
	}
	// The definition as it is now must still be the one the key was fetched for: another
	// administrator may have changed its address meanwhile. And this one must still be one.
	r, release, err := s.hold(r, user, adminRight)
	if err != nil {
		notHeld(w, err)
		return
	}
	defer release()
	s.systemsMu.Lock()
	defer s.systemsMu.Unlock()
	now, ok := s.Systems.Def(d.N)
	if !ok {
		fail(w, http.StatusNotFound, "no such system")
		return
	}
	if k.fingerprint != req.Fingerprint || k.at != scanAt(now) {
		fail(w, http.StatusConflict, "the system's host key is not the one shown: fetch it again")
		return
	}
	if err := s.Systems.PinKey(d.N, k.line); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.recordMarked(r, audit.AdminChange, user, fmt.Sprintf("system %s host key accepted: %s", portset.Label(d.N), k.fingerprint), audit.About(d.N))
	release()
	s.writeSystem(w, http.StatusOK, d.N)
}

// scanAt is where, as whom and with which algorithms system d's host key is fetched.
func scanAt(d systems.Def) string {
	a := d.Algorithms
	return strings.Join([]string{d.Host, strconv.Itoa(d.TCPPort), d.Username, strings.Join(a.Kex, ","),
		strings.Join(a.Ciphers, ","), strings.Join(a.MACs, ","), strings.Join(a.HostKeys, ",")}, " ")
}

// keptKey is the key last fetched for d, if it was fetched lately from d's address.
func (s *Server) keptKey(d systems.Def) (fetched, bool) {
	s.keys.mu.Lock()
	defer s.keys.mu.Unlock()
	k, ok := s.keys.keys[d.N]
	if !ok || k.at != scanAt(d) || time.Since(k.when) > keyKept {
		return fetched{}, false
	}
	return k, true
}

func (s *Server) forgetKey(n int) {
	s.keys.mu.Lock()
	defer s.keys.mu.Unlock()
	delete(s.keys.keys, n)
}

// scanKey fetches d's host key now and keeps it for an accept; false if it has answered.
func (s *Server) scanKey(w http.ResponseWriter, r *http.Request, d systems.Def) (fetched, bool) {
	k, status, err := s.keyNow(r, d)
	if err != nil {
		fail(w, status, err.Error())
		return fetched{}, false
	}
	return k, true
}

// keyNow fetches d's host key now and keeps it for an accept; on failure, the status to
// answer with and why.
func (s *Server) keyNow(r *http.Request, d systems.Def) (fetched, int, error) {
	k, err := s.fetchKey(r.Context(), d)
	switch {
	case errors.Is(err, errScanBusy):
		return fetched{}, http.StatusTooManyRequests, err
	case errors.Is(err, errNoFetch):
		return fetched{}, http.StatusServiceUnavailable, err
	case err != nil:
		return fetched{}, http.StatusBadGateway, err
	}
	s.keys.mu.Lock()
	if s.keys.keys == nil {
		s.keys.keys = map[int]fetched{}
	}
	s.keys.keys[d.N] = k
	s.keys.mu.Unlock()
	return k, 0, nil
}

var errNoFetch = errors.New("host keys cannot be fetched here")

// fetchKey fetches d's host key through FetchHostKey (the outbound client, with d's
// algorithms; it ends the client after its own time limit), at most fetchSlots at once.
func (s *Server) fetchKey(ctx context.Context, d systems.Def) (fetched, error) {
	if s.FetchHostKey == nil {
		return fetched{}, errNoFetch
	}
	if scanning.Add(1) > fetchSlots {
		scanning.Add(-1)
		return fetched{}, errScanBusy
	}
	defer scanning.Add(-1)
	at := scanAt(d)
	line, err := s.FetchHostKey(ctx, d)
	if err != nil {
		return fetched{}, fmt.Errorf("no host key from %s port %d: %v", d.Host, d.TCPPort, err)
	}
	fp, err := fingerprint(line)
	if err != nil || fp == "" {
		return fetched{}, fmt.Errorf("no host key from %s port %d: what came is not one key", d.Host, d.TCPPort)
	}
	return fetched{at: at, line: line, fingerprint: fp, when: time.Now()}, nil
}

// fingerprint is OpenSSH's SHA-256 fingerprint of a "TYPE BASE64" key ("" for none); an
// error if it is not one key of its type.
func fingerprint(key string) (string, error) {
	if key == "" {
		return "", nil
	}
	f := strings.Fields(key)
	bad := errors.New("not an OpenSSH key")
	if len(f) != 2 {
		return "", bad
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil || len(blob) < 4 {
		return "", bad
	}
	if n := binary.BigEndian.Uint32(blob); uint64(n) > uint64(len(blob)-4) || string(blob[4:4+n]) != f[0] {
		return "", bad
	}
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), nil
}

// withDefinition fills a system's entry in the ports list from its definition: its name,
// host and the settings a serial port has in portcfg.
func (s *Server) withDefinition(p *portops.Port) {
	if s.Systems == nil || p.Kind != portops.System {
		return
	}
	d, ok := s.Systems.Def(p.N)
	if !ok {
		return
	}
	p.Name, p.Label, p.Host = d.Name, d.Name, d.Host
	p.Refused = s.refusedAt(d.N)
	p.Protocol = d.Protocol
	p.SSHOff, p.SSHPort = d.SSHOff, d.SSHPort
	if d.Proxied() {
		p.Present = d.Shows()
	}
	if p.SSHPort == 0 {
		p.SSHPort = portcfg.FirstSSHPort + d.N
	}
	p.LogOff, p.IdleMin = d.LogOff, d.IdleMin
	if d.Alerts != nil {
		p.Alerts = d.Alerts
	}
}
