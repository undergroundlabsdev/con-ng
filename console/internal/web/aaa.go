// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
)

// checkLogin decides a login: through the outside password check when there is one,
// else the unit's own passwords. how says which decided; busy: nobody could be asked just now.
func (s *Server) checkLogin(ctx context.Context, name, password, from string) (u auth.User, ok bool, how string, busy bool) {
	if s.Checker == nil {
		u, ok := s.Users.Check(name, password)
		return u, ok, "the unit's own password", false
	}
	return s.Checker.LoginOrBusy(ctx, name, password, from)
}

func (s *Server) aaaPath() string {
	if s.Checker != nil {
		return s.Checker.Path
	}
	return filepath.Join(s.NetDir, aaa.File)
}

// aaaJSON is the setting as the panel shows it: never the secret, only whether one is set.
func aaaJSON(c aaa.Config) map[string]any {
	servers := c.Servers
	if servers == nil {
		servers = []string{}
	}
	return map[string]any{"mode": c.Mode, "servers": servers, "secret_set": c.Secret != "", "secret_lost": lostText(c), "timeout_s": c.TimeoutS,
		"transport": c.Transport, "server_name": c.ServerName, "ma_optional": c.MAOptional}
}

// lostText is why the saved shared secret cannot be read; "" if it can, or there is none.
func lostText(c aaa.Config) string {
	if err := c.Lost(); err != nil {
		return err.Error()
	}
	return ""
}

// pemBody is the most a certificate or CA request may send (a bundle of several).
const pemBody = 128 * 1024

func (s *Server) aaaDir() string { return filepath.Dir(s.aaaPath()) }

// aaaView is the setting and its TLS files, as the panel shows them.
func (s *Server) aaaView(c aaa.Config) map[string]any {
	v := aaaJSON(c)
	v["tls"] = aaa.Info(s.aaaDir())
	rights := auth.DefaultRule()
	if c.Rights != nil {
		rights = *c.Rights
	}
	v["rights"] = rights
	if s.hasLDAP() {
		v["ldap"] = ldapJSON(c)
		own, void := "", ""
		if c.Own != nil {
			own, void = c.Own.Name, c.OwnVoid(s.Users)
		}
		v["own"], v["own_void"] = own, void
	}
	return v
}

// unitAddrs are the unit's own addresses (for the SAN of its certificate request).
func unitAddrs() []net.IP {
	var out []net.IP
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			out = append(out, n.IP)
		}
	}
	return out
}

// aaaRequest makes the unit a new key for the TLS transports and gives its certificate
// request (PEM), to be signed by the CA the AAA servers trust.
func (s *Server) aaaRequest(w http.ResponseWriter, r *http.Request, user string) {
	csr, err := aaa.MakeRequest(s.aaaDir(), s.hostName(), unitAddrs())
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.record(r, audit.AdminChange, user, "outside password check: a new key and certificate request for TLS (the certificate in use stays until the new one is given)")
	writeJSON(w, http.StatusOK, map[string]any{"csr": string(csr), "tls": aaa.Info(s.aaaDir())})
}

func (s *Server) aaaCert(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Cert string `json:"cert"`
		Key  string `json:"key"`
	}
	if !decodeN(w, r, &req, pemBody) {
		return
	}
	var key []byte
	if req.Key != "" {
		key = []byte(req.Key)
	}
	warn, err := aaa.SetCert(s.aaaDir(), []byte(req.Cert), key)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	in := aaa.Info(s.aaaDir())
	s.record(r, audit.AdminChange, user, fmt.Sprintf("outside password check: the unit's TLS certificate %s, to %s", in.Cert, in.Expires))
	if warn == nil {
		warn = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tls": in, "warnings": warn})
}

func (s *Server) aaaCA(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		CA string `json:"ca"`
	}
	if !decodeN(w, r, &req, pemBody) {
		return
	}
	if c, err := aaa.LoadKept(s.aaaPath()); err == nil && c.Mode == "ldap" {
		fail(w, http.StatusConflict, "with LDAP the CA is saved with the rest of the setting")
		return
	}
	if err := aaa.SetCA(s.aaaDir(), []byte(req.CA)); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	in := aaa.Info(s.aaaDir())
	s.record(r, audit.AdminChange, user, "outside password check: the servers' CA "+strings.Join(in.CAs, "; "))
	writeJSON(w, http.StatusOK, in)
}

func (s *Server) getAAA(w http.ResponseWriter, r *http.Request, user string) {
	c, err := aaa.LoadKept(s.aaaPath())
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.aaaView(c))
}

// aaaRead is a setting made whole from a request.
type aaaRead struct {
	c, old   aaa.Config // old: the one before it, off if that cannot be used
	ca       []byte     // another CA, to be saved with it; nil: none
	untested bool       // saved although no test went well
	inForce  bool       // LDAP: as far as logins go it is the old one
	tested   string     // LDAP: who was tested with it
}

// readAAA reads a setting from a request; an empty secret keeps the one set.
func (s *Server) readAAA(w http.ResponseWriter, r *http.Request) (in aaaRead, ok bool) {
	var req aaaSetting
	if !decodeN(w, r, &req, pemBody) {
		return in, false
	}
	bad := func(err error) (aaaRead, bool) {
		fail(w, http.StatusBadRequest, err.Error())
		return in, false
	}
	c := req.FromRequest()
	old, err := aaa.LoadKept(s.aaaPath())
	if c.LDAP != nil && c.LDAP.Password == "" || c.LDAP == nil && c.Secret == "" {
		e := err
		if e == nil {
			e = old.Unread()
		}
		if aaa.IsUnread(e) { // (it is there: nothing may be taken for it, nor written over it)
			fail(w, http.StatusServiceUnavailable, e.Error())
			return in, false
		}
		if err == nil && c.LDAP == nil {
			c.KeepSecret(old)
		}
	}
	if err != nil {
		old = aaa.Config{Mode: "off"}
	}
	// Rights from the servers: a request without them (an older page) leaves them.
	if c.Rights == nil {
		c.Rights = old.Rights
	}
	if c.Mode == "" {
		c.Mode = "off"
	}
	if c.Rule() == nil {
		c.Rights = nil // off is not kept: the file is then as every release knows it
	}
	if s.hasLDAP() {
		if err := s.takeOwn(&c, old); err != nil {
			return bad(err)
		}
	}
	if c.Mode == "ldap" {
		if !s.hasLDAP() {
			return bad(errors.New(noLDAP))
		}
		c.Transport, c.Secret = "", ""
		c, force, sent, err := s.withLDAP(c, old, req.CA)
		if err != nil {
			return bad(err)
		}
		mark := c.LoginMark(force)
		in = aaaRead{c: c, old: old, ca: sent, inForce: s.inForce(old, mark), tested: s.tested.of(mark)}
		if in.untested = in.tested == "" && !in.inForce; in.untested && !req.Untested {
			writeJSON(w, http.StatusConflict, map[string]any{"error": untestedText, "untested": true})
			return in, false
		}
		return in, true
	}
	if err := c.Validate(); err != nil {
		return bad(err)
	}
	if c.Mode != "off" && c.Transport == "tls" {
		if _, err := aaa.WithTLS(c, s.aaaDir()); err != nil {
			return bad(err)
		}
	}
	return aaaRead{c: c, old: old}, true
}

func (s *Server) putAAA(w http.ResponseWriter, r *http.Request, user string) {
	in, ok := s.readAAA(w, r)
	if !ok {
		return
	}
	c := in.c
	ch := s.Checker
	if ch == nil {
		ch = &aaa.Checker{Path: s.aaaPath()}
	}
	kept := s.Users.HasRights()
	own := (*aaa.OwnError)(nil)
	if err := ch.ChangeCA(s.users(r), c, in.ca); errors.Is(err, auth.ErrNoKeeper) || errors.As(err, &own) {
		fail(w, http.StatusBadRequest, err.Error())
		return
	} else if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	how, rights := "", ""
	if c.Transport == "tls" {
		how = " over TLS"
	}
	if c.LDAP != nil {
		how = " (" + c.LDAP.Encryption + ")"
		if c.LDAP.Keys {
			rights = fmt.Sprintf("; the users' SSH keys too, kept for %d hours without a server", c.LDAP.KeepHours)
		}
	}
	if c.Own != nil && c.Mode != "off" {
		rights += "; " + c.Own.Name + " always with the unit's own password"
	}
	if in.ca != nil {
		rights += "; the servers' CA " + strings.Join(aaa.Info(s.aaaDir()).CAs, "; ")
	}
	if in.untested {
		rights += "; saved without a test that went well"
	}
	if g := c.Rule(); g != nil {
		rights += fmt.Sprintf("; it gives the rights: at most %s on %s, administrators %s; the unit's own for %s", g.Level, g.Ports,
			map[bool]string{true: "too", false: "never"}[g.Admin], strings.Join(g.Except, ", "))
	} else if kept {
		rights += "; the rights the servers gave are dropped, the unit's own hold"
	}
	line := fmt.Sprintf("outside password check: %s%s %s", c.Name(), how, strings.Join(c.Servers, ", "))
	var m audit.Mark
	if g := c.Rule(); g != nil && s.USB != nil {
		// Without the ports, whichever they are: a list without its USB consoles may be empty,
		// which would tell of them.
		m.Outside = line + strings.Replace(rights, " on "+g.Ports+",", ",", 1)
	}
	s.recordMarked(r, audit.AdminChange, user, line+rights, m)
	v := s.aaaView(c)
	if warn := ownWarning(c, user, in.tested); c.Mode == "ldap" && !in.inForce && warn != "" {
		v["warning"] = warn
	}
	writeJSON(w, http.StatusOK, v)
}

// testAAA asks the servers set about one login (the setting kept, or the one given).
func (s *Server) testAAA(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		User     string      `json:"user"`
		Password string      `json:"password"`
		Config   *aaaSetting `json:"config"`
	}
	if !decodeN(w, r, &req, pemBody) {
		return
	}
	c, err := aaa.Load(s.aaaPath())
	if err != nil && req.Config != nil {
		c, err = aaa.LoadKept(s.aaaPath()) // the form's setting is what is tested
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.Config != nil {
		g := req.Config.FromRequest()
		if g.Mode == "ldap" && s.hasLDAP() {
			if err := c.Unread(); err != nil && g.LDAP != nil && g.LDAP.Password == "" {
				fail(w, http.StatusServiceUnavailable, err.Error())
				return
			}
			g.Transport, g.Secret, g.Own = "", "", nil
			g, ca, _, err := s.withLDAP(g, c, req.Config.CA)
			if err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
			s.testLDAP(w, r, user, g, ca, req.User, req.Password)
			return
		}
		if g.LDAP == nil && g.Secret == "" {
			g.KeepSecret(c)
		}
		if g.Rights == nil {
			g.Rights = c.Rights
		}
		if err := g.Validate(); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		if g.Transport == "tls" {
			if g, err = aaa.WithTLS(g, s.aaaDir()); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		c = g
	}
	if c.Mode == "off" {
		fail(w, http.StatusBadRequest, "no outside password check is set")
		return
	}
	if c.Mode == "ldap" {
		if !s.hasLDAP() {
			fail(w, http.StatusBadRequest, noLDAP)
			return
		}
		s.testLDAP(w, r, user, c, s.savedCA(), req.User, req.Password)
		return
	}
	res := aaa.Test(r.Context(), c, req.User, req.Password)
	s.record(r, audit.Other, user, fmt.Sprintf("outside password check tested for %q: reached %v, accepted %v", req.User, res.Reached, res.OK))
	// rights: what the user would get; empty where the servers give none.
	rights := ""
	if g := c.Rule(); g != nil && res.OK {
		switch {
		case slices.Contains(g.Except, req.User):
			rights = "the unit's own"
		case res.RightsErr != nil:
			rights = "none: " + res.RightsErr.Error()
		default:
			rights = g.Text(res.Rights)
		}
	}
	writeJSON(w, http.StatusOK, testJSON(res, rights))
}

// testJSON is a test's answer: handshake_ms (the unit's own work for a TLS handshake) only
// when one was made, as on the Opengear.
func testJSON(res aaa.Result, rights string) map[string]any {
	v := map[string]any{"reached": res.Reached, "ok": res.OK, "server": res.Server, "message": res.Message, "rights": rights}
	if ms := res.Shake.Milliseconds(); ms > 0 {
		v["handshake_ms"] = ms
	}
	return v
}
