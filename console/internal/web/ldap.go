// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/safefile"
)

// The login servers' panel, the part for an LDAP directory and for the administrator who always
// logs in with the unit's own password. Both are there only where the image has LDAP (hasLDAP).

// ldapOffer is the name of both in the page's marks.
const ldapOffer = "ldap"

func (s *Server) hasLDAP() bool { return aaa.LDAPOn && s.Checker != nil && s.Checker.LDAP != nil }

// aaaSetting is a setting as the page sends it.
type aaaSetting struct {
	aaa.Config
	// CA is another CA for LDAP's servers (PEM), "" for the one there is. It comes with the setting,
	// since the search account's password goes only to who was meant when it was entered.
	CA string `json:"ca"`
	// Untested: the setting is saved although no test went well with it.
	Untested bool `json:"untested"`
}

// ldapJSON is the part of the setting that is LDAP's, for the panel: never the password.
func ldapJSON(c aaa.Config) map[string]any {
	l := aaa.LDAPPreset(aaa.KindAD)
	l.Filter, l.Kind = "", ""
	if c.LDAP != nil {
		l = *c.LDAP
	}
	return map[string]any{"kind": l.Kind, "encryption": l.Encryption, "account": l.Account, "password_set": l.Password != "",
		"base": l.Base, "filter": l.Filter, "group": l.Group, "keys": l.Keys, "key_field": l.KeyField, "keep_hours": l.KeepHours}
}

// savedCA is the CA there is; nil: none that can be read.
func (s *Server) savedCA() []byte {
	b, _ := safefile.Read(filepath.Join(s.aaaDir(), aaa.CAFile))
	return b
}

// takeOwn makes up the administrator who always logs in with the unit's own password: the page
// sends a name, and "" for nobody. A request without him keeps the one there is.
func (s *Server) takeOwn(c *aaa.Config, old aaa.Config) error {
	switch {
	case c.Own == nil && c.Mode == "ldap" && old.Mode != "ldap":
		return errors.New("say who always logs in with the unit's own password: one administrator, or nobody")
	case c.Own == nil:
		c.Own = old.Own
	case c.Own.Name == "":
		c.Own = nil
	default:
		u, _ := s.Users.Stored(c.Own.Name) // (Change says so if there is none)
		c.Own = &aaa.Own{Name: c.Own.Name, UID: u.UID}
	}
	return nil
}

// withLDAP is a setting with LDAP made whole from a request: with the saved password, if it may be.
// force is the CA to use with it; sent the one that came with it, nil for none.
func (s *Server) withLDAP(c, old aaa.Config, text string) (whole aaa.Config, force, sent []byte, err error) {
	if c.LDAP == nil {
		return c, nil, nil, errors.New("the directory's setting is missing")
	}
	force = s.savedCA()
	if t := strings.TrimSpace(text); t != "" && t != string(bytes.TrimSpace(force)) {
		sent = []byte(text)
		force = sent
	}
	if err := aaa.CheckCA(force); err != nil {
		return c, nil, nil, err
	}
	own := *c.LDAP
	own.CA, own.PasswordSealed = aaa.CASum(force), ""
	c.LDAP = &own
	if own.Password == "" {
		if err := c.KeepBind(old); err != nil {
			return c, nil, nil, err
		}
	}
	return c, force, sent, c.Validate()
}

// ldapTested remembers the last test that went well for an administrator, with his password.
type ldapTested struct {
	mu         sync.Mutex
	mark, user string
	at         time.Time
}

// ldapTestHolds is how long such a test counts for saving.
var ldapTestHolds = 10 * time.Minute

func (t *ldapTested) set(mark, user string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.mark, t.user, t.at = mark, user, time.Now()
}

// of is who was tested with the setting of this mark; "": nobody, or too long ago.
func (t *ldapTested) of(mark string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.mark != mark || time.Since(t.at) >= ldapTestHolds {
		return ""
	}
	return t.user
}

const untestedText = "In the last 10 minutes no test of this setting went well for an administrator of this unit, password included. " +
	"While a server answers, nobody may be able to log in with a password. Ways in are then: an SSH key on the unit, and the serial console."

// inForce says whether the setting with this mark is the one in force, as far as logins go.
func (s *Server) inForce(old aaa.Config, mark string) bool {
	return old.Mode == "ldap" && old.LDAP != nil && old.Lost() == nil && old.LoginMark(s.savedCA()) == mark
}

// ownWarning tells who saves a setting that it is not known to let him in.
func ownWarning(c aaa.Config, saves, tested string) string {
	if saves == tested || c.Own != nil && c.Own.Name == saves {
		return ""
	}
	return "your own password was not tested with this setting. If the directory refuses " + saves +
		", it does not work over the network. One administrator can always log in with the unit's own password: choose one above"
}

// testLDAP is testAAA for a directory: every step, with the setting given.
func (s *Server) testLDAP(w http.ResponseWriter, r *http.Request, by string, c aaa.Config, ca []byte, user, password string) {
	addr, _, _ := net.SplitHostPort(r.RemoteAddr)
	if password != "" && !s.Limiter.Try(user, addr) {
		fail(w, http.StatusTooManyRequests, "Too many attempts. Wait half a minute.")
		return
	}
	u, known := s.Users.Lookup(user)
	l := s.Checker.LDAP
	t, err := l.Test(r.Context(), c, ca, user, password, known)
	if err != nil {
		fail(w, http.StatusBadGateway, "the directory could not be asked: "+err.Error())
		return
	}
	s.record(r, audit.Other, by, fmt.Sprintf("outside password check (LDAP) tested for %q: reached %v, accepted %v", user, t.Reached, t.OK))
	admin := u.Role == auth.RoleAdmin
	if t.OK {
		mark := c.LoginMark(ca)
		if admin {
			s.tested.set(mark, user)
		}
		if old, err := aaa.LoadKept(s.aaaPath()); err == nil && s.inForce(old, mark) {
			// The directory that decides here knows the password: only then does it count as a login that
			// went well. Any other one may be the tester's own, and would clear the limit at will.
			s.Limiter.Success(user, addr)
			l.Retry() // it works: nothing waits any more
		}
	}
	v := testJSON(aaa.Result{Reached: t.Reached, OK: t.OK, Server: t.Server, Message: t.Text, Shake: t.Shake}, "")
	v["steps"], v["drops"], v["counts"] = t.Steps, l.Kept.WouldDrop(c), t.OK && admin
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) withDirectory(h func(http.ResponseWriter, *http.Request, string)) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, user string) {
		if !s.hasLDAP() {
			fail(w, http.StatusNotFound, noLDAP)
			return
		}
		h(w, r, user)
	}
}

const noLDAP = "this unit has no LDAP"

// getLDAP is how the background stands, and what each user has from the directory.
func (s *Server) getLDAP(w http.ResponseWriter, r *http.Request, user string) {
	writeJSON(w, http.StatusOK, s.Checker.LDAP.State())
}

// postLDAP has something done: fetch (user "": for all), gone (they are really gone), forget.
func (s *Server) postLDAP(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Do   string `json:"do"`
		User string `json:"user"`
		// Names: whom the page showed as in doubt. Whoever came since is not meant.
		Names []string `json:"names"`
	}
	if !decode(w, r, &req) {
		return
	}
	l := s.Checker.LDAP
	var err error
	switch req.Do {
	case "fetch":
		var names []string
		if req.User != "" {
			names = []string{req.User}
		}
		err = l.Fetch(names, func([]string, error) {})
	case "gone":
		if len(req.Names) == 0 {
			fail(w, http.StatusBadRequest, "names: who is really gone")
			return
		}
		if names := l.ReallyGone(req.Names); len(names) != 0 {
			s.record(r, audit.AdminChange, user, "LDAP: they are really gone: "+strings.Join(names, ", "))
		}
	case "forget":
		if err = l.Forget(req.User); err == nil {
			s.record(r, audit.AdminChange, user, "LDAP: what was known of "+req.User+" is forgotten")
		}
	default:
		fail(w, http.StatusBadRequest, "do: fetch, gone or forget")
		return
	}
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l.State())
}

// usersChanged has the directory asked about new users at once.
func (s *Server) usersChanged() {
	if s.hasLDAP() {
		s.Checker.LDAP.Wake()
	}
}
