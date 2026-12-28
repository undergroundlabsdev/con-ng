// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/base32"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/guard"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/totp"
	"con-ng/console/internal/mship/userdb"
	"con-ng/console/internal/safefile"
)

const (
	lastFile = "totp-last.json"
	// issuer is the name an authenticator app shows beside the user's.
	issuer = "mothership"

	msgWrong  = "Wrong name or password."
	msgCode   = "That code is not right."
	msgLocked = "Too many failed logins. Try again in a minute."
)

// decoyHash is checked when the name given is nobody's, so that the answer takes as long
// as for a user.
var decoyHash = sync.OnceValue(func() string {
	h, err := auth.HashPassword("no user has this password " + store.NewID())
	if err != nil {
		panic("web: " + err.Error())
	}
	return h
})

func (s *Server) loginView(w http.ResponseWriter, status int, errText string) {
	render(w, status, "login.html", map[string]any{"Error": errText, "Notice": s.notice()})
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.current(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.loginView(w, http.StatusOK, "")
}

// login checks a name and a password; whatever was wrong, the answer is the same. A user
// without TOTP is then in. A user with TOTP on gets a login waiting for its code, and the
// second page (/login/code) that asks for it.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		forbidden(w)
		return
	}
	received, ok := s.receivedForm(w, r)
	if !ok {
		return
	}
	defer received()
	name, password := r.PostFormValue("name"), r.PostFormValue("password")
	addr := addrOf(r)
	done, allowed := s.attempt(name, addr)
	if !allowed {
		s.logf("web login refused (locked out) from %s", addr)
		s.loginView(w, http.StatusTooManyRequests, msgLocked)
		return
	}
	defer s.checking(r)()
	var u store.User
	var found bool
	s.DB.View(func(v *store.View) { u, found = v.UserByName(name) })
	hash := u.Hash
	if !found {
		hash = decoyHash()
	}
	if !(auth.VerifyPassword(hash, password) && found) {
		done(failed)
		who := "?" // never what was typed (a password in the wrong field)
		if found {
			who = u.Name
		}
		s.logf("web login refused: %s from %s", who, addr)
		s.loginView(w, http.StatusUnauthorized, msgWrong)
		return
	}
	s.noteLong(u, password)
	s.endSession(r) // whatever this browser had before
	if u.TOTPEnabled {
		// A right password does not clear the user's failed logins: wrong codes count on.
		done(partway)
		s.begin(w, u, true, true, time.Time{}, "/login/code", "cannot start a session")
		return
	}
	done(passed)
	if !s.begin(w, u, false, false, time.Time{}, landing(u), "cannot start a session") {
		return
	}
	s.keep(r)
	s.logf("web login: %s from %s (password only: TOTP off)", u.Name, addr)
}

// noteLong notes at a login that the password is long enough for units, of one that was set before
// mothership noted it: the hash does not tell. (With TOTP on, before the code: the password was
// right, and that is all it says.)
func (s *Server) noteLong(u store.User, password string) {
	if u.LongPassword || !userdb.LongEnough(password) {
		return
	}
	err := s.DB.Update(u.ID, func(tx *store.Tx) error {
		cur, ok := tx.User(u.ID)
		if !ok || cur.Hash != u.Hash || cur.LongPassword {
			return nil
		}
		cur.LongPassword = true
		return tx.Put(cur)
	})
	if err != nil {
		s.logf("web: %s's password could not be noted as long enough for units: %v", u.Name, err)
	}
}

// landing is where a whole login goes: the password page for a user who must change the
// password, the front page for the others.
func landing(u store.User) string {
	if u.MustChange {
		return "/password"
	}
	return "/"
}

func (s *Server) codeView(w http.ResponseWriter, status int, errText string) {
	render(w, status, "code.html", map[string]any{"Error": errText})
}

// codePage is the second page of a login with TOTP: the code.
func (s *Server) codePage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.current(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if _, ok := s.halfDone(r); !ok {
		s.loader(w)
		return
	}
	s.codeView(w, http.StatusOK, "")
}

// loginCode takes the TOTP code of a login whose password was right. A wrong one counts as
// a failed login of the user (and of the address); right, the login is whole, under a new
// session id. While the user name or the address is locked out the half-done login ends.
func (s *Server) loginCode(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		forbidden(w)
		return
	}
	if _, ok := s.halfDone(r); !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	received, ok := s.receivedForm(w, r)
	if !ok {
		return
	}
	defer received()
	se, ok := s.halfDone(r) // the code may have been long in coming
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	addr := addrOf(r)
	done, allowed := s.attempt(se.name, addr)
	if !allowed {
		s.endSession(r)
		clearCookie(w)
		s.logf("web login refused (locked out): %s from %s", se.name, addr)
		s.loginView(w, http.StatusTooManyRequests, msgLocked)
		return
	}
	defer s.checking(r)()
	var u store.User
	s.DB.View(func(v *store.View) { u, ok = v.User(se.user) })
	if !ok || u.Hash != se.stamp || !s.checkCode(u.ID, u.TOTPSecret, r.PostFormValue("code")) {
		done(failed)
		s.logf("web login refused (wrong code): %s from %s", se.name, addr)
		s.codeView(w, http.StatusUnauthorized, msgCode)
		return
	}
	done(passed)
	s.endSession(r)
	if !s.begin(w, u, true, false, time.Time{}, landing(u), "cannot start a session") {
		return
	}
	s.keep(r)
	s.logf("web login: %s from %s", u.Name, addr)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		forbidden(w)
		return
	}
	if guard.Proved(r) { // without the proof only this browser forgets the login
		s.endSession(r)
	}
	clearCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// totpPage shows a logged-in user's TOTP. With it off, the secret to put in an
// authenticator app (this session's own, written nowhere until enabled) and the form that
// turns it on; with it on, the form that turns it off.
func (s *Server) totpPage(w http.ResponseWriter, r *http.Request) {
	se, ok := s.current(r)
	if !ok {
		s.toLogin(w, r)
		return
	}
	if mustRefuse(w, r, se) {
		return
	}
	s.totpView(w, r, http.StatusOK, se, "")
}

func (s *Server) totpView(w http.ResponseWriter, r *http.Request, status int, se session, errText string) {
	var u store.User
	var ok bool
	s.DB.View(func(v *store.View) { u, ok = v.User(se.user) })
	if !ok {
		http.Error(w, "no such user: log in again", http.StatusConflict)
		return
	}
	data := map[string]any{"Name": u.Name, "On": u.TOTPEnabled, "Error": errText}
	if !u.TOTPEnabled {
		secret, err := s.offeredSecret(r)
		if err != nil {
			http.Error(w, "cannot make a TOTP secret: log in again", http.StatusConflict)
			return
		}
		b32 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
		var grouped []string
		for i := 0; i < len(b32); i += 4 {
			grouped = append(grouped, b32[i:min(i+4, len(b32))])
		}
		data["Secret"] = strings.Join(grouped, " ")
		data["URI"] = totp.URI(issuer, u.Name, secret)
	}
	render(w, status, "totp.html", data)
}

// offeredSecret is the TOTP secret the request's session offers to set up, made at its
// first look.
func (s *Server) offeredSecret(r *http.Request) ([]byte, error) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	se, ok := s.sessions[sessionKey(c.Value)]
	if !ok {
		return nil, errors.New("no session")
	}
	if len(se.secret) == 0 {
		if se.secret, err = totp.NewSecret(); err != nil {
			return nil, err
		}
	}
	return append([]byte(nil), se.secret...), nil
}

// msgChange is the answer to a wrong password or code when TOTP is turned on or off.
const msgChange = "Wrong password or code. Check the app's clock, and type the code it shows now."

// checkChange checks the user's password and a TOTP code of secret, counted as a login is
// (a stolen session cannot guess codes here, nor change TOTP without the password). It
// answers the request itself when they are wrong or the user name is locked out.
func (s *Server) checkChange(w http.ResponseWriter, r *http.Request, se session, secret []byte) bool {
	addr := addrOf(r)
	done, allowed := s.attempt(se.name, addr)
	if !allowed {
		s.logf("TOTP change refused (locked out): %s from %s", se.name, addr)
		s.totpView(w, r, http.StatusTooManyRequests, se, msgLocked)
		return false
	}
	var u store.User
	var ok bool
	s.DB.View(func(v *store.View) { u, ok = v.User(se.user) })
	ok = ok && auth.VerifyPassword(u.Hash, r.PostFormValue("password"))
	ok = ok && s.checkCode(se.user, secret, r.PostFormValue("code"))
	if !ok {
		done(failed)
		s.logf("TOTP change refused (wrong password or code): %s from %s", se.name, addr)
		s.totpView(w, r, http.StatusBadRequest, se, msgChange)
		return false
	}
	done(passed)
	return true
}

// enableTOTP takes the user's password and the first code from the user's authenticator
// for the secret this session's TOTP page offered: right, the secret is stored with TOTP
// enabled, every other session of the user ends (their secrets are worth nothing now),
// and this one goes on under a new id.
func (s *Server) enableTOTP(w http.ResponseWriter, r *http.Request, se session) {
	if se.code {
		http.Error(w, "TOTP is on already", http.StatusConflict)
		return
	}
	if len(se.secret) == 0 {
		http.Error(w, "open the TOTP page first", http.StatusConflict)
		return
	}
	if !s.checkChange(w, r, se, se.secret) {
		return
	}
	u, err := s.setTOTP(r, se, se.secret)
	if err != nil {
		http.Error(w, "TOTP was not enabled: "+err.Error(), http.StatusConflict)
		return
	}
	s.logf("TOTP enabled: %s from %s", u.Name, addrOf(r))
	s.restart(w, r, u, se, "TOTP was enabled")
}

// disableTOTP turns the user's TOTP off, given the password and a current code: every
// other session of the user ends, and this one goes on under a new id.
func (s *Server) disableTOTP(w http.ResponseWriter, r *http.Request, se session) {
	var u store.User
	var ok bool
	s.DB.View(func(v *store.View) { u, ok = v.User(se.user) })
	if !ok || !u.TOTPEnabled {
		http.Error(w, "TOTP is not on", http.StatusConflict)
		return
	}
	if !s.checkChange(w, r, se, u.TOTPSecret) {
		return
	}
	u, err := s.setTOTP(r, se, nil)
	if err != nil {
		http.Error(w, "TOTP was not turned off: "+err.Error(), http.StatusConflict)
		return
	}
	s.logf("TOTP turned off: %s from %s", u.Name, addrOf(r))
	s.restart(w, r, u, se, "TOTP was turned off")
}

// setTOTP stores the user's TOTP secret (nil: TOTP off), if the user is still as the
// session logged in.
func (s *Server) setTOTP(r *http.Request, se session, secret []byte) (store.User, error) {
	var u store.User
	err := s.saving(r).Update(se.user, func(tx *store.Tx) error {
		cur, ok := tx.User(se.user)
		if !ok || cur.Hash != se.stamp || cur.Name != se.name || cur.TOTPEnabled != se.code {
			return errors.New("the user was changed meanwhile: log in again")
		}
		cur.TOTPSecret, cur.TOTPEnabled = secret, secret != nil
		u = cur
		return tx.Put(cur)
	})
	return u, err
}

// restart ends every session of the user and gives this browser a new one, after TOTP was
// turned on or off or the password changed (what says which); the new one ends when the
// old would have (no new 12 hours).
func (s *Server) restart(w http.ResponseWriter, r *http.Request, u store.User, old session, what string) {
	s.EndUser(u.ID)
	s.begin(w, u, u.TOTPEnabled, false, old.began, "/", what+", but a session could not be started: log in again")
}

// --- One's own password ---

func (s *Server) passwordView(w http.ResponseWriter, status int, se session, errText string) {
	render(w, status, "password.html", map[string]any{"Name": se.name, "Must": se.must, "Min": userdb.MinPassword,
		"Error": errText})
}

// passwordPage is GET /password: the form that changes one's own password.
func (s *Server) passwordPage(w http.ResponseWriter, r *http.Request, se session) {
	s.passwordView(w, http.StatusOK, se, "")
}

const homeNote = "home" // the front page's key among the flashes

// changePassword is POST /password: the user's own password, given the current one and
// the new one twice, at least userdb.MinPassword characters and not the current one. A wrong
// current password counts as a failed login (a stolen session cannot guess it here).
// Right, the new password is stored and MustChange cleared, every other session of the
// user ends, and this one goes on under a new id.
func (s *Server) changePassword(w http.ResponseWriter, r *http.Request, se session) {
	current, n1, n2 := r.PostFormValue("current"), r.PostFormValue("new"), r.PostFormValue("again")
	switch {
	case n1 != n2:
		s.passwordView(w, http.StatusBadRequest, se, "The two new passwords are not the same.")
		return
	case !userdb.LongEnough(n1):
		s.passwordView(w, http.StatusBadRequest, se, "The new password is shorter than "+strconv.Itoa(userdb.MinPassword)+" characters.")
		return
	case n1 == current:
		s.passwordView(w, http.StatusBadRequest, se, "The new password must not be the current one.")
		return
	}
	addr := addrOf(r)
	done, allowed := s.attempt(se.name, addr)
	if !allowed {
		s.logf("password change refused (locked out): %s from %s", se.name, addr)
		s.passwordView(w, http.StatusTooManyRequests, se, msgLocked)
		return
	}
	var u store.User
	var ok bool
	s.DB.View(func(v *store.View) { u, ok = v.User(se.user) })
	if !ok || !auth.VerifyPassword(u.Hash, current) {
		done(failed)
		s.logf("password change refused (wrong password): %s from %s", se.name, addr)
		s.passwordView(w, http.StatusUnauthorized, se, "The current password is wrong.")
		return
	}
	done(passed)
	u, err := s.setOwnPassword(r, se, n1)
	if err != nil {
		s.passwordView(w, statusOf(err), se, "The password was not changed: "+err.Error())
		return
	}
	s.logf("web: %s changed their password (from %s)", u.Name, addr)
	if _, offline, _ := s.reachesOf(u.ID); len(offline) > 0 {
		s.setNote(u.ID, homeNote, pageNote{notice: "Your password is changed. " + stillThere(offline, oldPassword)})
	}
	s.restart(w, r, u, se, "the password was changed")
}

// setOwnPassword stores the user's new password and clears MustChange, if the user is
// still as the session logged in. The change log has it as the user's.
func (s *Server) setOwnPassword(r *http.Request, se session, password string) (store.User, error) {
	hash, err := newHash(password)
	if err != nil {
		return store.User{}, err
	}
	var u store.User
	err = s.saving(r).Update(se.user, func(tx *store.Tx) error {
		cur, ok := tx.User(se.user)
		if !ok || cur.Hash != se.stamp || cur.Name != se.name || cur.TOTPEnabled != se.code {
			return conflict("the user was changed meanwhile: log in again")
		}
		cur.Hash, cur.MustChange, cur.LongPassword = hash, false, true
		u = cur
		return tx.Put(cur)
	})
	return u, err
}

// --- The last TOTP step of each user ---

func (s *Server) lastPath() string { return filepath.Join(s.StateDir, lastFile) }

// loadLast reads totp-last.json. If it is there but cannot be read, no code from before
// now is taken (the floor), rather than any code being taken twice.
func (s *Server) loadLast() {
	s.last = map[string]int64{}
	if s.StateDir == "" {
		return
	}
	if err := os.MkdirAll(s.StateDir, 0o700); err != nil {
		s.logf("web: %v", err)
	} else if err := os.Chmod(s.StateDir, 0o700); err != nil {
		s.logf("web: %v", err)
	}
	data, err := safefile.Read(s.lastPath())
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err == nil {
		err = json.Unmarshal(data, &s.last)
	}
	if err != nil {
		s.last = map[string]int64{}
		s.floor = s.now().Unix()/30 + 1 // the latest step a code could have been taken for
		s.logf("web: %s cannot be read (%v): codes from before %s are refused", lastFile, err,
			time.Unix((s.floor+1)*30, 0).UTC().Format(time.RFC3339))
	}
}

// checkCode checks a user's TOTP code, taking only a step later than the last one taken
// for that user, and records the step. Without a secret nothing is right (anyone could
// work out the codes of an empty key).
func (s *Server) checkCode(userID string, secret []byte, code string) bool {
	if len(secret) == 0 {
		return false
	}
	s.totpMu.Lock()
	defer s.totpMu.Unlock()
	step, ok := totp.Verify(secret, code, s.now(), max(s.last[userID], s.floor))
	if !ok {
		return false
	}
	s.last[userID] = step
	s.saveLast()
	return true
}

// forgetLast drops a deleted user's last step.
func (s *Server) forgetLast(userID string) {
	s.totpMu.Lock()
	defer s.totpMu.Unlock()
	if _, ok := s.last[userID]; ok {
		delete(s.last, userID)
		s.saveLast()
	}
}

// saveLast writes totp-last.json; totpMu is held. A failure is recorded: the steps are
// still kept in memory, so only a restart soon after could take a code twice.
func (s *Server) saveLast() {
	if s.StateDir == "" {
		return
	}
	data, err := json.Marshal(s.last)
	if err == nil {
		err = safefile.Write(s.lastPath(), data, 0o600)
	}
	if err != nil {
		s.logf("web: cannot write %s: %v", lastFile, err)
	}
}

// validUserName says whether a name can be a mothership user's (the unit's rule).
func validUserName(name string) bool { return auth.ValidName(name) }
