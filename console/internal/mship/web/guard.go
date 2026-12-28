// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"strings"
	"time"

	"con-ng/console/internal/guard"
	"con-ng/console/internal/mship/store"
)

// ticket is POST /api/ticket, for guard.js (package guard): also for a login that waits for its
// TOTP code and for a user who must change the password, whose pages are asked for with a ticket
// too. It does not count as use of the session; the page that comes with the ticket does.
func (s *Server) ticket(w http.ResponseWriter, r *http.Request) {
	se, ok := s.lookup(r, false)
	if !ok {
		s.lone(r)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "not logged in"})
		return
	}
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "This must be sent from mothership's own pages."})
		return
	}
	done, no := received(w, r, &s.bodies, se.user, guard.MaxAsk)
	if no != nil {
		no.answer(w, true)
		return
	}
	defer done()
	s.guard.Give(w, r, se.user)
}

// loader answers a page's address asked for without a login, or without its proof: the page
// whose script comes back with a ticket or goes to the login page.
func (s *Server) loader(w http.ResponseWriter) { s.guard.Loader(w, http.StatusOK, static.Version()) }

// toLogin is loader, but for a login waiting for its TOTP code, which goes back to that.
func (s *Server) toLogin(w http.ResponseWriter, r *http.Request) {
	if _, half := s.halfDone(r); half {
		http.Redirect(w, r, "/login/code", http.StatusSeeOther)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/ws/") {
		http.Error(w, "not logged in", http.StatusUnauthorized) // no page's address
		return
	}
	s.loader(w)
}

// begin starts a session (startSession) and answers with the page that keeps its key and goes
// on to next; false if there is none, answered with failed.
func (s *Server) begin(w http.ResponseWriter, u store.User, code, half bool, began time.Time, next, failed string) bool {
	id, err := s.startSession(w, u, code, half, began)
	if err != nil {
		http.Error(w, failed, http.StatusInternalServerError)
		return false
	}
	s.guard.Hand(w, id, next, static.Version())
	return true
}

// loneAfter is auth's: how long after a login its cookie may come without its key.
const loneAfter = 10 * time.Second

// lone logs, once for a session, that its cookie came without its key: our own pages never do
// that. The session goes on: ending it would let any page log people out.
func (s *Server) lone(r *http.Request) {
	if guard.Proved(r) {
		return
	}
	now := s.now()
	s.mu.Lock()
	se, ok := s.sessions[sessionKey(s.guard.Token(r))]
	first := ok && !se.lone && !expired(se, now) && now.Sub(se.began) >= loneAfter
	name := ""
	if first {
		se.lone, name = true, se.name
	}
	s.mu.Unlock()
	if first {
		s.logf("web: the login cookie of %s came without its key, from %s: refused", name, addrOf(r))
	}
}
