// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net"
	"net/http"
	"strings"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/guard"
)

// guarded sets up the guard of the login (package guard) once and gives the handler that
// looks for its proof before anything else does.
func (s *Server) guarded(next http.Handler) http.Handler {
	s.guardOnce.Do(func() { s.Guard.Cookie, s.Guard.Store, s.Guard.Title = cookieName, "con-ng.key", "con-ng" })
	return s.Guard.Wrap(next)
}

// ticket is POST /api/ticket, for guard.js: also for a user who must change the password, whose
// page is asked for with a ticket too.
func (s *Server) ticket(w http.ResponseWriter, r *http.Request) {
	user, ok := s.user(r)
	if !ok {
		s.refused(w, r)
		return
	}
	if !sameOrigin(r) {
		fail(w, http.StatusForbidden, "not from the SLC16's own pages")
		return
	}
	done, ok := received(w, r, &s.bodies, user, guard.MaxAsk)
	if !ok {
		return
	}
	defer done()
	s.Guard.Give(w, r, user)
}

// scripted says whether a path is asked for by scripts, not by people.
func scripted(path string) bool {
	return strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/ws/")
}

// download says whether a request is for a file that a page links to: somebody can open the
// link in a new tab, which has no proof.
func download(r *http.Request) bool {
	return reads(r) && (r.URL.Path == "/api/settings/backup" || strings.HasPrefix(r.URL.Path, "/api/recovery/files/") ||
		strings.HasPrefix(r.URL.Path, "/api/ports/") && strings.Contains(r.URL.Path, "/snapshots/"))
}

// refused answers a request that is nobody's: without a login, or without the proof that the
// login is this browser's own. A page's address gets the loader page, whose script comes back
// with a ticket or goes to the login page. A download's gets it with 401, so that "Save link as"
// does not take it for the file.
func (s *Server) refused(w http.ResponseWriter, r *http.Request) {
	switch {
	case download(r):
		s.Guard.Loader(w, http.StatusUnauthorized, static.Version())
	case scripted(r.URL.Path):
		s.lone(r)
		http.Error(w, "not logged in", http.StatusUnauthorized)
	case reads(r):
		s.Guard.Loader(w, http.StatusOK, static.Version())
	default:
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	}
}

// lone records, once for a session, that its cookie came without its key: our own pages never
// do that. The session goes on: ending it would let any page log people out.
func (s *Server) lone(r *http.Request) {
	if guard.Proved(r) {
		return
	}
	name, first := s.Sessions.Lone(s.Guard.Token(r))
	if !first {
		return
	}
	addr, _, _ := net.SplitHostPort(r.RemoteAddr)
	s.Audit.Refused(name, addr, addr, "the login cookie of "+name+" came without its key, from "+addr+": refused")
}

// begin starts a session and answers with the page that keeps its key and goes on to next.
func (s *Server) begin(w http.ResponseWriter, u auth.User, next, failed string) bool {
	token, err := s.startSession(w, u)
	if err != nil {
		http.Error(w, failed, http.StatusInternalServerError)
		return false
	}
	s.Guard.Hand(w, token, next, static.Version())
	return true
}
