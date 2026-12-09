// SPDX-License-Identifier: GPL-2.0-only

// Package web is mothership's web UI: logins with a password, and a TOTP code for a user
// who has turned TOTP on (optional for every user: on and off from /totp), mothership's
// users, user groups and tags (for
// Root's admins, mothership's administrators), the strip of branches, constellations and
// devices, and the constellations' pages.
//
// Sessions and the counts of failed logins are kept in memory (a restart ends every
// session); the last TOTP step each user logged in with is kept in memory and in
// totp-last.json in the state directory, so that a code is never taken twice, a restart
// in between included.
package web

import (
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"con-ng/console/internal/mship/linkstats"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/srckey"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/webterm"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

var templates = template.Must(template.New("").
	Funcs(template.FuncMap{"has": has, "stamp": stamp, "clock": secondStamp, "dur": duration, "temp": temperature}).
	ParseFS(templateFS, "templates/*.html"))

// The session cookie. The "__Host-" prefix makes browsers accept it only over TLS, only
// for this exact host, and only with Path=/.
const cookieName = "__Host-mothership"

const (
	idleLimit = 30 * time.Minute // a session ends after this long without use
	lifeLimit = 12 * time.Hour   // and after this long in any case
	halfLimit = 5 * time.Minute  // a login waiting for its TOTP code ends after this long
)

// Server is mothership's web UI. Set the exported fields, then call Handler once.
type Server struct {
	DB  *store.DB
	Reg *registry.Registry
	// CAFingerprint and LinkAddress are what a unit is told to join with.
	CAFingerprint, LinkAddress string
	// Now is the clock (nil: time.Now): sessions, lockouts and TOTP codes go by it.
	Now func() time.Time
	// StateDir is where totp-last.json is kept ("": in memory only).
	StateDir string
	// Logf records logins and errors (nil: the standard logger).
	Logf func(format string, args ...any)
	// LinkRefusals, if set, gives the link listener's refusals of late, which the strip
	// warns of when they run high.
	LinkRefusals func() linkstats.RefusalStats
	// Units reaches the units over their links, for their ports (nil: none is reached).
	Units Units
	// Recheck is how often an open terminal looks at the person's login and rights again
	// (0: 2 s).
	Recheck time.Duration
	// Events is mothership's store of events and open alerts, for the Alerts page, the
	// devices' histories and the ports' marks (nil: none is kept).
	Events EventStore

	once     sync.Once
	mu       sync.Mutex // sessions and limits
	sessions map[[32]byte]*session
	limits   limiter

	totpMu sync.Mutex // last, floor and totp-last.json
	last   map[string]int64
	floor  int64 // no step at or below it is taken (totp-last.json could not be read)

	flashMu sync.Mutex // flashes: what a person is told at a port after an action
	flashes map[string]flash

	portsMu    sync.Mutex // portsCache
	portsCache map[string]*portsEntry

	termsMu sync.Mutex          // terms
	terms   map[termKey]*bridge // the open terminals: one per person per port

	heldMu sync.Mutex         // held
	held   map[uint64]heldAck // alerts being acknowledged on their unit (alerts.go)
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

func (s *Server) setup() {
	s.sessions = map[[32]byte]*session{}
	s.limits = newLimiter()
	s.loadLast()
}

// Handler returns the whole web UI.
func (s *Server) Handler() http.Handler {
	s.once.Do(s.setup)
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.Handle("GET "+webterm.Prefix, webterm.Handler()) // the terminal's files, as the unit's

	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("GET /login/code", s.codePage)
	mux.HandleFunc("POST /login/code", s.loginCode)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /totp", s.totpPage)
	mux.HandleFunc("POST /totp", s.enableTOTP)
	mux.HandleFunc("POST /totp/off", s.disableTOTP)

	mux.HandleFunc("GET /users", s.page(rights.Admin, s.usersPage))
	mux.HandleFunc("POST /users", s.page(rights.Admin, s.createUser))
	mux.HandleFunc("POST /users/{id}/rename", s.page(rights.Admin, s.renameUser))
	mux.HandleFunc("POST /users/{id}/password", s.page(rights.Admin, s.resetPassword))
	mux.HandleFunc("POST /users/{id}/totp-reset", s.page(rights.Admin, s.resetTOTP))
	mux.HandleFunc("POST /users/{id}/delete", s.page(rights.Admin, s.deleteUser))
	mux.HandleFunc("POST /users/{id}/groups", s.page(rights.Admin, s.setGroups))
	mux.HandleFunc("GET /groups", s.page(rights.Admin, s.groupsPage))
	mux.HandleFunc("POST /groups", s.page(rights.Admin, s.createGroup))
	mux.HandleFunc("POST /groups/{id}/rename", s.page(rights.Admin, s.renameGroup))
	mux.HandleFunc("POST /groups/{id}/delete", s.page(rights.Admin, s.deleteGroup))
	mux.HandleFunc("GET /tags", s.page(rights.Admin, s.tagsPage))
	mux.HandleFunc("POST /tags", s.page(rights.Admin, s.createTag))
	mux.HandleFunc("POST /tags/{id}/edit", s.page(rights.Admin, s.editTag))
	mux.HandleFunc("POST /tags/{id}/delete", s.page(rights.Admin, s.deleteTag))

	// The front page, branches and devices: each handler checks the user's level on the
	// branch concerned. The APIs are what the pages poll: they do not count as use of the
	// session.
	mux.HandleFunc("GET /{$}", s.page(rights.None, s.homePage))
	mux.HandleFunc("GET /b/{id}", s.page(rights.None, s.branchPage))
	mux.HandleFunc("GET /d/{id}", s.page(rights.None, s.devicePage))
	mux.HandleFunc("GET /api/d/{id}", s.api(s.deviceAPI))
	mux.HandleFunc("GET /api/d/{id}/ports", s.api(s.portsAPI))
	mux.HandleFunc("GET /api/tree", s.api(s.treeFilter))
	mux.HandleFunc("GET /api/tree/{id}", s.api(s.treeAPI))
	mux.HandleFunc("GET /api/bookmarks", s.api(s.bookmarksList))
	mux.HandleFunc("GET /api/pinned", s.api(s.pinnedList))
	mux.HandleFunc("POST /api/bookmarks", s.api(s.bookmarksSet))
	mux.HandleFunc("GET /d/{id}/p/{n}", s.page(rights.None, s.portLink))
	mux.HandleFunc("GET /api/d/{id}/p/{n}", s.api(s.windowPortAPI))
	mux.HandleFunc("GET /d/{id}/p/{n}/settings", s.page(rights.None, s.settingsPage))
	mux.HandleFunc("POST /d/{id}/p/{n}/settings", s.page(rights.None, s.saveSettings))
	mux.HandleFunc("POST /d/{id}/p/{n}/disconnect", s.page(rights.None, s.disconnect))
	mux.HandleFunc("POST /d/{id}/p/{n}/findspeed", s.page(rights.None, s.findSpeed))
	mux.HandleFunc("POST /d/{id}/p/{n}/ack", s.page(rights.None, s.ack))
	mux.HandleFunc("GET /ws/d/{id}/p/{n}", s.terminalSocket) // its own checks: Origin, a whole login
	mux.HandleFunc("GET /b/{id}/edit", s.page(rights.None, s.editPage))
	mux.HandleFunc("POST /b/{id}/edit", s.page(rights.None, s.editBranch))
	mux.HandleFunc("POST /b/{id}/new", s.page(rights.None, s.newBranch))
	mux.HandleFunc("POST /b/{id}/delete", s.page(rights.None, s.deleteBranch))
	mux.HandleFunc("GET /devices", s.page(rights.None, s.devicesPage))
	mux.HandleFunc("POST /devices", s.page(rights.None, s.addDevice))
	mux.HandleFunc("POST /d/{id}/rename", s.page(rights.None, s.renameDevice))
	mux.HandleFunc("POST /d/{id}/move", s.page(rights.None, s.moveDevice))
	mux.HandleFunc("POST /d/{id}/newcode", s.page(rights.None, s.newJoinCode))
	mux.HandleFunc("POST /d/{id}/remove", s.page(rights.None, s.removeDevice))
	mux.HandleFunc("GET /d/{id}/tags", s.page(rights.None, s.portTagsPage))
	mux.HandleFunc("POST /d/{id}/tags", s.page(rights.None, s.setPortTags))
	mux.HandleFunc("GET /alerts", s.page(rights.None, s.alertsPage))
	mux.HandleFunc("POST /alerts/ack", s.page(rights.None, s.ackAlerts))
	mux.HandleFunc("GET /api/alerts/summary", s.api(s.alertsSummary))
	mux.HandleFunc("GET /d/{id}/events", s.page(rights.None, s.eventsPage))
	mux.HandleFunc("GET /c", s.page(rights.None, s.constellationsPage))
	mux.HandleFunc("GET /c/new", s.page(rights.None, s.newConstellationPage))
	mux.HandleFunc("POST /c/new", s.page(rights.None, s.createConstellation))
	mux.HandleFunc("GET /c/{id}", s.page(rights.None, s.constellationPage))
	mux.HandleFunc("GET /c/{id}/edit", s.page(rights.None, s.editConstellationPage))
	mux.HandleFunc("POST /c/{id}/edit", s.page(rights.None, s.editConstellation))
	mux.HandleFunc("POST /c/{id}/delete", s.page(rights.None, s.deleteConstellation))

	mux.HandleFunc("/", s.page(rights.None, func(w http.ResponseWriter, r *http.Request, _ string) {
		http.NotFound(w, r)
	}))
	return headers(mux)
}

// headers puts the same protective headers on every response (as the unit's web UI does).
func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; "+
			"frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		// Within this site the Origin of our own forms must be sent (see the unit's
		// headers): "no-referrer" would make browsers send "Origin: null".
		h.Set("Referrer-Policy", "same-origin")
		if len(r.URL.Path) < 8 || r.URL.Path[:8] != "/static/" {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// sameOrigin says whether a request that changes something comes from our own pages: its
// Origin header must name this very host, over TLS.
func sameOrigin(r *http.Request) bool {
	return r.Header.Get("Origin") == "https://"+r.Host
}

func forbidden(w http.ResponseWriter) {
	http.Error(w, "this must be sent from mothership's own pages", http.StatusForbidden)
}

func addrOf(r *http.Request) string {
	a, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return a
}

func render(w http.ResponseWriter, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	templates.ExecuteTemplate(w, name, data)
}

// --- Sessions ---

// session is one browser's login.
type session struct {
	user  string // the user's id
	stamp string // the user's password hash at login: a new password ends the session
	name  string // the user's name at login: a rename ends the session
	code  bool   // the user had TOTP on and gave a code: TOTP turned on or off ends it
	// half is a login whose password was right, waiting for its TOTP code on the second
	// page (/login/code): it reaches nothing else, and ends after halfLimit.
	half        bool
	began, seen time.Time
	// secret is the TOTP secret the TOTP page offers a user without TOTP to set up: this
	// session's own, made at the page's first look and kept only here until enabled with
	// a right code (then in the user's record).
	secret []byte
}

// sessionKey is what a session is kept under: the hash of its id, so that looking one up
// tells nothing about the ids by its timing.
func sessionKey(id string) [32]byte { return sha256.Sum256([]byte(id)) }

// startSession gives this browser a new session (32 random bytes); code says whether the
// user has TOTP on (the login gives a code), half that the code is still to be given.
// began is when the login began, for the session's life (zero: now).
func (s *Server) startSession(w http.ResponseWriter, u store.User, code, half bool, began time.Time) error {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return err
	}
	id := base64.RawURLEncoding.EncodeToString(raw[:])
	se := &session{user: u.ID, stamp: u.Hash, name: u.Name, code: code, half: half}
	now := s.now()
	se.began, se.seen = now, now
	if !began.IsZero() {
		se.began = began
	}
	s.mu.Lock()
	s.sweepSessions(now)
	s.sessions[sessionKey(id)] = se
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode})
	return nil
}

func clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

// endSession ends the session the request carries, if any.
func (s *Server) endSession(r *http.Request) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return
	}
	s.mu.Lock()
	delete(s.sessions, sessionKey(c.Value))
	s.mu.Unlock()
}

// EndUser ends every session of a user (a password set from the command line does).
func (s *Server) EndUser(userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, se := range s.sessions {
		if se.user == userID {
			delete(s.sessions, k)
		}
	}
}

func expired(se *session, now time.Time) bool {
	return now.Sub(se.seen) > idleLimit || now.Sub(se.began) > lifeLimit ||
		se.half && now.Sub(se.began) > halfLimit
}

func (s *Server) sweepSessions(now time.Time) {
	for k, se := range s.sessions {
		if expired(se, now) {
			delete(s.sessions, k)
		}
	}
}

// current returns the request's session if it still holds, and counts the request as use
// of it. It holds while it is neither idle nor too old, its user is still there with the
// password and the name it logged in with (a login under way while the user is renamed
// gets a session that ends at its first use), and that user's TOTP is as it was at login:
// on for a session that gave a code, off for one that did not.
// A login waiting for its TOTP code is not one here.
func (s *Server) current(r *http.Request) (session, bool) {
	se, ok := s.lookup(r, true)
	return se, ok && !se.half
}

// halfDone returns the request's session if it is a login waiting for its TOTP code.
func (s *Server) halfDone(r *http.Request) (session, bool) {
	se, ok := s.lookup(r, true)
	return se, ok && se.half
}

// lookup is current; with use false the request does not count as use of the session (its
// idle time goes on).
func (s *Server) lookup(r *http.Request, use bool) (session, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return session{}, false
	}
	return s.lookupID(c.Value, use)
}

// lookupID is lookup for a session's id (the cookie's value): an open terminal looks at
// its login again with it.
func (s *Server) lookupID(id string, use bool) (session, bool) {
	k := sessionKey(id)
	now := s.now()
	s.mu.Lock()
	se, ok := s.sessions[k]
	if ok && expired(se, now) {
		delete(s.sessions, k)
		ok = false
	}
	var cp session
	if ok {
		if use {
			se.seen = now
		}
		cp = *se
	}
	s.mu.Unlock()
	if !ok {
		return session{}, false
	}
	var u store.User
	s.DB.View(func(v *store.View) { u, ok = v.User(cp.user) })
	if !ok || u.Hash != cp.stamp || u.Name != cp.name || u.TOTPEnabled != cp.code {
		s.mu.Lock()
		delete(s.sessions, k)
		s.mu.Unlock()
		return session{}, false
	}
	return cp, true
}

// page wraps a handler for people. A request that changes something (anything but GET or
// HEAD) must come from our own pages (403 otherwise). Without a login GET is sent to the
// login page (one waiting for its TOTP code to the second page) and anything else refused
// (401). level is the least level on Root the user
// needs (403 otherwise); rights.None lets every logged-in user in, for pages that
// check a branch's level themselves. The handler is given the user's id.
func (s *Server) page(level rights.Level, h func(w http.ResponseWriter, r *http.Request, userID string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		reading := r.Method == http.MethodGet || r.Method == http.MethodHead
		if !reading && !sameOrigin(r) {
			forbidden(w)
			return
		}
		se, ok := s.current(r)
		switch {
		case !ok && reading:
			to := "/login"
			if _, half := s.halfDone(r); half {
				to = "/login/code" // a login waiting for its code goes back to it
			}
			http.Redirect(w, r, to, http.StatusSeeOther)
			return
		case !ok:
			http.Error(w, "not logged in", http.StatusUnauthorized)
			return
		}
		if level > rights.None && s.rootLevel(se.user) < level {
			http.Error(w, "this needs "+level.String()+" rights on Root", http.StatusForbidden)
			return
		}
		h(w, r, se.user)
	}
}

// api wraps a handler of what a page polls (GET only, by the routes). It needs a login
// (401 without). The request does not count as use
// of the session, so that a page left open does not keep its session alive for ever: only
// what a person does (pages, forms) does.
func (s *Server) api(h func(w http.ResponseWriter, r *http.Request, userID string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		se, ok := s.lookup(r, false)
		switch {
		case !ok || se.half:
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "not logged in"})
		default:
			h(w, r, se.user)
		}
	}
}

// writeJSON answers with v as JSON (with <, > and & escaped, as encoding/json does).
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// viewer is the person a page is drawn for, as the header shows them: {{.Me}} prints the
// name, RootAdmin (one of Root's admins, mothership's administrators) shows the Tags
// link, and Alerts is the number of open alerts the person may see.
type viewer struct {
	ID        string // the user's id: kept with the terminal windows and the notification's choice, so that they stay with the person
	Name      string
	RootAdmin bool
	Alerts    int
}

func (v viewer) String() string { return v.Name }

func (s *Server) viewerOf(id string) viewer {
	out := viewer{ID: id, Name: id}
	s.DB.View(func(v *store.View) {
		if u, ok := v.User(id); ok {
			out.Name = u.Name
		}
		out.RootAdmin = rights.LevelOn(v, id, v.Meta().RootID) == rights.Admin
	})
	out.Alerts = s.alertsCount(id)
	return out
}

// rootLevel is the user's level on Root.
func (s *Server) rootLevel(userID string) rights.Level {
	var l rights.Level
	s.DB.View(func(v *store.View) { l = rights.LevelOn(v, userID, v.Meta().RootID) })
	return l
}

// --- Lockouts ---

const (
	failWindow = 15 * time.Minute // failures count for this long
	lockFor    = 60 * time.Second // a lockout lasts this long
	userLimit  = 3                // failures per user name within failWindow
	addrLimit  = 20               // failures per address within failWindow
	sweepEvery = 30 * time.Second // the limiter's maps are swept (when large) at most this often
)

// ClearLockout forgets a user name's failures and lockout (a password reset does, in the
// web UI and through the command line).
func (s *Server) ClearLockout(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.limits.fails, "u:"+name)
	delete(s.limits.until, "u:"+name)
}

// MoveLockout gives a renamed user's failures and lockout to the new name (the web UI's
// rename and the command line's do): the count follows the person, and the old name,
// nobody's now, starts afresh. What the new name had (attempts at a name nobody had) is
// dropped. Attempts under way stay counted under the name they were made with.
func (s *Server) MoveLockout(old, name string) {
	if old == name {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l := &s.limits
	from, to := "u:"+old, "u:"+name
	delete(l.fails, to)
	delete(l.until, to)
	if f, ok := l.fails[from]; ok {
		l.fails[to] = f
		delete(l.fails, from)
	}
	if t, ok := l.until[from]; ok {
		l.until[to] = t
		delete(l.until, from)
	}
}

// limiter counts failed logins per user name ("u:" keys) and per source ("a:" keys, by
// srckey: an IPv4 address or an IPv6 /64).
type limiter struct {
	fails    map[string][]time.Time // failures within failWindow
	inflight map[string]int         // attempts being checked
	until    map[string]time.Time   // locked out until
	swept    time.Time              // when the last sweep ran
	sweeps   int                    // how many sweeps have run
}

func newLimiter() limiter {
	return limiter{fails: map[string][]time.Time{}, inflight: map[string]int{}, until: map[string]time.Time{}}
}

func limitOf(key string) int {
	if key[0] == 'u' {
		return userLimit
	}
	return addrLimit
}

// recent drops a key's failures older than the window and returns the rest.
func (l *limiter) recent(key string, now time.Time) []time.Time {
	f := l.fails[key]
	i := 0
	for i < len(f) && now.Sub(f[i]) >= failWindow {
		i++
	}
	f = f[i:]
	if len(f) == 0 {
		delete(l.fails, key)
		return nil
	}
	l.fails[key] = f
	return f
}

func (l *limiter) sweep(now time.Time) {
	l.swept = now
	l.sweeps++
	for k := range l.fails {
		l.recent(k, now)
	}
	for k, t := range l.until {
		if !now.Before(t) {
			delete(l.until, k)
		}
	}
}

// outcome is how a login attempt ended.
type outcome int

const (
	failed  outcome = iota // counted against the user name and the address
	passed                 // the user is in: the user name's count starts again
	partway                // a right password with the TOTP code still to come: neither
)

// attempt starts a login attempt for a user name and an address. It is refused while
// either is locked out, or while the failures and the attempts under way for either have
// reached its limit (so that attempts made at once cannot pass it). Otherwise the attempt
// is counted as under way until done is called with its outcome.
func (s *Server) attempt(name, addr string) (done func(o outcome), allowed bool) {
	keys := []string{"a:" + srckey.Of(addr)}
	if validUserName(name) { // nobody else can be a user: no need to count it
		keys = append(keys, "u:"+name)
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	l := &s.limits
	if (len(l.fails) > 10000 || len(l.until) > 10000) && now.Sub(l.swept) >= sweepEvery {
		l.sweep(now)
	}
	for _, k := range keys {
		if t, ok := l.until[k]; ok {
			if now.Before(t) {
				return nil, false
			}
			delete(l.until, k)
		}
		if len(l.recent(k, now))+l.inflight[k] >= limitOf(k) {
			return nil, false
		}
	}
	for _, k := range keys {
		l.inflight[k]++
	}
	return func(o outcome) {
		now := s.now()
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, k := range keys {
			if l.inflight[k]--; l.inflight[k] <= 0 {
				delete(l.inflight, k)
			}
			switch {
			case o == passed && k[0] == 'u':
				delete(l.fails, k) // the user is in; the address keeps its count
			case o == failed:
				f := append(l.recent(k, now), now)
				if len(f) >= limitOf(k) {
					l.until[k] = now.Add(lockFor)
					delete(l.fails, k)
				} else {
					l.fails[k] = f
				}
			}
		}
	}, true
}
