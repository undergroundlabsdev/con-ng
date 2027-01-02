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
	"context"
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
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/answers"
	"con-ng/console/internal/assets"
	"con-ng/console/internal/connlimit"
	"con-ng/console/internal/guard"
	"con-ng/console/internal/heldbody"
	"con-ng/console/internal/mship/images"
	"con-ng/console/internal/mship/linkstats"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/srckey"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/updates"
	"con-ng/console/internal/webterm"
	"con-ng/console/internal/webterm/screen"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// The gzip copies beside the static files (assets.Stale; TestStaticGzipCopies).
//go:generate go run ../../../tools/gzassets static

// static is the pages' files: static/ under /static/, the terminal's (webterm) under
// /static/term/. A page names each as {{static "/static/app.css"}}: with its version.
var static = assets.New(assets.Mount{Prefix: "/static/", FS: mustSub(staticFS, "static")},
	assets.Mount{Prefix: webterm.Prefix, FS: webterm.Files()})

func mustSub(fsys fs.FS, dir string) fs.FS {
	sub, err := fs.Sub(fsys, dir)
	if err != nil {
		panic(err) // the folder is embedded above
	}
	return sub
}

var templates = template.Must(template.New("").
	Funcs(template.FuncMap{"has": has, "stamp": stamp, "clock": secondStamp, "dur": duration, "temp": temperature,
		"family": familyName, "bank": bankText,
		"static": func(p string) string { return static.URL(p) }}).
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
	// Images and Updates bring con-ng versions to the units (nil: neither page is there).
	Images  *images.Store
	Updates *updates.Runner

	// LoggedIn, if set, is told the context of each request that comes with a whole login,
	// and of a login (the listener keeps such a request's connection: connlimit).
	LoggedIn func(ctx context.Context)
	// WasLoggedIn, if set, says whether LoggedIn was told of a request's connection before
	// (connlimit.Kept): the pages' files are asked for without the proof of the login.
	WasLoggedIn func(ctx context.Context) bool
	guard       guard.Guard // of the login's cookie (guard.go)
	// Checking, if set, is told the context of a login whose password (or code) is about to be
	// checked, and with what it returns that this is over (connlimit.Hold).
	Checking func(ctx context.Context) (done func())

	answers       answers.Sender
	bodies, forms heldbody.Pool // the forms being taken in: of those logged in, of logins
	// lastMoment, if set, is called just before a request's last look at its rights (the
	// tests').
	lastMoment func()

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

	usbMu    sync.Mutex
	usbSeen  map[string]usbList           // by device: its USB consoles as it answered last (usb.go)
	usbNames map[string]map[string]string // by device and id: their names, for alerts

	termsMu sync.Mutex          // terms
	terms   map[termKey]*bridge // the open terminals: one per person per port

	heldMu sync.Mutex         // held
	held   map[uint64]heldAck // alerts being acknowledged on their unit (alerts.go)

	restartMu sync.Mutex
	restarts  map[string]restarting // units that took on a restart, by id (restart.go)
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
	s.guard.Cookie, s.guard.Store, s.guard.Title, s.guard.Now = cookieName, "mothership.key", "mothership", s.now
	s.limits = newLimiter()
	s.bodies.Total, s.bodies.Share = bodiesAll, bodiesOne
	s.forms.Total, s.forms.Share, s.forms.Yields = formsAll, formsOne, true
	s.loadLast()
}

// Handler returns the whole web UI.
func (s *Server) Handler() http.Handler {
	s.once.Do(s.setup)
	mux := http.NewServeMux()
	mux.Handle("GET /static/", static) // its own files and the terminal's, as the unit's
	mux.Handle("GET "+screen.Prefix, screen.Files())

	mux.HandleFunc("POST /api/ticket", s.ticket)
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("GET /login/code", s.codePage)
	mux.HandleFunc("POST /login/code", s.loginCode)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /totp", s.totpPage)
	mux.HandleFunc("POST /totp", s.changing(route{limit: loginBody, home: true}, s.enableTOTP))
	mux.HandleFunc("POST /totp/off", s.changing(route{limit: loginBody, home: true}, s.disableTOTP))
	mux.HandleFunc("GET /keys", s.loggedIn(s.keysPage))
	mux.HandleFunc("POST /keys", s.changing(route{}, s.changeKeys))
	mux.HandleFunc("GET /password", s.loggedIn(s.passwordPage))
	mux.HandleFunc("POST /password", s.changing(route{limit: loginBody, must: true}, s.changePassword))

	admin := rootNeed(rights.Admin)
	mux.HandleFunc("GET /users", s.page(rights.Admin, s.usersPage))
	mux.HandleFunc("POST /users", s.change(route{limit: listBody, need: admin}, s.createUser))
	mux.HandleFunc("POST /users/{id}/rename", s.change(route{need: admin}, s.renameUser))
	mux.HandleFunc("POST /users/{id}/password", s.change(route{need: admin}, s.resetPassword))
	mux.HandleFunc("POST /users/{id}/keys", s.change(route{need: admin}, s.setKeys))
	mux.HandleFunc("POST /users/{id}/totp-reset", s.change(route{need: admin}, s.resetTOTP))
	mux.HandleFunc("POST /users/{id}/delete", s.change(route{need: admin}, s.deleteUser))
	mux.HandleFunc("POST /users/{id}/groups", s.change(route{limit: listBody, need: admin}, s.setGroups))
	mux.HandleFunc("POST /users/units/accept", s.change(route{limit: listBody, need: admin}, s.acceptKeys))
	mux.HandleFunc("POST /users/units/send", s.change(route{limit: listBody, need: admin}, s.sendAnyway))
	mux.HandleFunc("GET /groups", s.page(rights.Admin, s.groupsPage))
	mux.HandleFunc("POST /groups", s.change(route{need: admin}, s.createGroup))
	mux.HandleFunc("POST /groups/{id}/rename", s.change(route{need: admin}, s.renameGroup))
	mux.HandleFunc("POST /groups/{id}/delete", s.change(route{need: admin}, s.deleteGroup))
	mux.HandleFunc("GET /notice", s.page(rights.Admin, s.noticePage))
	mux.HandleFunc("POST /notice", s.change(route{need: admin}, s.saveNotice))
	mux.HandleFunc("GET /tags", s.page(rights.Admin, s.tagsPage))
	mux.HandleFunc("POST /tags", s.change(route{need: admin}, s.createTag))
	mux.HandleFunc("POST /tags/{id}/edit", s.change(route{need: admin}, s.editTag))
	mux.HandleFunc("POST /tags/{id}/delete", s.change(route{need: admin}, s.deleteTag))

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
	mux.HandleFunc("POST /api/bookmarks", s.change(route{limit: markBody, api: true}, s.bookmarksSet))
	mux.HandleFunc("GET /d/{id}/p/{n}", s.page(rights.None, s.portLink))
	mux.HandleFunc("GET /api/d/{id}/p/{n}", s.api(s.windowPortAPI))
	mux.HandleFunc("GET /d/{id}/p/{n}/settings", s.page(rights.None, s.settingsPage))
	mux.HandleFunc("POST /d/{id}/p/{n}/settings", s.change(route{need: s.portNeed}, s.saveSettings))
	mux.HandleFunc("POST /d/{id}/p/{n}/disconnect", s.change(route{need: s.portNeed}, s.disconnect))
	mux.HandleFunc("POST /d/{id}/p/{n}/findspeed", s.change(route{need: s.portNeed}, s.findSpeed))
	mux.HandleFunc("POST /d/{id}/p/{n}/ack", s.change(route{need: s.portNeed}, s.ack))
	mux.HandleFunc("GET /ws/d/{id}/p/{n}", s.terminalSocket) // its own checks: Origin, a whole login
	mux.HandleFunc("GET /b/{id}/edit", s.page(rights.None, s.editPage))
	mux.HandleFunc("POST /b/{id}/edit", s.change(route{limit: listBody, need: branchNeed("")}, s.editBranch))
	mux.HandleFunc("POST /b/{id}/new", s.change(route{need: branchNeed("")}, s.newBranch))
	mux.HandleFunc("POST /b/{id}/delete", s.change(route{need: branchNeed("")}, s.deleteBranch))
	mux.HandleFunc("GET /devices", s.page(rights.None, s.devicesPage))
	mux.HandleFunc("POST /devices", s.change(route{}, s.addDevice))
	mux.HandleFunc("POST /d/{id}/rename", s.change(route{need: deviceNeed}, s.renameDevice))
	mux.HandleFunc("POST /d/{id}/move", s.change(route{need: deviceSeen}, s.moveDevice))
	mux.HandleFunc("POST /d/{id}/newcode", s.change(route{need: deviceNeed}, s.newJoinCode))
	mux.HandleFunc("GET /d/{id}/restart", s.page(rights.None, s.restartPage))
	mux.HandleFunc("POST /d/{id}/restart", s.change(route{need: deviceNeed}, s.restartDevice))
	mux.HandleFunc("POST /d/{id}/remove", s.change(route{need: deviceNeed}, s.removeDevice))
	mux.HandleFunc("GET /d/{id}/tags", s.page(rights.None, s.portTagsPage))
	mux.HandleFunc("POST /d/{id}/tags", s.change(route{limit: listBody, need: deviceNeed}, s.setPortTags))
	mux.HandleFunc("GET /images", s.page(rights.Admin, s.imagesPage))
	mux.HandleFunc("POST /images", s.change(route{need: admin, api: true}, s.beginImage))
	mux.HandleFunc("POST /images/{id}/{kind}", s.uploadImage) // its own checks: Origin, a whole login, Root's admins
	mux.HandleFunc("POST /images/{id}/remove", s.change(route{need: admin}, s.removeImage))
	mux.HandleFunc("GET /updates", s.page(rights.None, s.updatesPage))
	mux.HandleFunc("GET /updates/new", s.page(rights.None, s.newUpdatePage))
	mux.HandleFunc("POST /updates", s.change(route{limit: listBody, need: anyBranchNeed}, s.startUpdate))
	mux.HandleFunc("GET /updates/{id}", s.page(rights.None, s.updatePage))
	mux.HandleFunc("GET /api/updates/{id}", s.api(s.updateAPI))
	mux.HandleFunc("POST /updates/{id}/resume", s.change(route{need: anyBranchNeed}, s.resumeUpdate))
	mux.HandleFunc("POST /updates/{id}/window", s.change(route{need: anyBranchNeed}, s.moveWindow))
	mux.HandleFunc("POST /updates/{id}/end", s.change(route{need: anyBranchNeed}, s.endUpdate))
	mux.HandleFunc("GET /alerts", s.page(rights.None, s.alertsPage))
	mux.HandleFunc("POST /alerts/ack", s.change(route{limit: listBody}, s.ackAlerts))
	mux.HandleFunc("GET /api/alerts/summary", s.api(s.alertsSummary))
	mux.HandleFunc("GET /d/{id}/events", s.page(rights.None, s.eventsPage))
	mux.HandleFunc("GET /c", s.page(rights.None, s.constellationsPage))
	mux.HandleFunc("GET /c/new", s.page(rights.None, s.newConstellationPage))
	mux.HandleFunc("POST /c/new", s.change(route{limit: listBody, need: anyBranchNeed}, s.createConstellation))
	mux.HandleFunc("GET /c/{id}", s.page(rights.None, s.constellationPage))
	mux.HandleFunc("GET /c/{id}/edit", s.page(rights.None, s.editConstellationPage))
	mux.HandleFunc("POST /c/{id}/edit", s.change(route{limit: listBody, need: constNeed}, s.editConstellation))
	mux.HandleFunc("POST /c/{id}/delete", s.change(route{need: constNeed}, s.deleteConstellation))

	mux.HandleFunc("/", s.page(rights.None, func(w http.ResponseWriter, r *http.Request, _ string) {
		http.NotFound(w, r)
	}))
	s.answers = answers.Sender{Direct: direct, Known: s.known, Cut: connlimit.Cut,
		Strangers: answers.Pool{Total: strangersAll, Share: strangersOne},
		People:    answers.Pool{Total: peopleAll, Share: peopleOne}}
	// The headers inside: an answer refused for want of room is empty and goes without them. Outside
	// they cost 6 MiB more in a flood (the unit's TestFlood, pages and files).
	return s.guard.Wrap(s.answers.Handler(headers(mux)))
}

// The answers that wait for their browsers: what all of them may take, and those of one
// source (srckey): a whole office may come from one.
const (
	strangersAll = 8 << 20
	strangersOne = 1 << 20
	peopleAll    = 12 << 20
	peopleOne    = 4 << 20
)

// known says whether a request is that of someone wholly logged in. It does not count as use
// of the login. The cookie alone is not enough, unless the proof came on the same connection
// before.
func (s *Server) known(r *http.Request) bool {
	if !guard.Proved(r) && (s.WasLoggedIn == nil || !s.WasLoggedIn(r.Context())) {
		return false
	}
	c, err := r.Cookie(cookieName)
	if err != nil {
		return false
	}
	se, ok := s.lookupID(c.Value, false)
	if !ok || se.half {
		return false
	}
	s.keep(r) // one that asks for files only too
	return true
}

// direct says which requests are answered while their handler runs (answers.Sender): the
// terminals and the files of the pages.
func direct(r *http.Request) (piece int) {
	switch {
	case strings.HasPrefix(r.URL.Path, "/ws/"):
		return -1
	case strings.HasPrefix(r.URL.Path, "/static/"):
		return assets.Piece
	}
	return 0
}

// headers puts the same protective headers on every response (as the unit's web UI does; the
// screens' locked frame has its own, package screen).
func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; "+
			"frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		// Within this site the Origin of our own forms must be sent (see the unit's
		// headers): "no-referrer" would make browsers send "Origin: null".
		h.Set("Referrer-Policy", "same-origin")
		guard.Headers(h)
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
	answers.Make(w, func() { templates.ExecuteTemplate(w, name, data) })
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
	lone        bool // its cookie came without its key, which was told (Server.lone)
	began, seen time.Time
	// secret is the TOTP secret the TOTP page offers a user without TOTP to set up: this
	// session's own, made at the page's first look and kept only here until enabled with
	// a right code (then in the user's record).
	secret []byte
	// must is the user's MustChange, as the database has it at each look (not kept).
	must bool
}

// sessionKey is what a session is kept under: the hash of its id, so that looking one up
// tells nothing about the ids by its timing.
func sessionKey(id string) [32]byte { return sha256.Sum256([]byte(id)) }

// startSession gives this browser a new session (32 random bytes) and returns its id; code says whether the
// user has TOTP on (the login gives a code), half that the code is still to be given.
// began is when the login began, for the session's life (zero: now).
func (s *Server) startSession(w http.ResponseWriter, u store.User, code, half bool, began time.Time) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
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
	return id, nil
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
// idle time goes on). Every request's session is found here: the cookie is a session's, and the
// request has the proof that the session is this browser's own (package guard).
func (s *Server) lookup(r *http.Request, use bool) (session, bool) {
	if !guard.Proved(r) {
		return session{}, false
	}
	c, err := r.Cookie(cookieName)
	if err != nil {
		return session{}, false
	}
	se, ok := s.lookupID(c.Value, use)
	if ok && !se.half {
		s.keep(r)
	}
	return se, ok
}

// keep tells the listener that r is that of someone logged in.
func (s *Server) keep(r *http.Request) {
	if s.LoggedIn != nil {
		s.LoggedIn(r.Context())
	}
}

// checking tells the listener that r's login is being checked, until done.
func (s *Server) checking(r *http.Request) (done func()) {
	if s.Checking == nil {
		return func() {}
	}
	return s.Checking(r.Context())
}

// lookupID is lookup for a session's id (the cookie's value): an open terminal looks at
// its login again with it.
func (s *Server) lookupID(id string, use bool) (se session, ok bool) {
	s.DB.View(func(v *store.View) { se, ok = s.lookIn(v, id, use) })
	return se, ok
}

// lookIn is lookupID on a View (or an Update's): s.mu is taken with the database held,
// never the other way round.
func (s *Server) lookIn(v *store.View, id string, use bool) (session, bool) {
	k := sessionKey(id)
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	se, ok := s.sessions[k]
	if !ok {
		return session{}, false
	}
	u, there := v.User(se.user)
	if expired(se, now) || !there || u.Hash != se.stamp || u.Name != se.name || u.TOTPEnabled != se.code {
		delete(s.sessions, k)
		return session{}, false
	}
	if use {
		se.seen = now
	}
	cp := *se
	cp.must = u.MustChange
	return cp, true
}

// msgMust is what a user who must change the password is told by everything but the
// password page and logout.
const msgMust = "change your password first"

// loggedIn wraps a page's handler (GET and HEAD) that a user who must change the password
// may use (the password page). Without a login, or its proof, the answer is the loader page
// (toLogin). The handler is given the session. What
// changes something goes through changing (rights.go), and anything else is refused.
func (s *Server) loggedIn(h func(w http.ResponseWriter, r *http.Request, se session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		reading := r.Method == http.MethodGet || r.Method == http.MethodHead
		if !reading && !sameOrigin(r) {
			s.lone(r)
			forbidden(w)
			return
		}
		se, ok := s.current(r)
		switch {
		case !ok && reading:
			s.toLogin(w, r)
			return
		case !ok:
			http.Error(w, "not logged in", http.StatusUnauthorized)
			return
		}
		h(w, r, se)
	}
}

// mustRefuse answers the request of a user who must change the password: GET and HEAD are
// sent to the password page, anything else is refused (403). It says whether it did.
func mustRefuse(w http.ResponseWriter, r *http.Request, se session) bool {
	if !se.must {
		return false
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		http.Redirect(w, r, "/password", http.StatusSeeOther)
	} else {
		http.Error(w, msgMust, http.StatusForbidden)
	}
	return true
}

// page wraps a handler for people as loggedIn does; a user who must change the password
// is sent to the password page (GET and HEAD) or refused (403). level is the least level
// on Root the user needs (403 otherwise); rights.None lets every logged-in user in, for
// pages that check a branch's level themselves. The handler is given the user's id.
func (s *Server) page(level rights.Level, h func(w http.ResponseWriter, r *http.Request, userID string)) http.HandlerFunc {
	return s.loggedIn(func(w http.ResponseWriter, r *http.Request, se session) {
		if mustRefuse(w, r, se) {
			return
		}
		if level > rights.None && s.rootLevel(se.user) < level {
			http.Error(w, "this needs "+level.String()+" rights on Root", http.StatusForbidden)
			return
		}
		h(w, r, se.user)
	})
}

// api wraps a handler of what a page polls (GET only, by the routes). It needs a login
// (401 without) of a user who need not change the password (403). The request does not
// count as use of the session, so that a page left open does not keep its session alive
// for ever: only what a person does (pages, forms) does.
func (s *Server) api(h func(w http.ResponseWriter, r *http.Request, userID string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		se, ok := s.lookup(r, false)
		switch {
		case !ok || se.half:
			s.lone(r)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "not logged in"})
		case se.must:
			writeJSON(w, http.StatusForbidden, map[string]string{"error": msgMust})
		default:
			h(w, r, se.user)
		}
	}
}

// writeJSON answers with v as JSON (with <, > and & escaped, as encoding/json does).
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	answers.Make(w, func() { _ = json.NewEncoder(w).Encode(v) })
}

// viewer is the person a page is drawn for, as the header shows them: {{.Me}} prints the
// name, RootAdmin (one of Root's admins, mothership's administrators) shows the Tags
// link, and Alerts is the number of open alerts the person may see.
type viewer struct {
	ID        string // the user's id: kept with the terminal windows and the notification's choice, so that they stay with the person
	Name      string
	RootAdmin bool
	Admin     bool // of some branch, and there are updates: the link Updates
	Alerts    int
	Waiting   int // for one of Root's admins: the units that wait before they get their users
}

func (v viewer) String() string { return v.Name }

func (s *Server) viewerOf(id string) viewer {
	out := viewer{ID: id, Name: id}
	s.DB.View(func(v *store.View) {
		if u, ok := v.User(id); ok {
			out.Name = u.Name
		}
		out.RootAdmin = rights.LevelOn(v, id, v.Meta().RootID) == rights.Admin
		out.Admin = s.Updates != nil && anyBranchNeed(v, nil, id) == nil
	})
	out.Alerts = s.alertsCount(id)
	if out.RootAdmin {
		out.Waiting = len(s.Reg.UsersWait())
	}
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
