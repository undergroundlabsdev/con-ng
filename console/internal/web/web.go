// SPDX-License-Identifier: GPL-2.0-only

// Package web is the console service's web UI: a login, the list of ports, and a terminal
// on a port.
package web

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/cryptocfg"
	"con-ng/console/internal/devices"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/notice"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portops"
	"con-ng/console/internal/webterm"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

var templates = template.Must(template.ParseFS(templateFS, "templates/*.html"))

// The session cookie. The "__Host-" prefix makes browsers accept it only over TLS, only
// for this exact host, and only with Path=/.
const cookieName = "__Host-con-ng"

// Server holds what the pages work on.
type Server struct {
	Hubs     []*hub.Hub
	Ports    *portcfg.Manager // the ports' names and settings, one per hub
	Host     string           // the unit's host name, for the page's header
	Users    *auth.Store
	Sessions *auth.Sessions
	Limiter  *auth.Limiter
	// NetDir holds the network settings, the login notice and, while the unit is enrolled,
	// con-uplink's mothership.json (the service's state directory); NetTrial is the file root keeps a change on trial in ("ID DEADLINE").
	NetDir, NetTrial string
	NetGood          string // root's copy of the confirmed network settings (none: the defaults)
	// Audit is the record of who did what (nil: none); AuditPath is its file, for reading.
	Audit     *audit.Audit
	AuditPath string
	// Restart makes the service start again (after a settings restore); nil: nothing.
	Restart func()
	// SysRoot is where the status line reads the system's files ("": /); LogDir the port
	// logs' storage (the log card), "" when there is none.
	SysRoot, LogDir string
	// Checker decides logins with the outside password check (TACACS+ or RADIUS); nil:
	// the unit's own passwords only.
	Checker *aaa.Checker
	// Crypto is the unit's choice of cryptography (the Crypto panel).
	Crypto *cryptocfg.Live
	// SpeedWait is how long Find speed listens at each speed (0: a second).
	SpeedWait time.Duration
	// UplinkStatus is the status file con-uplink writes ("": /run/con-ng/console/uplink.json).
	UplinkStatus string
	// Uplink is con-uplink, run for a join, a leave and the "over the Internet" setting
	// ("": /usr/bin/con-uplink); uplinkMu lets one of those run at a time.
	Uplink   string
	uplinkMu sync.Mutex
	// UplinkSocket is con-uplink's socket, through which a port's tags are set on the
	// primary ("": /run/con-ng/console/uplink.sock); tagAskMu lets one such request go at
	// a time; tagCache keeps the tags last read.
	UplinkSocket string
	tagAskMu     sync.Mutex
	tagCache     tagCache
	// Recheck is how often an open terminal checks that its login still holds (the user
	// still there, the password not changed since); 0 means 10 seconds.
	Recheck time.Duration
}

// Handler returns the whole web UI.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET "+webterm.Prefix, webterm.Handler())
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /password", s.loggedIn(s.passwordPage))
	mux.HandleFunc("POST /password", s.loggedIn(s.changePassword))
	mux.HandleFunc("GET /{$}", s.page(s.ports))
	mux.HandleFunc("GET /port/{n}", s.page(s.terminal))
	mux.HandleFunc("GET /api/ports", s.api(s.portsJSON))
	mux.HandleFunc("PUT /api/ports/{n}", s.api(s.putPort))
	mux.HandleFunc("GET /api/me", s.api(s.me))
	mux.HandleFunc("POST /api/ports/{n}/sessions/{id}/disconnect", s.api(s.manage(s.disconnect)))
	mux.HandleFunc("POST /api/ports/{n}/findspeed", s.api(s.manage(s.findSpeed)))
	mux.HandleFunc("POST /api/ports/{n}/alerts/ack", s.api(s.manage(s.ackAlerts)))
	mux.HandleFunc("POST /api/ports/{n}/tags", s.api(s.ifEnrolled(s.manage(s.setPortTags))))
	mux.HandleFunc("GET /api/tags", s.api(s.getTags))
	mux.HandleFunc("GET /api/devices", s.api(func(w http.ResponseWriter, r *http.Request, _ string) {
		writeJSON(w, http.StatusOK, devices.Types)
	}))
	mux.HandleFunc("GET /api/ports/{n}/logs", s.api(s.logDays))
	mux.HandleFunc("GET /api/ports/{n}/logs/{day}", s.api(s.logDay))
	mux.HandleFunc("GET /api/network", s.api(s.admin(s.getNetwork)))
	mux.HandleFunc("PUT /api/network", s.api(s.admin(s.putNetwork)))
	mux.HandleFunc("POST /api/network/confirm", s.api(s.admin(s.confirmNetwork)))
	mux.HandleFunc("GET /api/mothership", s.api(s.admin(s.getMothership)))
	mux.HandleFunc("POST /api/mothership/join", s.api(s.admin(s.joinMothership)))
	mux.HandleFunc("POST /api/mothership/leave", s.api(s.admin(s.leaveMothership)))
	mux.HandleFunc("POST /api/mothership/internet", s.api(s.admin(s.mothershipInternet)))
	mux.HandleFunc("GET /api/mothership/policy", s.api(s.admin(s.getMothershipPolicy)))
	mux.HandleFunc("PUT /api/mothership/policy", s.api(s.admin(s.putMothershipPolicy)))
	mux.HandleFunc("GET /api/audit", s.api(s.admin(s.readAudit)))
	mux.HandleFunc("GET /api/status", s.api(s.status))
	mux.HandleFunc("GET /api/settings/backup", s.api(s.admin(s.backupSettings)))
	mux.HandleFunc("POST /api/settings/restore", s.api(s.admin(s.restoreSettings)))
	mux.HandleFunc("GET /api/notice", s.api(s.admin(s.getNotice)))
	mux.HandleFunc("PUT /api/notice", s.api(s.admin(s.putNotice)))
	mux.HandleFunc("GET /api/aaa", s.api(s.admin(s.getAAA)))
	mux.HandleFunc("PUT /api/aaa", s.api(s.admin(s.putAAA)))
	mux.HandleFunc("POST /api/aaa/test", s.api(s.admin(s.testAAA)))
	mux.HandleFunc("POST /api/aaa/request", s.api(s.admin(s.aaaRequest)))
	mux.HandleFunc("PUT /api/aaa/cert", s.api(s.admin(s.aaaCert)))
	mux.HandleFunc("PUT /api/aaa/ca", s.api(s.admin(s.aaaCA)))
	mux.HandleFunc("GET /api/crypto", s.api(s.admin(s.getCrypto)))
	mux.HandleFunc("PUT /api/crypto", s.api(s.admin(s.putCrypto)))
	mux.HandleFunc("GET /api/ssh", s.api(s.admin(s.getSSH)))
	mux.HandleFunc("PUT /api/ssh", s.api(s.admin(s.putSSH)))
	mux.HandleFunc("GET /api/users", s.api(s.admin(s.listUsers)))
	mux.HandleFunc("POST /api/users", s.api(s.admin(s.createUser)))
	mux.HandleFunc("PUT /api/users/{name}", s.api(s.admin(s.changeUser)))
	mux.HandleFunc("DELETE /api/users/{name}", s.api(s.admin(s.deleteUser)))
	mux.HandleFunc("GET /ws/port/{n}", s.api(s.socket))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.user(r); !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		http.NotFound(w, r)
	})
	return headers(mux)
}

// headers puts the same protective headers on every response.
func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// Everything comes from this box. The terminal component writes its own style
		// rules into the page, which is the one thing "inline" is allowed for.
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; "+
			"frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		// Nothing about where a request came from goes to another site. Within this
		// site it must: under "no-referrer" a browser sends "Origin: null" with its own
		// forms, and the check that a form comes from our pages would refuse them all
		// (found with a real browser, 2026-12-03).
		h.Set("Referrer-Policy", "same-origin")
		if len(r.URL.Path) < 8 || r.URL.Path[:8] != "/static/" {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// user returns the logged-in user of a request.
func (s *Server) user(r *http.Request) (string, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return "", false
	}
	return s.valid(c.Value)
}

// valid returns the user of a session, if the session still holds: the user is still
// there with the password that was used to log in. A password changed since (here, or by
// the root command), or a user removed and perhaps made again under the same name, ends
// the session.
func (s *Server) valid(token string) (string, bool) {
	name, stamp, ok := s.Sessions.Get(token)
	if !ok {
		return "", false
	}
	if u, ok := s.Users.Lookup(name); !ok || u.Hash != stamp {
		s.Sessions.End(token)
		return "", false
	}
	return name, true
}

// startSession logs a user in on this browser.
func (s *Server) startSession(w http.ResponseWriter, u auth.User) error {
	tok, err := s.Sessions.New(u.Name, u.Hash)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode})
	return nil
}

// mustChange says whether a user still has the default password.
func (s *Server) mustChange(name string) bool {
	u, _ := s.Users.Lookup(name)
	return u.MustChange
}

// loggedIn wraps a handler for people that a user who must change the password may use:
// without a login they are sent to the login page.
func (s *Server) loggedIn(h func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name, ok := s.user(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		h(w, r, name)
	}
}

// page wraps a handler for people: without a login they are sent to the login page, and
// with the default password to the page that changes it.
func (s *Server) page(h func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return s.loggedIn(func(w http.ResponseWriter, r *http.Request, name string) {
		if s.mustChange(name) {
			http.Redirect(w, r, "/password", http.StatusSeeOther)
			return
		}
		h(w, r, name)
	})
}

// api wraps a handler for scripts: without a login they get 401 and nothing else, with the
// default password 403.
func (s *Server) api(h func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name, ok := s.user(r)
		if !ok {
			http.Error(w, "not logged in", http.StatusUnauthorized)
			return
		}
		if s.mustChange(name) {
			http.Error(w, "the password must be changed first", http.StatusForbidden)
			return
		}
		h(w, r, name)
	}
}

// sameOrigin says whether a request that changes something comes from our own pages:
// its Origin header must name this very host, over TLS.
func sameOrigin(r *http.Request) bool {
	return r.Header.Get("Origin") == "https://"+r.Host
}

func render(w http.ResponseWriter, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	templates.ExecuteTemplate(w, name, data)
}

// loginView draws the login page: the login notice, an error if there is one, the form.
func (s *Server) loginView(w http.ResponseWriter, status int, errText string) {
	render(w, status, "login.html", map[string]any{"Error": errText, "Notice": notice.Read(s.NetDir)})
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.loginView(w, http.StatusOK, "")
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		http.Error(w, "this form must be sent from the SLC16's own login page", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	name, password := r.PostFormValue("name"), r.PostFormValue("password")
	addr, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !s.hashSlot() {
		s.loginView(w, http.StatusTooManyRequests, "The unit is busy. Try again in a moment.")
		return
	}
	defer s.busy(-1)
	if !s.Limiter.Try(name, addr) {
		s.loginView(w, http.StatusTooManyRequests, "Too many attempts. Wait half a minute.")
		return
	}
	u, ok, how := s.checkLogin(r.Context(), name, password, addr)
	if !ok {
		who := "?" // never what was typed (a password in the wrong field, a forged line)
		if _, exists := s.Users.Lookup(name); exists {
			who = name
		}
		s.record(r, who, "web login refused")
		s.loginView(w, http.StatusUnauthorized, "Wrong user name or password.")
		return
	}
	s.Limiter.Success(name, addr)
	if err := s.startSession(w, u); err != nil {
		http.Error(w, "cannot start a session", http.StatusInternalServerError)
		return
	}
	s.record(r, name, "web login ("+how+")")
	if u.MustChange {
		http.Redirect(w, r, "/password", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// MinPassword is the shortest password the web UI accepts.
const MinPassword = 8

func (s *Server) passwordPage(w http.ResponseWriter, r *http.Request, user string) {
	render(w, http.StatusOK, "password.html", map[string]any{"User": user, "Must": s.mustChange(user), "Min": MinPassword})
}

// changePassword changes the logged-in user's own password: the current one, then the new
// one twice.
func (s *Server) changePassword(w http.ResponseWriter, r *http.Request, user string) {
	if !sameOrigin(r) {
		http.Error(w, "this form must be sent from the SLC16's own pages", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	current, n1, n2 := r.PostFormValue("current"), r.PostFormValue("new"), r.PostFormValue("again")
	again := func(status int, msg string) {
		render(w, status, "password.html", map[string]any{"User": user, "Must": s.mustChange(user), "Min": MinPassword, "Error": msg})
	}
	addr, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !s.hashSlot() {
		again(http.StatusTooManyRequests, "The unit is busy. Try again in a moment.")
		return
	}
	defer s.busy(-1)
	if !s.Limiter.Try(user, addr) {
		again(http.StatusTooManyRequests, "Too many attempts. Wait half a minute.")
		return
	}
	switch {
	case n1 != n2:
		again(http.StatusBadRequest, "The two new passwords are not the same.")
		return
	case len(n1) < MinPassword:
		again(http.StatusBadRequest, "The new password is too short.")
		return
	case n1 == current:
		again(http.StatusBadRequest, "The new password must not be the current one.")
		return
	}
	if _, ok := s.Users.Check(user, current); !ok {
		again(http.StatusUnauthorized, "The current password is wrong.")
		return
	}
	s.Limiter.Success(user, addr)
	if err := s.Users.SetPassword(user, n1, ""); err != nil {
		again(http.StatusInternalServerError, "The password was not changed: "+err.Error())
		return
	}
	s.record(r, user, "changed their password")
	// Every login made with the old password has now ended (valid sees the new hash);
	// this browser gets a new one.
	s.Sessions.EndUser(user)
	u, _ := s.Users.Lookup(user)
	if err := s.startSession(w, u); err != nil {
		http.Error(w, "the password was changed, but a new session could not be started: log in again", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); ok && !sameOrigin(r) {
		http.Error(w, "this must be sent from the SLC16's own pages", http.StatusForbidden)
		return
	}
	if c, err := r.Cookie(cookieName); err == nil {
		s.Sessions.End(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) ports(w http.ResponseWriter, r *http.Request, user string) {
	u, _ := s.Users.Lookup(user)
	host := s.hostName()
	if strings.EqualFold(host, "con-ng") { // the default name says nothing the brand does not
		host = ""
	}
	render(w, http.StatusOK, "console.html", map[string]any{"User": user, "Role": u.Role, "Host": host, "Enrolled": s.enrolled()})
}

// hostName is the unit's name now (it can change in the network settings); Host, if set,
// stands for it (tests).
func (s *Server) hostName() string {
	if s.Host != "" {
		return s.Host
	}
	h, _ := os.Hostname()
	return h
}

// portJSON is one port as the API gives it: as the mothership socket gives it too
// (portops.Port), and while the unit is enrolled with its tags' ids (none: []), by the
// tags' names, into the tag table (GET /api/tags).
type portJSON struct {
	portops.Port
	Tags *[]uint16 `json:"tags,omitempty"`
}

func (s *Server) portOf(n int) portJSON {
	ut, _ := s.unitTags()
	return s.portWith(n, ut)
}

// portWith is port n with its tags in ut (nil: the unit is not enrolled).
func (s *Server) portWith(n int, ut *unitTags) portJSON {
	p := portJSON{Port: portops.Of(s.Hubs, s.Ports, n)}
	if ut != nil {
		on := ut.idsOn(n)
		p.Tags = &on
	}
	return p
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func (s *Server) portsJSON(w http.ResponseWriter, r *http.Request, user string) {
	u, _ := s.Users.Lookup(user)
	ut, _ := s.unitTags()
	if ut != nil {
		w.Header().Set(TagsVersionHeader, ut.version)
	}
	out := []portJSON{}
	for i := range s.Hubs {
		if u.MayWatch(i + 1) {
			p := s.portWith(i+1, ut)
			p.Access = u.Access(i + 1).String()
			out = append(out, p)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// mayUse says whether a user may use (type on) port n now; mayWatch whether the user may
// see it.
func (s *Server) mayUse(user string, n int) bool {
	u, ok := s.Users.Lookup(user)
	return ok && u.MayUse(n)
}

func (s *Server) mayWatch(user string, n int) bool {
	u, ok := s.Users.Lookup(user)
	return ok && u.MayWatch(n)
}

func (s *Server) me(w http.ResponseWriter, r *http.Request, user string) {
	u, _ := s.Users.Lookup(user)
	writeJSON(w, http.StatusOK, map[string]any{"user": user, "role": u.Role, "host": s.hostName(), "ports": len(s.Hubs)})
}

// putPort changes a port's settings: administrators only, from our own pages only.
func (s *Server) putPort(w http.ResponseWriter, r *http.Request, user string) {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "not from the SLC16's own pages"})
		return
	}
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || n < 1 || n > len(s.Hubs) || strconv.Itoa(n) != r.PathValue("n") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such port"})
		return
	}
	if !s.mayManage(user, n) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "only someone who manages the port may change it"})
		return
	}
	c, err := portops.DecodeSettings(http.MaxBytesReader(w, r.Body, portops.MaxSettings))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "too large"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "not port settings: " + err.Error()})
		return
	}
	if err := s.Ports.Set(n, c, user); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.record(r, user, portops.SettingsRecord(n, c))
	writeJSON(w, http.StatusOK, s.portOf(n))
}

// hubOf returns the port a request's path names, numbered from 1.
func (s *Server) hubOf(r *http.Request) (int, *hub.Hub, bool) {
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || n < 1 || n > len(s.Hubs) || strconv.Itoa(n) != r.PathValue("n") {
		return 0, nil, false
	}
	return n, s.Hubs[n-1], true
}

func (s *Server) terminal(w http.ResponseWriter, r *http.Request, user string) {
	n, h, ok := s.hubOf(r)
	if !ok || !s.mayWatch(user, n) {
		http.NotFound(w, r)
		return
	}
	cfg, _ := s.Ports.Get(n)
	u, _ := s.Users.Lookup(user)
	var tags []tagJSON
	if ut, ok := s.unitTags(); ok {
		tags = ut.on(n)
	}
	render(w, http.StatusOK, "port.html", map[string]any{"User": user, "N": n, "Name": portcfg.Label(n, cfg),
		"Settings": h.Settings().String(), "Access": u.Access(n).String(), "Tags": tags})
}

// socket is the terminal's connection: binary frames are bytes to and from the device;
// the text frame "break" sends a break.
func (s *Server) socket(w http.ResponseWriter, r *http.Request, user string) {
	n, h, ok := s.hubOf(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if !s.mayWatch(user, n) {
		http.Error(w, "you may not use this port", http.StatusForbidden)
		return
	}
	watching := !s.mayUse(user, n)
	via := "web"
	if watching {
		via = "web, watching"
	}
	if !sameOrigin(r) {
		http.Error(w, "not from the SLC16's own pages", http.StatusForbidden)
		return
	}
	token := ""
	if c, err := r.Cookie(cookieName); err == nil {
		token = c.Value
	}
	c, err := websocket.Accept(w, r, nil) // it checks the Origin against the host once more
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(64 * 1024)
	cl, err := h.Attach(user, via)
	if err != nil {
		c.Close(websocket.StatusTryAgainLater, err.Error())
		return
	}
	defer cl.Close()
	s.record(r, user, fmt.Sprintf("terminal on port %d", n))

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	// A terminal left open does not outlive its login, even with nobody typing.
	every := s.Recheck
	if every == 0 {
		every = 10 * time.Second
	}
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if _, ok := s.valid(token); !ok {
					c.Close(websocket.StatusPolicyViolation, "logged out")
					cancel()
					return
				}
				if !s.mayWatch(user, n) {
					c.Close(websocket.StatusPolicyViolation, "you may no longer use this port")
					cancel()
					return
				}
				if !watching && !s.mayUse(user, n) {
					c.Close(websocket.StatusPolicyViolation, "you may now only watch this port: reconnect")
					cancel()
					return
				}
			}
		}
	}()
	// Device to browser.
	go func() {
		defer cancel()
		for {
			data, err := cl.Recv()
			if err != nil {
				if !errors.Is(err, hub.ErrClosed) {
					c.Close(websocket.StatusPolicyViolation, err.Error())
				}
				return
			}
			wctx, done := context.WithTimeout(ctx, 30*time.Second)
			err = c.Write(wctx, websocket.MessageBinary, data)
			done()
			if err != nil {
				return
			}
		}
	}()
	// Browser to device.
	for {
		typ, data, err := c.Read(ctx)
		if err != nil {
			return
		}
		// A terminal left open does not outlive its login.
		if _, ok := s.valid(token); !ok {
			c.Close(websocket.StatusPolicyViolation, "logged out")
			return
		}
		if watching { // what a watcher sends goes nowhere
			continue
		}
		if typ == websocket.MessageText {
			if string(data) == "break" {
				h.SendBreak()
			}
			continue
		}
		if _, err := cl.Write(data); err != nil && !errors.Is(err, hub.ErrNotOpen) {
			return
		}
	}
}

// hashSlots is the most password checks at once: each costs about a second of the unit's
// CPU, and more at once would stall the ports.
const hashSlots = 2

var hashing atomic.Int32

// hashSlot takes one of the password checks' places; false if they are all in use.
func (s *Server) hashSlot() bool {
	if hashing.Add(1) > hashSlots {
		hashing.Add(-1)
		return false
	}
	return true
}

// busy gives back (n < 0) or takes (n > 0) places, without a check (tests).
func (s *Server) busy(n int32) { hashing.Add(n) }

// record adds an event to the audit record, from the request's address.
func (s *Server) record(r *http.Request, who, what string) {
	addr, _, _ := net.SplitHostPort(r.RemoteAddr)
	s.Audit.Record(who, addr, what)
}

// short keeps a name someone typed to a sensible length for the record.
func short(s string) string {
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}

func (s *Server) readAudit(w http.ResponseWriter, r *http.Request, user string) {
	text, err := audit.Tail(s.AuditPath, 2000, r.URL.Query().Get("q"))
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte(text))
}
