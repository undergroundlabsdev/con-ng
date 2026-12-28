// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/connlimit"
	"con-ng/console/internal/guard"
	"con-ng/console/internal/lowram"
	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/screens"
	"con-ng/console/internal/systems"
	"con-ng/console/internal/webterm/screen"

	"github.com/coder/websocket"
)

// The systems shown as a screen: their page (/screen/N), the login at the device, the
// WebSocket, and First connection. Who has what open is package screens'; the drawing is done in
// a locked frame (package webterm/screen).
// (docs/superpowers/specs/2026-12-25-screens-design.md, sections 2 to 5)

const maxScreenBody = 4096 // of a request with a typed login

// screenKinds are the kinds of screen that can be opened here: none without the memory, the
// viewer's files or the part that connects.
func (s *Server) screenKinds() []string {
	out := []string{}
	if s.Screens == nil || !lowram.Enough(s.MemInfo) {
		return out
	}
	viewers := s.Viewers
	if viewers == nil {
		viewers = screen.Files().Kinds()
	}
	for _, k := range viewers {
		if k == systems.VNC || k == systems.RDP {
			out = append(out, k)
		}
	}
	return out
}

// screenOf is the system with a screen that a request's path names, for who may see it; false
// if it has answered.
func (s *Server) screenOf(w http.ResponseWriter, r *http.Request, user string) (systems.Def, bool) {
	n, err := strconv.Atoi(r.PathValue("n"))
	if err == nil && strconv.Itoa(n) == r.PathValue("n") && s.Systems != nil && s.mayWatch(user, n) {
		if d, ok := s.Systems.Def(n); ok && d.IsScreen() {
			if !slices.Contains(s.screenKinds(), d.Protocol) {
				fail(w, http.StatusNotFound, "this unit cannot show this kind of screen")
				return d, false
			}
			return d, true
		}
	}
	fail(w, http.StatusNotFound, "no such screen")
	return systems.Def{}, false
}

// screenPage is the page of one screen.
func (s *Server) screenPage(w http.ResponseWriter, r *http.Request, user string) {
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || strconv.Itoa(n) != r.PathValue("n") || s.Systems == nil || !s.mayWatch(user, n) {
		http.NotFound(w, r)
		return
	}
	d, ok := s.Systems.Def(n)
	if !ok || !d.IsScreen() {
		http.NotFound(w, r)
		return
	}
	u, _ := s.Users.Lookup(user)
	files := screen.Files()
	viewer := "" // what the page has to fetch for the frame
	if d.Protocol == systems.RDP {
		viewer = screen.RDPViewer
	}
	render(w, http.StatusOK, "screen.html", map[string]any{"User": user, "N": n, "Label": portlabel.Label(n), "Name": d.Name, "Access": u.Access(n).String(),
		"Kind": d.Protocol, "Sec": d.Screen.Sec, "Can": slices.Contains(s.screenKinds(), d.Protocol),
		"Frame": files.URL(screen.FrameName(d.Protocol)), "Admin": u.Role == auth.RoleAdmin,
		"Viewer": files.URL(viewer), "ViewerSize": files.Unpacked(viewer)})
}

// person is a request's user as package screens knows them.
func (s *Server) person(r *http.Request, user string) screens.Person {
	token := ""
	if c, err := r.Cookie(cookieName); err == nil {
		token = c.Value
	}
	addr, _, _ := net.SplitHostPort(r.RemoteAddr)
	u, _ := s.Users.Lookup(user)
	return screens.Person{Name: user, Session: token, From: addr, Admin: u.Role == auth.RoleAdmin, Still: func(n int) (auth.Level, string) {
		if name, ok := s.valid(token); !ok || name != user {
			return auth.None, "logged out"
		}
		u, _ := s.Users.Lookup(user)
		return u.Access(n), ""
	}}
}

// openScreen makes the login at the device. No part of the body is ever repeated.
func (s *Server) openScreen(w http.ResponseWriter, r *http.Request, user string) {
	d, ok := s.ownScreen(w, r, user)
	if !ok {
		return
	}
	done, ok := s.whole(w, r, user, maxScreenBody, nil)
	if !ok {
		return
	}
	defer done()
	var req struct {
		User     string  `json:"user"`
		Domain   string  `json:"domain"`
		For      string  `json:"for"`
		Password *secret `json:"password"`
		Take     bool    `json:"take"`
		End      string  `json:"end"`
	}
	if err := decodeQuietly(r, &req); err != nil {
		fail(w, http.StatusBadRequest, "not a request this takes") // what was sent is not quoted: it may be a password
		return
	}
	q := screens.Request{User: req.User, Domain: req.Domain, End: req.End, For: req.For}
	if req.Password != nil {
		q.Typed, q.Password = true, *req.Password
	}
	who := s.person(r, user)
	sc, err := s.Screens.Open(r.Context(), who, d.N, q)
	if err != nil {
		notOpened(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"screen": sc.ID, "kind": d.Protocol, "view": sc.View})
}

// secret is a password from a request, kept as bytes that can be cleared.
type secret []byte

func (p *secret) UnmarshalJSON(b []byte) error {
	var s string // encoding/json has no other way: this copy is the collector's
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New("a text is wanted")
	}
	*p = secret(s)
	return nil
}

func decodeQuietly(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxScreenBody+1))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("more after the request")
	}
	return nil
}

// ownScreen is screenOf for a request that changes something: from our own pages only.
func (s *Server) ownScreen(w http.ResponseWriter, r *http.Request, user string) (systems.Def, bool) {
	if !sameOrigin(r) {
		fail(w, http.StatusForbidden, "not from the SLC16's own pages")
		return systems.Def{}, false
	}
	return s.screenOf(w, r, user)
}

// notOpened answers why there is no screen, in the form that the page reads.
func notOpened(w http.ResponseWriter, err error) {
	var busy *screens.Busy
	var need *screens.ErrNeeded
	var dev *screens.DeviceError
	switch {
	case errors.As(err, &busy):
		writeJSON(w, http.StatusConflict, busy)
	case errors.As(err, &need):
		writeJSON(w, http.StatusConflict, map[string]any{"login": "needed", "user": need.User, "as": need.As, "unread": need.Unread, "sec": need.Sec,
			"domain": need.Domain, "for": need.For, "changed": need.Changed})
	case errors.As(err, &dev):
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": dev.Text, "code": dev.Code, "for": dev.For})
	case errors.Is(err, systems.ErrNotAccepted):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "code": "first"})
	default:
		fail(w, http.StatusForbidden, err.Error())
	}
}

func (s *Server) endScreen(w http.ResponseWriter, r *http.Request, user string) {
	d, ok := s.ownScreen(w, r, user)
	if !ok {
		return
	}
	done, ok := s.whole(w, r, user, smallBody, nil)
	if !ok {
		return
	}
	defer done()
	var req struct {
		Screen string `json:"screen"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := s.Screens.End(s.person(r, user), d.N, req.Screen); err != nil {
		fail(w, http.StatusNotFound, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// wsScreen is the WebSocket of page (package screens' Browser).
type wsScreen struct{ c *websocket.Conn }

func (b wsScreen) Send(ctx context.Context, text bool, p []byte) error {
	typ := websocket.MessageBinary
	if text {
		typ = websocket.MessageText
	}
	ctx, done := context.WithTimeout(ctx, 30*time.Second)
	defer done()
	return b.c.Write(ctx, typ, p)
}

func (b wsScreen) Recv(ctx context.Context) (bool, []byte, error) {
	typ, p, err := b.c.Read(ctx)
	return typ == websocket.MessageText, p, err
}

func (b wsScreen) Close(why string) {
	if len(why) > 120 { // a close frame has room for 123 bytes; the whole text went before it
		why = strings.ToValidUTF8(why[:120], "")
	}
	b.c.Close(websocket.StatusNormalClosure, why)
}

// screenBuffer is what may be on its way to a browser: more would be a picture that is old.
const screenBuffer = 16 << 10

// screenSocket is a screen's connection. Binary messages are the drawing part's, both ways;
// text ones are the page's (screens.Session.Serve).
func (s *Server) screenSocket(w http.ResponseWriter, r *http.Request, user string) {
	d, ok := s.ownScreen(w, r, user)
	if !ok {
		return
	}
	sc, err := s.Screens.Attach(d.N, r.URL.Query().Get("screen"), s.person(r, user).Session)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{guard.Subprotocol}})
	if err != nil {
		s.Screens.End(s.person(r, user), d.N, sc.ID)
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(64 << 10)
	connlimit.SendBuffer(r.Context(), screenBuffer)
	sc.Serve(r.Context(), wsScreen{c})
}

// --- First connection ---

// looked is what a device offered when it was last looked at.
type looked struct {
	at    systems.Place
	when  time.Time
	offer screens.Offer
	sha   string
	until string // the certificate's last day, "" if it could not be read
}

type lookCache struct {
	mu sync.Mutex
	by map[int]looked
}

// certJSON is a certificate as people are shown it. Its texts are the device's.
type certJSON struct {
	SHA384  string `json:"sha384"`
	Subject string `json:"subject"`
	Issuer  string `json:"issuer"`
	From    string `json:"from"`
	Until   string `json:"until"`
	Key     string `json:"key"`
	TLS     string `json:"tls"`
}

func showCert(der []byte, ver string) *certJSON {
	if der == nil {
		return nil
	}
	sum := sha512.Sum384(der)
	c := &certJSON{SHA384: hex.EncodeToString(sum[:]), TLS: ver}
	x, err := x509.ParseCertificate(der)
	if err != nil { // an old device's may be such that Go does not read it: its hash is what counts
		return c
	}
	c.Subject, c.Issuer = clip(x.Subject.String()), clip(x.Issuer.String())
	c.From, c.Until = x.NotBefore.UTC().Format(time.DateOnly), x.NotAfter.UTC().Format(time.DateOnly)
	switch k := x.PublicKey.(type) {
	case *rsa.PublicKey:
		c.Key = fmt.Sprintf("RSA, %d bits", k.N.BitLen())
	case *ecdsa.PublicKey:
		c.Key = k.Curve.Params().Name
	default:
		c.Key = x.PublicKeyAlgorithm.String()
	}
	return c
}

func clip(s string) string {
	r := []rune(s)
	if len(r) > 200 {
		r = append(r[:200], '…')
	}
	return string(r)
}

// lookAtScreen is First connection's first half: what the device offers, and con-ng's proposal.
// No login leaves the unit. {"tls":"new"|"old"}
func (s *Server) lookAtScreen(w http.ResponseWriter, r *http.Request, user string) {
	d, ok := s.screenOf(w, r, user)
	if !ok {
		return
	}
	var req struct {
		TLS string `json:"tls"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.TLS != "new" && req.TLS != "old" {
		fail(w, http.StatusBadRequest, `tls: "new" or "old"`)
		return
	}
	offer, err := s.Screens.Dialler.Probe(r.Context(), d, req.TLS)
	if err != nil {
		notOpened(w, err)
		return
	}
	l := looked{at: d.Place(), when: time.Now(), offer: offer}
	cert := showCert(offer.Cert, offer.Ver)
	if cert != nil {
		l.sha, l.until = cert.SHA384, cert.Until
	}
	s.looks.mu.Lock()
	if s.looks.by == nil {
		s.looks.by = map[int]looked{}
	}
	s.looks.by[d.N] = l
	s.looks.mu.Unlock()
	if offer.Sec == nil {
		offer.Sec = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sec": offer.Sec, "others": offer.Others, "proposal": systems.Propose(d.Protocol, offer.Sec), "cert": cert, "tls": req.TLS})
}

// acceptScreen is the second half: one of the logins that were shown, with the certificate that
// was shown. Also the only way to another certificate later: as with an SSH system's host key it
// is an administrator's, in the settings; a screen whose device shows another one is not opened.
// {"sec":"...","sha384":"...","tls":"new"|"old","ver":"1.3"}: the strength and the version too are those that
// were shown, as somebody else may have looked in another way since.
func (s *Server) acceptScreen(w http.ResponseWriter, r *http.Request, user string) {
	d, ok := s.screenOf(w, r, user)
	if !ok {
		return
	}
	var req struct {
		Sec    string `json:"sec"`
		SHA384 string `json:"sha384"`
		TLS    string `json:"tls"`
		Ver    string `json:"ver"`
	}
	if !decode(w, r, &req) {
		return
	}
	s.looks.mu.Lock()
	l, seen := s.looks.by[d.N]
	s.looks.mu.Unlock()
	r, release, err := s.hold(r, user, adminRight)
	if err != nil {
		notHeld(w, err)
		return
	}
	defer release()
	s.systemsMu.Lock()
	defer s.systemsMu.Unlock()
	d, ok = s.Systems.Def(d.N)
	cert := systems.WayHasCert(d.Protocol, req.Sec)
	if !ok || !d.IsScreen() || !seen || l.at != d.Place() || time.Since(l.when) > keyKept ||
		!slices.Contains(l.offer.Sec, req.Sec) || req.TLS != l.offer.TLS || cert && (l.sha == "" || l.sha != req.SHA384 || req.Ver != l.offer.Ver) {
		fail(w, http.StatusConflict, "this is not what the device showed: make the first connection again")
		return
	}
	a := systems.Accepted{Sec: req.Sec}
	if systems.WayHasTLS(d.Protocol, req.Sec) {
		a.TLS = l.offer.TLS
	}
	if cert {
		a.Cert = &systems.Cert{SHA384: l.sha, TLS: l.offer.Ver, At: time.Now().UTC().Format(time.DateOnly)}
		if d.Protocol == systems.RDP { // Windows makes a new one before that day
			a.Cert.Until = l.until
		}
	}
	var lost *systems.PasswordLost
	if err := s.Systems.AcceptScreen(d.N, l.at, a, user); err != nil && !errors.As(err, &lost) {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	release()
	s.writeSystem(w, http.StatusOK, d.N)
}

// withScreens wraps a handler that needs the part that connects.
func (s *Server) withScreens(h func(http.ResponseWriter, *http.Request, string)) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, user string) {
		if len(s.screenKinds()) == 0 {
			fail(w, http.StatusNotFound, "this unit does not show screens")
			return
		}
		h(w, r, user)
	}
}
