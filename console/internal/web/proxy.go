// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/proxy"
	"con-ng/console/internal/systems"
)

// The systems that are reached through a TCP port of the unit (package proxy): opening one, and
// the certificate of its device. No byte of such a device comes through this service, and
// what is known of it (its certificate's names) is shown as text alone.

const (
	noProxy  = "systems reached through a port of the unit are not part of this unit's software"
	certKept = 10 * time.Minute // how long what a device showed may be accepted
	notShown = "the device's certificate is not the one that was shown, or it was shown too long ago: look at the device again"
	useOnly  = "only someone who may use the system may open it"
)

// certCache is what the devices showed last, by system.
type certCache struct {
	mu sync.Mutex
	m  map[int]shownCert
}

type shownCert struct {
	at    systems.Place // where, and with which strength
	offer proxy.Offer
	when  time.Time
}

func (s *Server) withProxy(h func(http.ResponseWriter, *http.Request, string)) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, user string) {
		if s.Proxy == nil || s.Systems == nil {
			fail(w, http.StatusNotFound, noProxy)
			return
		}
		h(w, r, user)
	}
}

// addressOf is where a request comes from.
func addressOf(r *http.Request) (netip.Addr, bool) {
	a, err := netip.ParseAddrPort(r.RemoteAddr)
	return a.Addr(), err == nil
}

// person is the login of a request, for its openings.
func (s *Server) opener(r *http.Request, user string) (proxy.Person, bool) {
	tok := s.Guard.Token(r)
	name, stamp, ok := s.Sessions.Peek(tok)
	end, there := s.Sessions.Ends(tok)
	return proxy.Person{User: user, Session: tok, Stamp: stamp, End: end}, ok && there && name == user
}

// HoldsOpening says why a login may not have system n open any more ("" while it may): the
// openings' question, asked each second (proxy.Manager.Holds).
func (s *Server) HoldsOpening(p proxy.Person, n int) string {
	u, ok := s.Users.Lookup(p.User)
	switch {
	case !ok:
		return "the user was removed"
	case u.Stamp() != p.Stamp:
		return "the password was changed"
	case !time.Now().Before(p.End):
		return "the login's 24 hours are over"
	case !u.MayUse(n):
		return "the right to use the system was taken away"
	}
	return ""
}

// openable finds the system of a request's path, for somebody who may use it. Whoever may
// only watch sees that it is there; anybody else that it is not.
func (s *Server) openable(h func(http.ResponseWriter, *http.Request, string, int)) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, user string) {
		if !reads(r) && !sameOrigin(r) {
			fail(w, http.StatusForbidden, "not from the SLC16's own pages")
			return
		}
		n, err := strconv.Atoi(r.PathValue("n"))
		d, ok := s.Systems.Def(n)
		if err != nil || strconv.Itoa(n) != r.PathValue("n") || !ok || !d.Proxied() || !s.mayWatch(user, n) {
			fail(w, http.StatusNotFound, "no such system")
			return
		}
		if !s.mayUse(user, n) {
			fail(w, http.StatusForbidden, useOnly)
			return
		}
		done, ok := s.whole(w, r, user, smallBody, func(u auth.User) string {
			if !u.MayUse(n) {
				return useOnly
			}
			return ""
		})
		if !ok {
			return
		}
		defer done()
		h(w, r, user, n)
	}
}

func (s *Server) getOpen(w http.ResponseWriter, r *http.Request, user string, n int) {
	who, _ := s.opener(r, user)
	writeJSON(w, http.StatusOK, s.Proxy.State(who, n))
}

func (s *Server) postOpen(w http.ResponseWriter, r *http.Request, user string, n int) {
	who, ok := s.opener(r, user)
	addr, there := addressOf(r)
	if !ok || !there {
		fail(w, http.StatusUnauthorized, endedText)
		return
	}
	if err := s.Proxy.Open(r.Context(), who, n, addr); err != nil {
		openFailed(w, err)
		return
	}
	s.getOpen(w, r, user, n)
}

func openFailed(w http.ResponseWriter, err error) {
	status := http.StatusConflict
	switch {
	case errors.Is(err, proxy.ErrOften):
		status = http.StatusTooManyRequests
	case errors.Is(err, proxy.ErrMemory), errors.Is(err, proxy.ErrMany):
		status = http.StatusServiceUnavailable
	case errors.Is(err, proxy.ErrNone), errors.Is(err, proxy.ErrAddr):
		status = http.StatusNotFound
	}
	fail(w, status, err.Error())
}

func (s *Server) allowOpen(w http.ResponseWriter, r *http.Request, user string, n int) {
	var req struct {
		Address string `json:"address"`
	}
	if !decode(w, r, &req) {
		return
	}
	a, err := netip.ParseAddr(req.Address)
	if err != nil {
		fail(w, http.StatusBadRequest, "address: the one shown")
		return
	}
	who, _ := s.opener(r, user)
	if err := s.Proxy.Allow(r.Context(), who, n, a); err != nil {
		openFailed(w, err)
		return
	}
	s.getOpen(w, r, user, n)
}

// deleteOpen closes the login's own opening; ?all=1, for whoever manages the system, everybody's.
func (s *Server) deleteOpen(w http.ResponseWriter, r *http.Request, user string, n int) {
	all := r.URL.Query().Get("all") == "1"
	if all && !s.mayManage(user, n) {
		fail(w, http.StatusForbidden, managerOnly)
		return
	}
	who, _ := s.opener(r, user)
	if err := s.Proxy.Close(who, n, all); err != nil {
		openFailed(w, err)
		return
	}
	s.getOpen(w, r, user, n)
}

// markOpened says in the ports' list which systems the asker has open.
func (s *Server) markOpened(r *http.Request, user string, list []portJSON) {
	if s.Proxy == nil {
		return
	}
	who, ok := s.opener(r, user)
	if !ok {
		return
	}
	mine, _ := s.Proxy.Opened(who)
	for i := range list {
		list[i].Opened = mine[list[i].N]
	}
}

// openPage is the page of the pop-out link: it opens the system and goes on to it by itself, or
// says why it cannot. It is con-ng's own page, at con-ng's own address.
func (s *Server) openPage(w http.ResponseWriter, r *http.Request, user string) {
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || s.Proxy == nil || s.Systems == nil || strconv.Itoa(n) != r.PathValue("n") {
		http.NotFound(w, r)
		return
	}
	d, ok := s.Systems.Def(n)
	if !ok || !d.IsWeb() || !s.mayWatch(user, n) {
		http.NotFound(w, r)
		return
	}
	render(w, http.StatusOK, "open.html", map[string]any{"N": n, "Label": portset.Label(n), "Name": d.Name, "Use": s.mayUse(user, n)})
}

// proxied is systemOf for what only a system with a port of the unit has.
func (s *Server) proxied(w http.ResponseWriter, r *http.Request) (systems.Def, bool) {
	d, ok := s.systemOf(w, r)
	if ok && !d.Proxied() {
		fail(w, http.StatusBadRequest, "this system has no certificate")
		return d, false
	}
	return d, ok
}

// acceptedCert is what a look at a device found, beside what is accepted.
type acceptedCert struct {
	Place    systems.Place `json:"place"`
	Shown    *proxy.Offer  `json:"shown"`    // null: plain TCP, the device answered
	Accepted *systems.Cert `json:"accepted"` // null: none
	Same     bool          `json:"same"`     // it is the accepted one, of the accepted version
}

// fetchCert looks at the device: the first connection, and each test after it.
func (s *Server) fetchCert(w http.ResponseWriter, r *http.Request, user string) {
	d, ok := s.proxied(w, r)
	if !ok {
		return
	}
	if d.Cert != nil && d.Cert.Via != "" {
		fail(w, http.StatusConflict, "through mothership only: this unit cannot speak with the device itself")
		return
	}
	if scanning.Add(1) > fetchSlots {
		scanning.Add(-1)
		fail(w, http.StatusTooManyRequests, "con-ng looks at other devices already: try again in a moment")
		return
	}
	defer scanning.Add(-1)
	o, err := s.Proxy.Probe(r.Context(), d)
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	out := acceptedCert{Place: d.Place(), Accepted: d.Cert}
	if d.DeviceTLS() != "none" {
		out.Shown = &o
		out.Same = d.Cert != nil && d.Cert.SHA384 == o.SHA384 && d.Cert.TLS == o.TLS
		s.Proxy.Looked(d.N, o)
		s.certs.mu.Lock()
		if s.certs.m == nil {
			s.certs.m = map[int]shownCert{}
		}
		s.certs.m[d.N] = shownCert{d.Place(), o, time.Now()}
		s.certs.mu.Unlock()
	}
	writeJSON(w, http.StatusOK, out)
}

// acceptCert keeps the certificate that the administrator was shown. The request names all that was
// decided on: the certificate, the version of SSL or TLS, and where and with which strength
// the device was looked at. If one of them is another by now, nothing is accepted.
func (s *Server) acceptCert(w http.ResponseWriter, r *http.Request, user string) {
	d, ok := s.proxied(w, r)
	if !ok {
		return
	}
	var req struct {
		SHA384 string        `json:"sha384"`
		TLS    string        `json:"tls"`
		Place  systems.Place `json:"place"`
	}
	if !decode(w, r, &req) {
		return
	}
	s.certs.mu.Lock()
	k, ok := s.certs.m[d.N]
	s.certs.mu.Unlock()
	if !ok || time.Since(k.when) > certKept || req.SHA384 != k.offer.SHA384 || req.TLS != k.offer.TLS || req.Place != k.at {
		fail(w, http.StatusConflict, notShown)
		return
	}
	r, release, err := s.hold(r, user, adminRight)
	if err != nil {
		notHeld(w, err)
		return
	}
	defer release()
	s.systemsMu.Lock()
	defer s.systemsMu.Unlock()
	c := &systems.Cert{SHA384: k.offer.SHA384, TLS: k.offer.TLS, At: time.Now().Format(time.DateOnly), Until: k.offer.Until}
	if err := s.Systems.AcceptCert(d.N, k.at, c, user); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, systems.ErrChanged) {
			status = http.StatusConflict
		}
		fail(w, status, err.Error())
		return
	}
	s.certs.mu.Lock()
	delete(s.certs.m, d.N)
	s.certs.mu.Unlock()
	s.Proxy.Accepted(d.N)
	s.Proxy.Changed(d.N)
	release()
	s.writeSystem(w, http.StatusOK, d.N)
}
