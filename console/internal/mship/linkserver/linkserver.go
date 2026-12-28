// SPDX-License-Identifier: GPL-2.0-only

// Package linkserver is mothership's end of the units' links (design 4): it enrols units
// that come without a client certificate, and for each enrolled unit keeps a link (TLS
// 1.3 at CNSA 2.0, then yamux) on which it takes the hello, health reports and renewals,
// pushes the unit's signed documents (its database and the tag database) at connection
// and on every change of them that it does not hold (by their content hashes), asks the
// unit to renew (renew-now) when its certificate is past half its life, and sets the tags
// of the unit's own ports when the unit asks (set-port-tags, design 10).
//
// A unit whose certificate mothership does not accept (removed, superseded by a renewal,
// or never issued) is refused during the handshake with TLS's bad_certificate alert, which
// the unit reads as its first error after the handshake.
//
// The listener limits what anyone can make it do (Limits): handshakes under way, new
// connections per source, enrolment attempts per source; and the Registry a device's
// renewals. Refusals are counted, not logged one by one: once a minute, one line per kind.
package linkserver

import (
	"bufio"
	uev "con-ng/console/internal/events"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/hashicorp/yamux"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/ca"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/ownevents"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/srckey"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/tags"
	"con-ng/console/internal/mship/tlsprofile"
	"con-ng/console/internal/mship/unitdb"
	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/refusal"
)

// handshakeTimeout bounds the TLS handshake and, on an enrolment connection, the request
// and the reply; a variable so tests can shorten it.
var handshakeTimeout = 30 * time.Second

const (
	defaultHelloTimeout = 30 * time.Second
	defaultRenewCheck   = 24 * time.Hour
	defaultDBStall      = 30 * time.Second
	defaultDBRetry      = time.Minute
	defaultDBRetryMax   = 30 * time.Minute
	// dbPiece is what a db stream is written in: each write waits for the unit to take
	// some of it (DBStall), and a keepalive ping waits behind no more than one piece.
	dbPiece = 32 * 1024
	// writeTimeout bounds each message written on a control stream.
	writeTimeout = 30 * time.Second
)

// Server is mothership's link listener. Set Reg.OnRemove = s.Drop where both are made,
// so that removing a device closes its link at once. Serve is called once.
type Server struct {
	Reg  *registry.Registry
	DB   *store.DB
	CA   *ca.CA
	Cert tls.Certificate // mothership's link server certificate, from CA
	// GetCert, if set, gives the certificate each new connection is offered instead of
	// Cert, so that a renewed certificate is used without a new Server.
	GetCert func() tls.Certificate
	Logf    func(string, ...any)
	// HelloTimeout is how long a linked unit has to send its hello; zero means 30 s.
	HelloTimeout time.Duration
	// Now is the clock the renewal checks, renewals and the limits read; nil means
	// time.Now.
	Now func() time.Time
	// RenewCheckEvery is how often a linked unit's certificate is looked at again, after
	// the look at the link's start; zero means 24 h.
	RenewCheckEvery time.Duration
	// Limits are the listener's limits; zero fields mean the defaults.
	Limits Limits
	// DBStall is how long a db stream may go with none of the unit's database taken
	// (judged at the stream's window, a few hundred KB at a time); zero means 30 s. The
	// unit then has three times as long to answer once it is all written: up to a window
	// of it is still under way.
	DBStall time.Duration
	// DBRetry is the wait before a database that was not delivered (the stream failed, or
	// the unit was busy) is sent again, doubled after each failure up to DBRetryMax; zero
	// means 1 min and 30 min. A new version is sent at once.
	DBRetry, DBRetryMax time.Duration
	// Events, if set, takes the events of every unit whose hello's can lists "events": the
	// link server opens each such unit's events stream from the store's cursor and hands it
	// what comes. Nil means no events stream is opened.
	Events EventStore
	// SawEvent, if set, is told each event a unit sent once Events has it.
	SawEvent func(device string, e uev.Event)
	// EventsReopen is the wait before an events stream that ended (while the link lives) is
	// opened again; zero means 5 s.
	EventsReopen time.Duration
	// Own, if set, makes mothership's own events from the link's doings: a unit offline
	// more than 5 minutes, refusals running high, failed enrolments.
	Own *ownevents.Monitor
	// Updated, if set, takes what a unit says of an update (the message update-state).
	Updated func(deviceID string, u link.Update)

	// Users turns on the users for units (users.go): mothership then says that it knows them.
	Users bool

	users usersLooks
	lim   limiter

	tagsMu sync.Mutex // held while the tag database is built: once, for every link
	tags   *builtTags // the tag database last built

	mu    sync.Mutex
	links map[string]*liveLink  // device id → its current link
	conns map[net.Conn]struct{} // every open connection, closed when Serve returns
	wg    sync.WaitGroup        // the connections' goroutines
}

// liveLink is one device's link; closing nc ends it at once. Once the unit's hello is
// taken (ready), it carries mothership's port streams and requests (OpenPort, Control).
type liveLink struct {
	conn uint64
	nc   net.Conn

	mu       sync.Mutex
	sess     *yamux.Session        // nil until ready
	can      map[string]bool       // the hello's can
	takes    bool                  // the hello has takes: it knows updates from mothership
	dbHash   string                // the hello's db_hash: the content hash of the database the unit holds
	tagsHash string                // the hello's tags_hash: the same of its tag database
	send     func(link.Msg) error  // a message on the control stream
	nextID   int                   // the last request's id
	waiting  map[int]chan link.Msg // the requests awaiting their answer, by id
	ended    bool                  // the link is ending: no more requests

	users usersSaid // what the unit said of the users (users.go)
}

// ready makes the link carry requests and port streams.
func (l *liveLink) ready(sess *yamux.Session, h *link.Hello, send func(link.Msg) error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sess, l.send, l.waiting = sess, send, map[int]chan link.Msg{}
	l.dbHash, l.tagsHash, l.takes = h.DBHash, h.TagsHash, h.Takes != ""
	l.can = map[string]bool{}
	for _, c := range h.Can {
		l.can[c] = true
	}
}

// end fails the requests waiting and takes no more.
func (l *liveLink) end() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ended = true
	for id, ch := range l.waiting {
		close(ch)
		delete(l.waiting, id)
	}
}

// setCan takes the words a unit says now (registry.WithWords).
func (l *liveLink) setCan(words []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := map[string]bool{}
	for _, w := range registry.WithWords(slices.Collect(maps.Keys(l.can)), words) {
		now[w] = true
	}
	l.can = now
}

// answered gives an answer from the unit to the request waiting for it, if one is.
func (l *liveLink) answered(m link.Msg) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if ch, ok := l.waiting[m.ID]; ok {
		ch <- m // buffered: one answer per request
		delete(l.waiting, m.ID)
	}
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// Serve accepts connections on ln until ctx ends (it then returns nil) or ln fails (the
// error). Before returning it closes ln and every connection and waits for them to end,
// so that every unit is marked offline.
//
// A connection past the limits on handshakes under way or on new connections from its
// source is closed as it is accepted, before any TLS.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	base := tlsprofile.Server(s.Cert, s.CA.Pool())
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	defer s.closeAll()
	defer ln.Close()
	logStop, logDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(logDone)
		s.logRefusals(logStop)
	}()
	defer func() {
		close(logStop)
		<-logDone
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if s.admit(srckey.Of(c.RemoteAddr().String())) != "" {
			c.Close()
			continue
		}
		s.mu.Lock()
		if s.conns == nil {
			s.conns = map[net.Conn]struct{}{}
		}
		s.conns[c] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go s.handle(ctx, base, c)
	}
}

// closeAll closes every connection and waits for their goroutines.
func (s *Server) closeAll() {
	s.mu.Lock()
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// Drop closes the device's link, if it has one, at once.
func (s *Server) Drop(deviceID string) {
	s.mu.Lock()
	l := s.links[deviceID]
	delete(s.links, deviceID)
	s.mu.Unlock()
	if l != nil {
		l.nc.Close()
	}
}

// register makes l the device's link, closing the one it replaces.
func (s *Server) register(deviceID string, l *liveLink) {
	s.mu.Lock()
	old := s.links[deviceID]
	if s.links == nil {
		s.links = map[string]*liveLink{}
	}
	s.links[deviceID] = l
	s.mu.Unlock()
	if old != nil {
		s.logf("link: unit %s: link %d replaced by link %d", deviceID, old.conn, l.conn)
		old.nc.Close()
	}
}

func (s *Server) unregister(deviceID string, l *liveLink) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.links[deviceID] == l {
		delete(s.links, deviceID)
	}
}

func (s *Server) handle(ctx context.Context, base *tls.Config, nc net.Conn) {
	defer s.wg.Done()
	defer func() {
		nc.Close()
		s.mu.Lock()
		delete(s.conns, nc)
		s.mu.Unlock()
	}()
	peer := nc.RemoteAddr().String()
	// The place among the handshakes under way is given back once, when the handshake
	// ends, or at the latest when this returns.
	release := sync.OnceFunc(s.handshakeDone)
	defer release()

	// A client certificate has been verified against the CA by the time VerifyConnection
	// runs; refusing it here sends the unit the bad_certificate alert.
	var deviceID string
	conf := base.Clone()
	if s.GetCert != nil {
		conf.Certificates = []tls.Certificate{s.GetCert()}
	}
	conf.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return nil // enrolment
		}
		if len(cs.VerifiedChains) == 0 {
			return errors.New("client certificate not verified")
		}
		id, err := s.Reg.Authorize(cs.PeerCertificates[0])
		if err != nil {
			return err
		}
		deviceID = id
		return nil
	}
	tc := tls.Server(nc, conf)
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	err := tc.HandshakeContext(hctx)
	cancel()
	release()
	if err != nil {
		s.logf("link: %s: handshake: %v", peer, err)
		return
	}
	cs := tc.ConnectionState()
	if err := tlsprofile.Check(cs); err != nil {
		s.logf("link: %s: refused: %v", peer, err)
		return
	}
	if len(cs.PeerCertificates) == 0 {
		s.enrol(tc, peer)
		return
	}
	s.serveLink(tc, nc, cs.PeerCertificates[0], deviceID, peer)
}

// enrol reads one EnrolRequest, answers one EnrolReply; the caller closes. A source past
// its enrolment attempts for the hour gets no reply.
func (s *Server) enrol(tc *tls.Conn, peer string) {
	if !s.allowEnrol(srckey.Of(peer)) {
		return
	}
	tc.SetDeadline(time.Now().Add(handshakeTimeout))
	line, err := bufio.NewReader(io.LimitReader(tc, link.MaxLine)).ReadBytes('\n')
	if err != nil {
		s.logf("link: %s: no enrolment request: %v", peer, err)
		return
	}
	var req link.EnrolRequest
	if err := json.Unmarshal(line, &req); err != nil {
		s.logf("link: %s: bad enrolment request: %v", peer, err)
		return
	}
	var rep link.EnrolReply
	rep.Cert, err = s.Reg.Enrol(req, time.Now())
	if err != nil {
		s.logf("link: %s: enrolment of %q: %v", peer, req.Name, err)
		rep.Error = "join failed: mothership error"
		if errors.Is(err, registry.ErrEnrolRefused) {
			rep.Error = err.Error()
			s.enrolFailed(req.Name, peer)
		}
	} else {
		s.logf("link: %s: %q enrolled", peer, req.Name)
	}
	b, err := json.Marshal(rep)
	if err == nil {
		_, err = tc.Write(append(b, '\n'))
	}
	if err != nil {
		s.logf("link: %s: enrolment reply: %v", peer, err)
	}
}

// enrolFailed makes the event of a refused enrolment, about the device the request named
// when there is one.
func (s *Server) enrolFailed(name, peer string) {
	var id string
	if s.DB != nil {
		s.DB.View(func(v *store.View) {
			if d, ok := v.DeviceByName(name); ok {
				id = d.ID
			}
		})
	}
	s.Own.EnrolFailed(id, fmt.Sprintf("join of %q from %s refused: wrong, used or expired join code", refusal.Clip(name), srckey.Of(peer)))
}

// serveLink runs an authorised unit's link until it ends.
func (s *Server) serveLink(tc *tls.Conn, nc net.Conn, cert *x509.Certificate, deviceID, peer string) {
	l := &liveLink{conn: s.Reg.NextConn(), nc: nc} // numbered by the Registry, which outlives this Server
	s.register(deviceID, l)
	defer s.unregister(deviceID, l)

	sess, err := link.NewSession(tc, true)
	if err != nil {
		s.logf("link: unit %s: %v", deviceID, err)
		return
	}
	defer sess.Close()
	// The control stream's line says mothership knows systems: a unit that knows them too
	// then tells its setting systems, and offers its systems (a unit before them reads the
	// line as before).
	ctl, err := link.Open(sess, link.Header{Type: "control", Can: link.CanSystems + " " + link.CanUSB + s.usersWord()})
	if err != nil {
		s.logf("link: unit %s: control stream: %v", deviceID, err)
		return
	}
	defer ctl.Close()
	r := bufio.NewReader(ctl)

	ht := s.HelloTimeout
	if ht <= 0 {
		ht = defaultHelloTimeout
	}
	ctl.SetReadDeadline(time.Now().Add(ht))
	m, err := link.ReadMsg(r)
	ctl.SetReadDeadline(time.Time{})
	if err != nil {
		s.logf("link: unit %s: no hello: %v", deviceID, err)
		return
	}
	if m.Op != "hello" || m.Hello == nil {
		s.logf("link: unit %s: first message %q, not a hello", deviceID, m.Op)
		return
	}
	// A unit that offers systems says its setting systems in its hello; one no version
	// gives is taken as none.
	unitSystems := m.Hello.Systems != ""
	if unitSystems && mpolicy.ValidSystems(m.Hello.Systems) != nil {
		s.logf("link: unit %s: setting systems %q is not one: taken as none", deviceID, refusal.Clip(m.Hello.Systems))
		m.Hello.Systems = "none"
	}
	s.Reg.SetOnline(deviceID, l.conn, peer, *m.Hello, time.Now())
	s.Own.Online(deviceID)
	defer func() {
		now := time.Now()
		s.Reg.SetOffline(deviceID, l.conn, now)
		// A link replaced by a newer one leaves the device online.
		if !s.Reg.Live(deviceID).Online {
			s.Own.Offline(deviceID, now)
		}
	}()
	// The device may have been removed since the handshake, before this link was
	// registered for Drop; SetOnline does not check.
	if _, err := s.Reg.Authorize(cert); err != nil {
		s.logf("link: unit %s: refused after its hello: %v", deviceID, err)
		return
	}
	s.logf("link: unit %s (%s): online on link %d", deviceID, peer, l.conn)

	var wmu sync.Mutex
	send := func(m link.Msg) error {
		wmu.Lock()
		defer wmu.Unlock()
		ctl.SetWriteDeadline(time.Now().Add(writeTimeout))
		return link.WriteMsg(ctl, m)
	}
	l.ready(sess, m.Hello, send)
	defer l.end()
	done := make(chan struct{})
	pushed := make(chan struct{})
	go func() {
		defer close(pushed)
		if err := s.push(deviceID, l, send, done); err != nil {
			select {
			case <-done: // the link is ending anyway
			default:
				s.logf("link: unit %s: database: %v", deviceID, err)
			}
			nc.Close()
		}
	}()
	evented := make(chan struct{})
	if s.Events != nil && slices.Contains(m.Hello.Can, "events") {
		go func() {
			defer close(evented)
			s.readEvents(deviceID, sess, done)
		}()
	} else {
		close(evented)
	}
	asked := make(chan struct{})
	go func() {
		defer close(asked)
		if err := s.askRenewal(deviceID, cert, send, done); err != nil {
			select {
			case <-done: // the link is ending anyway
			default:
				s.logf("link: unit %s: renew-now: %v", deviceID, err)
			}
			nc.Close()
		}
	}()
	// The link ends when the certificate it was made with runs out.
	expiry := time.AfterFunc(cert.NotAfter.Sub(s.now()), func() {
		s.logf("link: unit %s: certificate expired", deviceID)
		nc.Close()
	})
	defer func() {
		expiry.Stop()
		close(done)
		nc.Close() // a push or a renew-now blocked in a write ends with the connection
		<-pushed
		<-asked
		<-evented
	}()

	var lastPortTags time.Time // when the link's last set-port-tags was taken
	for {
		m, err := link.ReadMsg(r)
		if err != nil {
			s.logf("link: unit %s: link %d ended: %v", deviceID, l.conn, err)
			return
		}
		switch m.Op {
		case "health":
			// The device may have been removed or its certificate withdrawn without a
			// Drop reaching this link: each report checks again.
			if _, err := s.Reg.Authorize(cert); err != nil {
				s.logf("link: unit %s: certificate no longer accepted: %v", deviceID, err)
				return
			}
			if m.Health != nil {
				s.Reg.SetHealth(deviceID, l.conn, *m.Health, time.Now())
			}
		case "renew":
			// As with a health report: a certificate withdrawn, or replaced as the device
			// joined again, gets no new one through a link still open.
			if _, err := s.Reg.Authorize(cert); err != nil {
				s.logf("link: unit %s: certificate no longer accepted: %v", deviceID, err)
				return
			}
			reply := link.Msg{ID: m.ID, Op: "cert"}
			der, err := s.Reg.Renew(deviceID, m.CSR, s.now()) // at most one an hour, by Now
			switch {
			case errors.Is(err, registry.ErrRenewTooSoon):
				s.refuse(refusedRenewRate, srckey.Of(peer)) // counted, not logged one by one
				reply.Error = "renewal refused: too soon"
			case err != nil:
				// The unit is told the reason when it has one it may know; the rest stays here.
				s.logf("link: unit %s: renewal refused: %v", deviceID, err)
				reply.Error = renewalRefusal(err)
			default:
				s.logf("link: unit %s: certificate renewed", deviceID)
				reply.Cert = der
			}
			if err := send(reply); err != nil {
				s.logf("link: unit %s: renewal reply: %v", deviceID, err)
				return
			}
		case "policy":
			// The unit's policy changed on the unit: it keeps the link (and its port
			// streams) and says so. A policy that is not one is ignored, the link kept.
			p, err := mpolicy.FromMap(m.Policy)
			if err != nil {
				s.logf("link: unit %s: a policy message ignored: %v", deviceID, err)
				continue
			}
			s.Reg.SetPolicy(deviceID, l.conn, m.Policy)
			s.logf("link: unit %s: policy for mothership: %s", deviceID, p)
			// The setting systems, from a unit that offers systems; one no version gives
			// is taken as none.
			if unitSystems && m.Systems != "" {
				sys := m.Systems
				if mpolicy.ValidSystems(sys) != nil {
					s.logf("link: unit %s: setting systems %q is not one: taken as none", deviceID, refusal.Clip(sys))
					sys = "none"
				}
				s.Reg.SetSystems(deviceID, l.conn, sys)
				s.logf("link: unit %s: setting systems for mothership: %s", deviceID, sys)
			}
		case "set-port-tags":
			// One of the unit's own ports, for its user who may manage the port there (the
			// unit checked); the device is the link's, whatever the message says. A device
			// removed or a certificate withdrawn without a Drop reaching this link ends it.
			if _, err := s.Reg.Authorize(cert); err != nil {
				s.logf("link: unit %s: certificate no longer accepted: %v", deviceID, err)
				return
			}
			// One a second on a link: each change makes every linked unit's database
			// anew, and a unit's own users have no reason to go faster.
			reply := link.Msg{ID: m.ID, Op: m.Op, Error: busyPortTags}
			if now := s.now(); !lastPortTags.IsZero() && now.Sub(lastPortTags) < portTagsEvery {
				s.logf("link: unit %s: set-port-tags refused: more than one a second", deviceID)
			} else {
				lastPortTags = now
				reply = s.setPortTags(deviceID, m)
			}
			if err := send(reply); err != nil {
				s.logf("link: unit %s: set-port-tags reply: %v", deviceID, err)
				return
			}
		case "can":
			// A switch of the unit was turned on or off.
			s.Reg.SetCan(deviceID, l.conn, m.Can)
			l.setCan(m.Can)
		case link.OpUsersKey:
			s.takeUsersKey(l, m)
		case "update-state":
			if s.Updated != nil && m.Update != nil {
				s.Updated(deviceID, *m.Update)
			}
		case "ports", "port-settings", "port-set", "disconnect", "findspeed", "ack", "restart",
			"update", "update-start", "update-drop", "update-ask":
			// The answer to one of mothership's requests (Control).
			l.answered(m)
		default:
			// Unknown ops are ignored, so a newer unit can meet an older mothership.
		}
	}
}

// portTagsEvery is the least time between two set-port-tags a link takes; one sooner is
// answered busyPortTags.
const portTagsEvery = time.Second

// busyPortTags is the answer to a set-port-tags that comes too soon after the one before.
const busyPortTags = "Mothership is busy: it takes one tag change a second from a unit. Try again in a moment."

// setPortTags sets the tags of one of the device's ports as its unit asked (set-port-tags),
// recorded as "NAME on UNIT", and gives the answer: OK, or the reason as a sentence (the
// tags package's own for one of its refusals, tags.Message; any other error, such as the
// store's, stays in mothership's log and the unit is told only that it failed).
func (s *Server) setPortTags(deviceID string, m link.Msg) link.Msg {
	reply := link.Msg{ID: m.ID, Op: m.Op}
	if !auth.ValidName(m.User) {
		s.logf("link: unit %s: set-port-tags refused: the user %q is not a name the unit gives", deviceID, refusal.Clip(m.User))
		reply.Error = sentence("the user is not a name the unit gives")
		return reply
	}
	name := deviceID
	s.DB.View(func(v *store.View) {
		if d, ok := v.Device(deviceID); ok {
			name = d.Name
		}
	})
	who := m.User + " on " + name
	err := tags.SetPortTagsFromUnit(s.DB, deviceID, m.Port, m.Tags, who)
	if err == nil {
		s.logf("link: unit %s (%s): %s set the tags of port %d: %v", name, deviceID, who, m.Port, m.Tags)
		reply.OK = true
		return reply
	}
	s.logf("link: unit %s (%s): %s: the tags of port %d refused: %v", name, deviceID, who, m.Port, err)
	if msg, ok := tags.Message(err); ok {
		reply.Error = sentence(msg)
	} else {
		reply.Error = "mothership could not store the change." // the name stays lowercase
	}
	return reply
}

// sentence is s with a capital letter and a full stop.
func sentence(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	s = string(unicode.ToUpper(r)) + s[n:]
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

// --- Port streams and requests (design 4.2), for mothership's web UI ---

var (
	// ErrNoLink: the device has no link now (offline, or not a device).
	ErrNoLink = errors.New("the unit is not linked")
	// ErrNotOffered: the unit's version does not offer it (its hello's can lacks it).
	ErrNotOffered = errors.New("not offered by this unit's version")
	// ErrTooLong: the request is too long for the control stream; the link is left as it is.
	ErrTooLong = errors.New("the request is too long to send")
)

// The time a port stream has to be opened and answered (the unit's console service has 8 s
// to attach the person, the stream's header 10 s), and the time a request has for its
// answer (find speed tries the speeds for up to about 28 s); variables so tests can
// shorten them.
var (
	openTimeout      = 15 * time.Second
	controlTimeout   = 15 * time.Second
	findSpeedTimeout = 70 * time.Second
	restartTimeout   = 45 * time.Second // the unit waits 30 s for its own answer
	updateTimeout    = 2 * time.Minute  // the unit looks at its own system, and drops an older image
	stepTimeout      = 5 * time.Minute  // an IM4248 reads two images whole
)

// linkOf is the device's current link, once its hello is taken.
func (s *Server) linkOf(deviceID string) (*liveLink, error) {
	s.mu.Lock()
	l := s.links[deviceID]
	s.mu.Unlock()
	if l == nil {
		return nil, ErrNoLink
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sess == nil || l.ended {
		return nil, ErrNoLink
	}
	return l, nil
}

// OpenPort opens a port stream to the device on its current link, for h's person at h's
// access, and gives it once the unit answered ok: it then carries frames (link.Frame) both
// ways. The unit's refusal is an error with its reason. The stream ends with the link; the
// caller closes it. A unit whose hello does not list "port" is not asked (ErrNotOffered).
func (s *Server) OpenPort(deviceID string, h link.PortHeader) (net.Conn, error) {
	l, err := s.linkOf(deviceID)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	sess, can := l.sess, l.can["port"]
	l.mu.Unlock()
	if !can {
		return nil, ErrNotOffered
	}
	type opened struct {
		c   net.Conn
		err error
	}
	got := make(chan opened, 1)
	go func() {
		c, err := link.Open(sess, link.Header{Type: "port", PortHeader: h})
		got <- opened{c, err}
	}()
	t := time.NewTimer(openTimeout)
	defer t.Stop()
	select {
	case o := <-got:
		if o.err != nil {
			return nil, fmt.Errorf("%s: %w", portlabel.Called(h.Port), o.err) // "port 3", "NET-A"
		}
		return o.c, nil
	case <-t.C:
		go func() { // a stream opened too late is closed when it comes
			if o := <-got; o.c != nil {
				o.c.Close()
			}
		}()
		return nil, fmt.Errorf("%s: the unit did not answer in time", portlabel.Called(h.Port))
	}
}

// Control sends a request (a port op: ports, port-settings, port-set, disconnect, findspeed
// or ack; see link.Msg) to the device on its current link and gives the unit's answer: its
// refusal is the answer's Error. The error is mothership's: no link, a unit whose version
// does not offer the op (ErrNotOffered: ports needs "port" in the hello's can, the others
// "manage", restart and update their own words; update-ask and update-drop, which start nothing,
// only a unit that knows updates), no answer in time or the link ended. The request's ID is
// Control's own.
func (s *Server) Control(deviceID string, req link.Msg) (link.Msg, error) {
	l, err := s.linkOf(deviceID)
	if err != nil {
		return link.Msg{}, err
	}
	// A request too long for the control stream is refused here: sending it would fail, and
	// a failed send ends the link (and every stream on it) for one person's request.
	if b, err := json.Marshal(req); err != nil || len(b) >= link.MaxLine {
		return link.Msg{}, ErrTooLong
	}
	need := "manage"
	switch req.Op {
	case "ports":
		need = "port"
	case "restart":
		need = link.CanRestart
	case "update", "update-start":
		need = link.CanUpdate
	case "update-drop", "update-ask":
		need = ""
	}
	ch := make(chan link.Msg, 1)
	l.mu.Lock()
	switch {
	case l.ended:
		l.mu.Unlock()
		return link.Msg{}, ErrNoLink
	case need != "" && !l.can[need], need == "" && !l.takes:
		l.mu.Unlock()
		return link.Msg{}, ErrNotOffered
	}
	l.nextID++
	req.ID = l.nextID
	l.waiting[req.ID] = ch
	send := l.send
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		if l.waiting[req.ID] == ch {
			delete(l.waiting, req.ID)
		}
		l.mu.Unlock()
	}()

	if err := send(req); err != nil {
		// The control stream failed: the link cannot go on (as for any other message).
		s.logf("link: unit %s: %s request: %v", deviceID, req.Op, err)
		l.nc.Close()
		return link.Msg{}, fmt.Errorf("the link failed: %w", err)
	}
	wait := controlTimeout
	switch req.Op {
	case "findspeed":
		wait = findSpeedTimeout
	case "restart":
		wait = restartTimeout
	case "update":
		wait = updateTimeout
	case "update-start":
		wait = stepTimeout
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case rep, ok := <-ch:
		if !ok {
			return link.Msg{}, errors.New("the link ended before the unit answered")
		}
		if rep.Op != req.Op {
			return link.Msg{}, fmt.Errorf("the unit answered %q to %q", rep.Op, req.Op)
		}
		return rep, nil
	case <-t.C:
		return link.Msg{}, errors.New("the unit did not answer in time")
	}
}

// renewalRefusal is what a unit is told of a failed renewal: a reason it may know, or
// none of mothership's insides.
func renewalRefusal(err error) string {
	switch {
	case errors.Is(err, registry.ErrRenewTooSoon):
		return "renewal refused: too soon"
	case errors.Is(err, registry.ErrNotEnrolled), errors.Is(err, registry.ErrNoDevice):
		return "renewal refused: not enrolled"
	case errors.Is(err, registry.ErrBadRequest):
		return "renewal refused: bad request"
	}
	return "renewal refused: mothership error"
}

// askRenewal sends the unit renew-now when the certificate it linked with is past half its
// life, now and again every RenewCheckEvery. A renewal on this link does not change cert:
// the unit links again with the new certificate. It returns nil when done is closed, or
// the error that should end the link.
func (s *Server) askRenewal(deviceID string, cert *x509.Certificate, send func(link.Msg) error, done <-chan struct{}) error {
	now := s.Now
	if now == nil {
		now = time.Now
	}
	every := s.RenewCheckEvery
	if every <= 0 {
		every = defaultRenewCheck
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if ca.RenewDue(cert, now()) {
			s.logf("link: unit %s: certificate past half its life: renewal asked", deviceID)
			if err := send(link.Msg{Op: "renew-now"}); err != nil {
				return err
			}
		}
		select {
		case <-t.C:
		case <-done:
			return nil
		}
	}
}

// push sends the unit its documents at connection and whenever they change, if the unit
// needs them.
//
// A unit whose hello's can lists "db" is sent two, each on a db stream of its kind: its own
// database (its motherships and its ports' tags, a few KB) and the tag database (every tag,
// the same for every unit, up to about 842 KB). When both are due its own goes first, so
// that a change of its ports is not held up behind the tags on a slow link; a port's new
// tag shows on the unit once the tag database has come (the unit leaves out ids it does not
// know). Each carries its content hash and is sent only when that hash is not
// the one of the copy the unit holds: at connection, the hello's (tags_hash, db_hash);
// from then on, the hash of the last copy the unit took. So a unit that holds a document
// already is sent nothing of it at connection (logged once), nor after a change that
// leaves it as it is (such as another unit's port tags: nothing logged). The unit's copy
// may then have a lower version than mothership's, with the same content; versions still
// only rise.
//
// What goes wrong with a document is logged with the unit's name and never ends the link:
// one over 1 MiB, or that the unit refuses for what it is (finalRefusal), waits for the
// next change of it; one whose stream failed, that a busy unit did not take, or that the
// unit refused for its own state (it could not store it), is sent again after DBRetry,
// then twice as long each time up to DBRetryMax, until the unit takes it or another
// replaces it; each document has its own wait. The tag database is built and signed once
// for all links (tagDatabase).
//
// Any other unit is sent its database by the control message (pushOlder).
//
// It returns nil when done is closed or the link has ended, or the error that should end
// the link.
func (s *Server) push(deviceID string, l *liveLink, send func(link.Msg) error, done <-chan struct{}) error {
	l.mu.Lock()
	sess, onStream, dbHash, tagsHash := l.sess, l.can["db"], l.dbHash, l.tagsHash
	l.mu.Unlock()
	if !onStream {
		return s.pushOlder(deviceID, send, done)
	}
	o := offering{sess: sess, stall: durationOr(s.DBStall, defaultDBStall),
		retryMin: durationOr(s.DBRetry, defaultDBRetry), retryMax: durationOr(s.DBRetryMax, defaultDBRetryMax)}
	tagDoc := &document{kind: link.DBKindTags, what: "tag database", held: tagsHash}
	unitDoc := &document{kind: link.DBKindUnit, what: "database", held: dbHash}
	defer tagDoc.stop()
	defer unitDoc.stop()
	people := s.usersFor(deviceID, l, o)
	defer people.stop()
	for first := true; ; first = false {
		changed := s.DB.Changed() // taken before the builds, so no change is missed
		var db link.UnitDB
		name := deviceID
		s.DB.View(func(v *store.View) {
			db = unitdb.Build(v, deviceID, time.Now())
			if d, ok := v.Device(deviceID); ok {
				name = d.Name
			}
		})
		db.ContentHash = unitdb.ContentHash(db)
		tags, err := s.tagDatabase()
		if err != nil {
			return err
		}
		unit := fmt.Sprintf("link: unit %s (%s): ", name, deviceID)
		ended, err := s.offer(o, unitDoc, unit, db.Version, db.ContentHash, first,
			func() ([]byte, error) { return dbLine(unitdb.Sign(s.CA, db)) })
		if ended || err != nil {
			return err
		}
		ended, err = s.offer(o, tagDoc, unit, tags.version, tags.hash, first,
			func() ([]byte, error) { return dbLine(tags.signed, tags.err) })
		if ended || err != nil {
			return err
		}
		for again := true; again; {
			if ended, err = people.step(unit); ended || err != nil {
				return err
			}
			again = false
			select {
			case <-changed:
				people.changed()
			case <-people.said(): // the users alone: the documents above are not built anew
				again = true
			case <-people.timer():
				again = true
			case <-tagDoc.retryC():
				tagDoc.retry, tagDoc.due = nil, true
			case <-unitDoc.retryC():
				unitDoc.retry, unitDoc.due = nil, true
			case <-done:
				return nil
			}
		}
	}
}

// builtTags is the tag database of one (generation, version), as every link sends it.
type builtTags struct {
	generation, version uint64
	hash                string        // its content hash
	signed              link.SignedDB // signed, unless err
	err                 error         // unitdb.ErrTooLarge: it is not sent
}

// tagDatabase gives the tag database as it is now, built, hashed and signed once for each
// (generation, version) and shared by every link: it is the same for every unit, up to
// about 842 KB, and a change of anything else wakes every link's push. The tags change
// only with Meta.TagDBVersion (or the generation), which the tags package raises with each
// change of them. An error other than ErrTooLarge (signing failed) is not kept.
func (s *Server) tagDatabase() (*builtTags, error) {
	s.tagsMu.Lock()
	defer s.tagsMu.Unlock()
	var tags link.TagDB
	built := false
	s.DB.View(func(v *store.View) {
		m := v.Meta()
		if d := s.tags; d != nil && d.generation == m.Generation && d.version == m.TagDBVersion {
			return
		}
		tags, built = unitdb.BuildTags(v, time.Now()), true
	})
	if !built {
		return s.tags, nil
	}
	tags.ContentHash = unitdb.TagsHash(tags)
	d := &builtTags{generation: tags.Generation, version: tags.Version, hash: tags.ContentHash}
	d.signed, d.err = unitdb.SignTags(s.CA, tags)
	if d.err != nil && !errors.Is(d.err, unitdb.ErrTooLarge) {
		return nil, d.err
	}
	s.tags = d
	return d, nil
}

// document is what push keeps of one of the two documents it sends a unit.
type document struct {
	kind  string // its db stream's kind
	what  string // its name in the log
	held  string // the content hash of the copy the unit holds ("": none known)
	tried string // the hash of the copy last sent that the unit has not taken

	backoff time.Duration
	retry   *time.Timer // the wait before it is sent again, if one is under way
	due     bool        // that wait has ended
	until   time.Time   // when it ends
	why     string      // the copy last sent was not taken: why

	final func(reason string) bool // which refusals are of the document itself; nil: finalRefusal
}

func (d *document) retryC() <-chan time.Time {
	if d.retry == nil {
		return nil
	}
	return d.retry.C
}

func (d *document) stop() {
	if d.retry != nil {
		d.retry.Stop()
	}
}

// forget drops what was tried and not taken, and its wait.
func (d *document) forget() {
	d.stop()
	d.retry, d.due, d.tried, d.backoff = nil, false, "", 0
}

// offering is how push sends a document: on which link, and its timings.
type offering struct {
	sess                      *yamux.Session
	stall, retryMin, retryMax time.Duration
}

// offer sends d's copy of the content hash given, the line that sign makes, if the unit does not
// hold it and it was not sent already (or its wait has ended), as push says. unit starts
// its log lines. It gives true when the link has ended, or the error that should end it.
func (s *Server) offer(o offering, d *document, unit string, version uint64, hash string, first bool,
	sign func() ([]byte, error)) (bool, error) {
	who := fmt.Sprintf("%s%s version %d", unit, d.what, version)
	// "" (a document that cannot be encoded, which signing then says) never matches
	needed := hash == "" || hash != d.held
	if !needed {
		// Back to what the unit holds: whatever was tried and not taken is forgotten, so
		// that the same change made again is sent again.
		if first {
			s.logf("%s not sent: the unit holds it (hash %s)", who, unitdb.ShortHash(hash))
		}
		d.forget()
		return false, nil
	}
	fresh := hash != d.tried
	if !fresh && !d.due {
		return false, nil
	}
	if fresh {
		d.backoff = 0
	}
	if d.retry != nil {
		d.retry.Stop()
		d.retry = nil
	}
	d.due, d.tried = false, hash
	later := func(why string) {
		d.backoff = min(max(2*d.backoff, o.retryMin), o.retryMax)
		s.logf("%s %s; tried again in %v", who, why, d.backoff)
		d.retry, d.until, d.why = time.NewTimer(d.backoff), time.Now().Add(d.backoff), why
	}
	final := finalRefusal
	if d.final != nil {
		final = d.final
	}
	line, err := sign()
	switch {
	case errors.Is(err, errNotNow):
		d.forget()
		return false, nil
	case errors.Is(err, unitdb.ErrTooLarge):
		s.logf("%s not sent: %v", who, err)
		return false, nil
	case err != nil:
		return false, err
	}
	err = sendDB(o.sess, d.kind, line, o.stall)
	var refused *link.RefusedError
	switch {
	case err == nil:
		d.held, d.tried = hash, ""
		s.logf("%s taken (hash %s)", who, unitdb.ShortHash(hash))
	case o.sess.IsClosed():
		return true, nil
	case errors.As(err, &refused) && refused.Reason == link.Busy:
		later("not taken: the unit is taking another database")
	case errors.As(err, &refused) && final(refused.Reason):
		s.logf("%s refused: %s", who, refused.Reason)
		d.why = "refused: " + refused.Reason
	case errors.As(err, &refused):
		later("refused: " + refused.Reason)
	default:
		later("not delivered: " + err.Error())
	}
	return false, nil
}

// finalRefusal says whether a unit's refusal of a document is of the document itself, so
// that sending it again would be refused again: older than the one the unit holds, its
// signature, another device's (the unit's words, uplink's offerDB and offerTags), or a
// line the unit cannot take (over 1 MiB, unreadable, a kind it does not know). Any other
// (it could not store it, its enrolment was changing) is of the unit's state, and the
// document is sent again after the wait.
func finalRefusal(reason string) bool {
	for _, p := range []string{"older ", "bad signature", "for another device", link.ErrDBTooLarge.Error(),
		"unreadable", "unknown database kind"} {
		if strings.HasPrefix(reason, p) {
			return true
		}
	}
	return false
}

// pushOlder sends a unit whose hello's can lacks "db" its database by the control message
// db, without its ports' tags (such a unit cannot show tags) and without a hash, at
// connection and whenever its (generation, version) is not the one last sent, while it
// fits in 64 KiB; one over is not sent, and mothership logs the unit's name. It returns nil
// when done is closed, or the error that should end the link (the control stream failed).
func (s *Server) pushOlder(deviceID string, send func(link.Msg) error, done <-chan struct{}) error {
	var sentGen, sentVer uint64
	sent := false
	for {
		changed := s.DB.Changed() // taken before the build, so no change is missed
		var db link.UnitDB
		name := deviceID
		s.DB.View(func(v *store.View) {
			db = unitdb.Build(v, deviceID, time.Now())
			if d, ok := v.Device(deviceID); ok {
				name = d.Name
			}
		})
		if !sent || db.Generation != sentGen || db.Version != sentVer {
			sent, sentGen, sentVer = true, db.Generation, db.Version
			who := fmt.Sprintf("link: unit %s (%s): database version %d", name, deviceID, db.Version)
			sdb, err := unitdb.Sign(s.CA, unitdb.WithoutTags(db))
			switch {
			case errors.Is(err, unitdb.ErrTooLarge):
				s.logf("%s not sent: %v", who, err)
			case err != nil:
				return err
			default:
				m := link.Msg{Op: "db", DB: &sdb}
				if b, _ := json.Marshal(m); len(b) >= link.MaxLine {
					s.logf("%s not sent: over the 64 KiB this unit's version takes (%d bytes)", who, len(b))
					break
				}
				if err := send(m); err != nil {
					return err
				}
			}
		}
		select {
		case <-changed:
		case <-done:
			return nil
		}
	}
}

func durationOr(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// dbLine is the line of a signed document.
func dbLine(sdb link.SignedDB, err error) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	if len(sdb.DB) > link.MaxUnitDB {
		return nil, unitdb.ErrTooLarge
	}
	return link.EncodeDB(sdb), nil
}

// sendDB sends a document's line on a new db stream of sess, of the kind given, and gives the unit's
// answer: nil for ok, a *link.RefusedError with its reason, or why the stream failed. It
// is written in pieces, each of which the unit must take some of within stall; once all is
// written, the unit has 3 stalls to answer (up to a window of it may still be under way).
// The stream alone fails; the link is left as it is.
func sendDB(sess *yamux.Session, kind string, line []byte, stall time.Duration) error {
	c, err := link.Open(sess, link.Header{Type: "db", Kind: kind})
	if err != nil {
		return err
	}
	defer c.Close()
	line = append(line, '\n')
	for off := 0; off < len(line); off += dbPiece {
		c.SetWriteDeadline(time.Now().Add(stall))
		if _, err := c.Write(line[off:min(off+dbPiece, len(line))]); err != nil {
			if isTimeout(err) {
				return fmt.Errorf("the unit took none of it for %v", stall)
			}
			return err
		}
	}
	c.SetReadDeadline(time.Now().Add(3 * stall))
	err = link.ReadAnswer(c)
	if isTimeout(err) {
		return fmt.Errorf("the unit did not answer within %v of the last of it", 3*stall)
	}
	return err
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
