// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"net/http"
	"strconv"
	"time"

	"con-ng/console/internal/heldbody"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/srckey"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/tags"
)

// A request that changes something is judged when the change is made, not when its first
// line came: a form can be held back for as long as the server waits, and the login, the
// password or the right may be gone by then. So (changing):
//
//   - The login and the right are looked at first: who may not make a request has no byte
//     of its form taken in. Then the form is taken in whole, within a time and a bound for
//     all forms together (received), and they are looked at again.
//   - They are looked at once more in the same step as the change: a handler saves through
//     s.saving(r), whose every Update begins with that (store.DB.Checked), and calls
//     s.still just before it asks a unit for something.
//   - What a handler answers is kept until it is done, and dropped if one of these looks
//     refused the change: nobody is shown a page drawn for what they were.

// The most a request's form may hold; what is over it cannot be read.
const (
	loginBody = 4 << 10  // the forms of a login, one's password and TOTP
	smallBody = 16 << 10 // any other form
	listBody  = 64 << 10 // forms with a list to tick: groups, tags, alerts
	markBody  = 1 << 10  // a bookmark
)

// bodyWait is how long a form may take to come (the server's own ReadTimeout).
var bodyWait = 30 * time.Second

const (
	bodiesAll = 8 << 20
	bodiesOne = 256 << 10 // a person's
	formsAll  = 1 << 20   // forms sent before a login: apart from the rest
	formsOne  = 64 << 10  // a source's (srckey)
)

const (
	msgFull  = "mothership is taking in too much at once: try again in a moment"
	msgSlow  = "the request took too long to arrive"
	msgEnded = "you are not logged in any more: the change was not made"
)

// noRight is a refusal of a request for want of a login or a right (or, from received, of
// room or time for its form).
type noRight struct {
	status int
	text   string
}

func (e *noRight) Error() string { return e.text }

// notThere is the refusal of what the person may not see, as of what does not exist.
var notThere = &noRight{http.StatusNotFound, "404 page not found"}

// answer sends the refusal; api: as JSON.
func (e *noRight) answer(w http.ResponseWriter, api bool) {
	if api {
		writeJSON(w, e.status, map[string]string{"error": e.text})
		return
	}
	http.Error(w, e.text, e.status)
}

// received takes a request's form in (heldbody.Pool.Receive), counted in pool as who's; done
// gives the bytes back.
func received(w http.ResponseWriter, r *http.Request, pool *heldbody.Pool, who string, limit int64) (done func(), no *noRight) {
	done, err := pool.Receive(w, r, who, limit, func(int64) time.Duration { return bodyWait })
	switch {
	case errors.Is(err, heldbody.ErrSlow):
		return nil, &noRight{http.StatusRequestTimeout, msgSlow}
	case err != nil:
		return nil, &noRight{http.StatusServiceUnavailable, msgFull}
	}
	return done, nil
}

// receivedForm is received for the forms of a login, which no user's are yet: counted as
// their source's. It answers itself when it gives false.
func (s *Server) receivedForm(w http.ResponseWriter, r *http.Request) (done func(), ok bool) {
	done, no := received(w, r, &s.forms, srckey.Of(addrOf(r)), loginBody)
	if no != nil {
		no.answer(w, false)
		return nil, false
	}
	return done, true
}

// need is the right a request needs beside a login: nil if the user has it, else the
// refusal. It is asked with a View held (or an Update): it must not call View or Update.
type need func(v *store.View, r *http.Request, me string) *noRight

// route says how a request that changes something is taken.
type route struct {
	limit int64 // the most its form may hold (0: smallBody)
	need  need  // nil: a login is enough
	api   bool  // refused as JSON, and no use of the session, as what a page polls
	must  bool  // a user who must change the password may make it
	home  bool  // without a login on to the login page, not 401
}

// pending is a request on its way through changing: who makes it, by what right, and
// whether one of the looks refused it.
type pending struct {
	route
	s       *Server
	r       *http.Request
	cookie  string
	user    string
	refused *noRight
}

type pendingKey struct{}

// look says whether the request may still be made, on v: the login holds and is the same
// person's, the password need not be changed, and the right is there.
func (p *pending) look(v *store.View) (session, error) {
	se, ok := p.s.lookIn(v, p.cookie, false)
	var no *noRight
	switch {
	case !ok || se.half || se.user != p.user:
		no = &noRight{http.StatusUnauthorized, msgEnded}
	case se.must && !p.must:
		no = &noRight{http.StatusForbidden, msgMust}
	case p.need != nil:
		no = p.need(v, p.r, p.user)
	}
	if no != nil {
		p.refused = no
		return se, no
	}
	return se, nil
}

// changing wraps the handler of a request that changes something.
func (s *Server) changing(rt route, h func(w http.ResponseWriter, r *http.Request, se session)) http.HandlerFunc {
	if rt.limit == 0 {
		rt.limit = smallBody
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if !sameOrigin(r) {
			if rt.api {
				s.lone(r)
				(&noRight{http.StatusForbidden, "This must be sent from mothership's own pages."}).answer(w, true)
				return
			}
			forbidden(w)
			return
		}
		se, ok := s.lookup(r, !rt.api)
		if !ok || se.half {
			if rt.home {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			if rt.api {
				s.lone(r)
			}
			(&noRight{http.StatusUnauthorized, "not logged in"}).answer(w, rt.api)
			return
		}
		c, _ := r.Cookie(cookieName)
		p := &pending{route: rt, s: s, r: r, cookie: c.Value, user: se.user}
		look := func() bool {
			var err error
			s.DB.View(func(v *store.View) { se, err = p.look(v) })
			return err == nil
		}
		if !look() {
			p.refused.answer(w, rt.api)
			return
		}
		done, no := received(w, r, &s.bodies, se.user, rt.limit)
		if no != nil {
			no.answer(w, rt.api)
			return
		}
		defer done()
		if !look() {
			p.refuse(w)
			return
		}
		a := &laterAnswer{w: w, h: w.Header().Clone()}
		h(a, r.WithContext(context.WithValue(r.Context(), pendingKey{}, p)), se)
		if p.refused != nil {
			p.refuse(w)
			return
		}
		a.send()
	}
}

// refuse answers a change whose maker lost the right to it on the way.
func (p *pending) refuse(w http.ResponseWriter) {
	p.s.logf("web: a change refused, its maker may not make it any more: %s by %s from %s: %s",
		p.r.Pattern, p.s.nameOf(p.user), addrOf(p.r), p.refused.text)
	p.refused.answer(w, p.api)
}

// change is changing for a handler that needs only the user's id.
func (s *Server) change(rt route, h func(w http.ResponseWriter, r *http.Request, userID string)) http.HandlerFunc {
	return s.changing(rt, func(w http.ResponseWriter, r *http.Request, se session) { h(w, r, se.user) })
}

// saving is the database for the change the request makes: each Update looks first whether
// the login and the right are still there, in the same step. more, if given, is needed as
// well (a right that depends on the form). A request that did not come through changing
// changes nothing.
func (s *Server) saving(r *http.Request, more ...need) *store.DB {
	p, ok := r.Context().Value(pendingKey{}).(*pending)
	if !ok {
		return s.DB.Checked(func(*store.View) error { return errors.New("not a request that may change anything") })
	}
	if s.lastMoment != nil {
		s.lastMoment()
	}
	return s.DB.Checked(func(v *store.View) error {
		if _, err := p.look(v); err != nil {
			return err
		}
		for _, n := range more {
			if no := n(v, r, p.user); no != nil {
				p.refused = no
				return no
			}
		}
		return nil
	})
}

// still looks once more whether the request may be made, just before something is done that
// is not saved in the database (a unit is asked for it). With false the handler returns:
// the refusal is answered for it.
func (s *Server) still(r *http.Request, more ...need) bool {
	err := errors.New("")
	db := s.saving(r, more...)
	db.View(func(v *store.View) { err = db.Check(v) })
	return err == nil
}

// --- The rights ---

// rootNeed is a level on Root.
func rootNeed(level rights.Level) need {
	return func(v *store.View, _ *http.Request, me string) *noRight {
		if rights.LevelOn(v, me, v.Meta().RootID) < level {
			return &noRight{http.StatusForbidden, "this needs " + level.String() + " rights on Root"}
		}
		return nil
	}
}

// branchNeed is the right to manage a branch: the one given, or ("") the one the path names.
func branchNeed(id string) need {
	return func(v *store.View, r *http.Request, me string) *noRight {
		id := id
		if id == "" {
			id = r.PathValue("id")
		}
		if _, ok := v.Branch(id); !ok {
			return notThere
		}
		switch rights.LevelOn(v, me, id) {
		case rights.None:
			return notThere
		case rights.Admin:
			return nil
		}
		return &noRight{http.StatusForbidden, "this needs administrator rights on the branch"}
	}
}

// deviceNeed is the right to manage the device the path names.
func deviceNeed(v *store.View, r *http.Request, me string) *noRight {
	switch rights.DeviceLevel(v, me, r.PathValue("id")) { // None for one that is not there
	case rights.None:
		return notThere
	case rights.Admin:
		return nil
	}
	return &noRight{http.StatusForbidden, "this needs administrator rights on the device's branch"}
}

// deviceSeen is the right to see the device the path names (what moving it needs beside
// depends on where to: rights.MoveDevice).
func deviceSeen(v *store.View, r *http.Request, me string) *noRight {
	if rights.DeviceLevel(v, me, r.PathValue("id")) == rights.None {
		return notThere
	}
	return nil
}

// anyBranchNeed is the right to manage some branch.
func anyBranchNeed(v *store.View, _ *http.Request, me string) *noRight {
	if len(scopesFor(v, scopeOf(v, me))) == 0 {
		return &noRight{http.StatusForbidden, "this needs administrator rights on a branch"}
	}
	return nil
}

// constNeed is the right to manage the constellation the path names.
func constNeed(v *store.View, r *http.Request, me string) *noRight {
	c, seen := constOf(v, scopeOf(v, me), r.PathValue("id"))
	switch {
	case !seen:
		return notThere
	case !tags.MayManage(v, me, c.Scope):
		return &noRight{http.StatusForbidden, "this needs administrator rights on the constellation's branch"}
	}
	return nil
}

// portNeed is the right to manage the port the path names, now: 404 for what the person may
// not see, 403 with the reason otherwise, 503 when mothership reaches no unit.
func (s *Server) portNeed(v *store.View, r *http.Request, me string) *noRight {
	t, ok := s.targetOn(v, r, me, false)
	switch {
	case !ok:
		return notThere
	case t.offer.Level == mpolicy.None:
		return &noRight{http.StatusForbidden, t.offer.Why}
	case s.Units == nil:
		return &noRight{http.StatusServiceUnavailable, "mothership reaches no unit"}
	}
	if ok, why := canManage(t, s.Reg.Live(t.device.ID)); !ok {
		return &noRight{http.StatusForbidden, why}
	}
	return nil
}

// ackNeed is the right to acknowledge the alerts of a device's port ("" and 0: mothership's
// own).
func (s *Server) ackNeed(device string, port int, usb string) need {
	return func(v *store.View, _ *http.Request, me string) *noRight {
		var level rights.Level
		if device == "" {
			level = rights.LevelOn(v, me, v.Meta().RootID)
		} else if level = rights.DeviceLevel(v, me, device); level == rights.None {
			return notThere
		}
		if ok, why := s.mayAckNow(device, port, usb, level); !ok {
			return &noRight{http.StatusForbidden, why}
		}
		return nil
	}
}

// laterAnswer keeps an answer, its headers too, until send.
type laterAnswer struct {
	w      http.ResponseWriter
	h      http.Header
	status int
	body   bytes.Buffer
}

func (a *laterAnswer) Header() http.Header { return a.h }

func (a *laterAnswer) WriteHeader(status int) {
	if a.status == 0 {
		a.status = status
	}
}

func (a *laterAnswer) Write(p []byte) (int, error) {
	a.WriteHeader(http.StatusOK)
	return a.body.Write(p)
}

func (a *laterAnswer) send() {
	maps.Copy(a.w.Header(), a.h)
	if a.body.Len() > 0 {
		a.w.Header().Set("Content-Length", strconv.Itoa(a.body.Len()))
	}
	if a.status != 0 {
		a.w.WriteHeader(a.status)
	}
	if a.body.Len() > 0 {
		a.w.Write(a.body.Bytes())
	}
}
