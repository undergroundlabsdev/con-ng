// SPDX-License-Identifier: GPL-2.0-only

package linkserver

import (
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/userdb"
	"con-ng/console/internal/pushed"
	"con-ng/console/internal/refusal"
)

// The users that mothership gives to units (docs/superpowers/specs/2026-12-25-pushed-users-design.md):
// a list for each unit whose key a person accepted, encrypted for that key and signed, sent when its
// content is not that of the list the unit has. It is one more document of push.

// Variables so that tests can shorten them.
var (
	usersWait  = 2 * time.Second // after a change, for more; and the least between two looks at a unit
	usersTouch = time.Minute     // between two changes made only to raise the position, for one unit
)

// leastBytes is the least a unit may say that it takes: a list without anybody fits.
const leastBytes = 4096

// errNotNow: what a document was made for no longer holds; what came instead is looked at next.
var errNotNow = errors.New("not to be sent any more")

func (s *Server) usersWord() string {
	if !s.Users {
		return ""
	}
	return " " + link.CanUsers
}

// usersSaid is the last users-key of a link. liveLink.mu guards it.
type usersSaid struct {
	n    int // how many came
	key  link.UsersKey
	hash string // of its key
	err  error  // it counts for nothing
	wake chan struct{}
}

// takeUsersKey takes a users-key, from a unit that said in its hello that it knows the users.
func (s *Server) takeUsersKey(l *liveLink, m link.Msg) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !s.Users || !l.can[link.CanUsers] || !l.can["db"] {
		return
	}
	k, err := link.ReadUsersKey(m)
	if err == nil && k.On && (len(k.Key) != pushed.PublicSize || k.Bytes < leastBytes) {
		k, err = link.UsersKey{}, errors.New("its key or its limits are not those of a unit")
	}
	u := &l.users
	k.Users, k.Bytes = min(k.Users, 1000), min(k.Bytes, pushed.MostList)
	u.n, u.key, u.err, u.hash = u.n+1, k, err, ""
	if k.On {
		h := pushed.KeyHash(k.Key)
		u.hash = hex.EncodeToString(h[:])
	}
	select {
	case u.wake <- struct{}{}:
	default: // it is awake already
	}
}

// usersLooks is the last look at the database for the lists, shared by all links.
type usersLooks struct {
	mu      sync.Mutex
	last    *userdb.Look
	n       int                  // how many were made, for tests
	touched map[string]time.Time // by device: when touch last made a change
	making  func()               // for tests: called when a list was sealed, before it is sent
}

// usersLook is the database as it is now, read once for each change of it.
func (s *Server) usersLook() *userdb.Look {
	u := &s.users
	u.mu.Lock()
	defer u.mu.Unlock()
	s.DB.View(func(v *store.View) {
		if u.last == nil || u.last.Seq != v.Seq() {
			u.last = userdb.See(v)
			u.n++
		}
	})
	return u.last
}

// touch makes a change that changes nothing, so that the next list has a higher position than the
// unit's: at most one a minute for a unit, which may name other limits all the time. It gives how
// long to wait before it can.
func (s *Server) touch(deviceID string) (time.Duration, error) {
	u := &s.users
	u.mu.Lock()
	wait := usersTouch - time.Since(u.touched[deviceID])
	if wait <= 0 {
		if u.touched == nil {
			u.touched = map[string]time.Time{}
		}
		u.touched[deviceID] = time.Now()
	}
	u.mu.Unlock()
	if wait > 0 {
		return wait, nil
	}
	return 0, s.DB.Update("users", func(tx *store.Tx) error {
		d, ok := tx.Device(deviceID)
		if !ok {
			return nil
		}
		return tx.Put(d)
	})
}

// usersPush is the users' part of one link's push.
type usersPush struct {
	s        *Server
	l        *liveLink
	deviceID string
	o        offering
	doc      *document
	seen     usersSaid      // the users-key it has looked at
	at       time.Time      // when to look again; zero: nothing to look at
	looked   time.Time      // the last look
	t        *time.Timer    // for at
	state    registry.Users // as last told
}

func (s *Server) usersFor(deviceID string, l *liveLink, o offering) *usersPush {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.users.wake == nil {
		l.users.wake = make(chan struct{}, 1)
	}
	return &usersPush{s: s, l: l, deviceID: deviceID, o: o,
		doc: &document{kind: link.DBKindUsers, what: "list of users", final: finalForUsers}}
}

// finalForUsers says which refusals of a list are of the list itself. "Older" is not: the unit then
// says again which one it has.
func finalForUsers(reason string) bool {
	for _, e := range []error{pushed.ErrLength, pushed.ErrForm, pushed.ErrKey, pushed.ErrSignature, pushed.ErrOpen, pushed.ErrList} {
		if strings.HasPrefix(reason, e.Error()) {
			return true
		}
	}
	return finalRefusal(reason) && !strings.HasPrefix(reason, "older ")
}

func (p *usersPush) stop() {
	p.doc.stop()
	if p.t != nil {
		p.t.Stop()
	}
}

func (p *usersPush) said() <-chan struct{} { return p.l.users.wake }

// changed: the database did. More may follow at once.
func (p *usersPush) changed() { p.lookAt(time.Now().Add(usersWait)) }

func (p *usersPush) lookAt(t time.Time) {
	if p.at.IsZero() || t.Before(p.at) {
		p.at = t
	}
}

// timer is when the next look or the next try is due.
func (p *usersPush) timer() <-chan time.Time {
	at := p.at
	if d := p.doc; d.retry != nil && (at.IsZero() || d.until.Before(at)) {
		at = d.until
	}
	if at.IsZero() {
		return nil
	}
	if p.t != nil {
		p.t.Stop()
	}
	p.t = time.NewTimer(time.Until(at))
	return p.t.C
}

// tell keeps for the pages where the unit stands, and logs what is new and needs a person.
func (p *usersPush) tell(unit string, u registry.Users) {
	if u.State != p.state.State || u.Why != p.state.Why || u.Key != p.state.Key {
		switch u.State {
		case registry.UsersUnread:
			p.s.logf("%sno list of users is made: %s", unit, u.Why)
		case registry.UsersWaiting:
			p.s.logf("%sno list of users is made: its key %s is not accepted", unit, u.Key[:32])
		case registry.UsersSending:
			if u.Why != "" {
				p.s.logf("%sno list of users is made: %s", unit, u.Why)
			}
		case registry.UsersHeld:
			p.s.logf("%sno list of users is sent: %s", unit, u.Why)
		}
	}
	p.state = u
	wait := ""
	switch u.State {
	case registry.UsersWaiting:
		wait = "its key for the users waits to be accepted: compare it, then accept it on the Users page"
	case registry.UsersHeld:
		wait = "no users are sent to it: " + u.Why + ". See the Users page"
	}
	if d := p.s.Own.UsersWait(p.deviceID, wait); d > 0 {
		p.lookAt(time.Now().Add(d))
	}
	p.s.Reg.SetUsers(p.deviceID, p.l.conn, u)
}

var heldWhy = map[userdb.Hold]string{
	userdb.Restored:     "it has a list that this database did not make (was mothership restored from a backup?)",
	userdb.NewerPrimary: "a newer primary has made its list",
	userdb.Broken:       "it reports a list that cannot be replaced: turn the switch off and on on this unit",
}

// step looks at the unit if that is due, and sends its list if it needs one. unit starts the log's
// lines. It returns as offer does.
func (p *usersPush) step(unit string) (bool, error) {
	p.l.mu.Lock()
	said := p.l.users
	p.l.mu.Unlock()
	if said.n == 0 {
		p.at = time.Time{}
		return false, nil
	}
	if said.n != p.seen.n {
		p.lookAt(p.looked.Add(usersWait))
	}
	if d := p.doc; d.retry != nil && !time.Now().Before(d.until) {
		d.retry.Stop()
		d.retry, d.due = nil, true
		p.lookAt(time.Now())
	}
	if p.at.IsZero() || time.Now().Before(p.at) {
		return false, nil
	}
	p.at, p.looked = time.Time{}, time.Now()
	if !reflect.DeepEqual(said.key, p.seen.key) {
		p.doc.forget() // what was tried is decided anew
	}
	p.seen = said
	u := registry.Users{State: registry.UsersOff, Key: said.hash, Have: said.key.Have}
	switch {
	case said.err != nil:
		u.State, u.Why = registry.UsersUnread, said.err.Error()
	case said.key.On:
		return p.look(unit, said, u)
	}
	p.doc.forget()
	p.s.Own.UsersLeftOut(p.deviceID, 0, 0)
	p.tell(unit, u)
	return false, nil
}

func (p *usersPush) look(unit string, said usersSaid, u registry.Users) (bool, error) {
	s, d := p.s, p.doc
	k := s.usersLook()
	at, ok := k.Unit(p.deviceID)
	if !ok {
		return false, nil // removed: the link ends
	}
	if at.Key != said.hash {
		u.State = registry.UsersWaiting
		d.forget()
		p.tell(unit, u)
		return false, nil
	}
	if k.Run == "" {
		// Nothing was written since the start. Without a run of its own a database put back from a
		// backup would not be told from the one before, so there is no list until there is one.
		if _, err := s.DB.Run(); err != nil {
			u.State, u.Why = registry.UsersSending, "the database cannot be written: "+err.Error()
			d.forget()
			p.tell(unit, u)
			p.lookAt(time.Now().Add(usersTouch))
			return false, nil
		}
		p.lookAt(time.Now())
		return false, nil // the look is made anew
	}
	list, left := k.List(p.deviceID, pushed.Limits{Users: said.key.Users, Bytes: said.key.Bytes})
	hash, err := list.ContentHash()
	if err != nil {
		return false, err
	}
	u.Count, u.LeftOut = len(list.Users), left
	if d := s.Own.UsersLeftOut(p.deviceID, left, left+len(list.Users)); d > 0 {
		p.lookAt(time.Now().Add(d))
	}
	have := said.key.Have
	d.held = ""
	if have != nil {
		d.held = have.Hash
	}
	if d.held == hash {
		u.State = registry.UsersCurrent
		d.forget()
		p.tell(unit, u)
		return false, nil
	}
	h := pushed.Header{Generation: k.Generation, Epoch: at.Epoch, Position: k.Seq}
	if n, err := hex.Decode(h.Run[:], []byte(k.Run)); err != nil || n != len(h.Run) {
		return false, fmt.Errorf("the database's run is %q", k.Run)
	}
	if have != nil {
		if why := k.Held(p.deviceID, *have); why != userdb.Free {
			u.State, u.Why = registry.UsersHeld, heldWhy[why]
			d.forget()
			p.tell(unit, u)
			return false, nil
		}
		if have.Generation == h.Generation && have.Epoch == h.Epoch && have.Position == h.Position {
			// Other content at the same place: only its limits changed.
			wait, err := s.touch(p.deviceID)
			if err != nil {
				s.logf("%sthe list of users: %v", unit, err)
				wait = usersTouch
			}
			p.lookAt(time.Now().Add(max(wait, usersWait)))
			u.State = registry.UsersSending
			p.tell(unit, u)
			return false, nil
		}
	}
	u.State = registry.UsersSending
	if hash == d.tried && !d.due {
		u.State, u.Why = p.state.State, p.state.Why // refused, and nothing is new
	}
	p.tell(unit, u)
	var why string
	ended, err := s.offer(p.o, d, unit, k.Seq, hash, false, func() ([]byte, error) {
		list.Made = userdb.MadeAt(s.now())
		b, err := list.Encode()
		if err != nil {
			return nil, err
		}
		block, err := pushed.Seal(s.CA, said.key.Key, h, b)
		clear(b)
		if err != nil {
			why = err.Error()
			s.logf("%sthe list of users: %v", unit, err)
			return nil, errNotNow
		}
		if s.users.making != nil {
			s.users.making()
		}
		if !p.stillFor(said.hash) {
			p.lookAt(time.Now().Add(usersWait))
			return nil, errNotNow
		}
		return link.EncodeUsers(block), nil
	})
	if ended || err != nil {
		return ended, err
	}
	switch {
	case why != "": // the key is none
		u.State, u.Why = registry.UsersRefused, why
	case d.held == hash:
		u.State, u.Have = registry.UsersCurrent, &link.UsersHave{Generation: h.Generation, Epoch: h.Epoch, Run: k.Run, Position: k.Seq, Hash: hash}
		p.l.mu.Lock()
		if p.l.users.n == said.n { // else the unit has said something since
			p.l.users.key.Have = u.Have
		}
		p.l.mu.Unlock()
	case d.tried == hash && u.State == registry.UsersSending:
		u.State, u.Why = registry.UsersRefused, refusal.Clip(d.why)
	}
	p.tell(unit, u)
	return false, nil
}

// stillFor says whether the key with this hash is still the one that the unit offers and that is
// accepted for it.
func (p *usersPush) stillFor(hash string) bool {
	p.l.mu.Lock()
	offered := p.l.users.hash
	p.l.mu.Unlock()
	accepted := ""
	p.s.DB.View(func(v *store.View) {
		if d, ok := v.Device(p.deviceID); ok {
			accepted = d.UsersKey
		}
	})
	return offered == hash && accepted == hash
}
