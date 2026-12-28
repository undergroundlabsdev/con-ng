// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/userdb"
	"con-ng/console/internal/pushed"
)

// The units and the users that mothership gives them, on the pages (the design of the users given to
// units, sections 2, 4 and 5): the units that wait for a person, on the Users page of Root's admins,
// and where a unit stands, on its own page.

// waitingMost is how many units the page lists at once: a form has room for no more.
const waitingMost = 200

// waitingUnit is a unit that waits for a person.
type waitingUnit struct {
	ID, Name, Branch, Joined string
	Key                      string // as people compare it
	Replaces                 bool   // another key was accepted before
	Why                      string // held: why
	Shown                    string // what the form carries: the whole hash, or the whole report; "": nothing can be done here
}

// shortKey is a key's fingerprint as the unit's own page shows it: the first 32 digits.
func shortKey(hash string) string {
	var parts []string
	for h := hash[:min(len(hash), 32)]; h != ""; h = h[min(len(h), 4):] {
		parts = append(parts, h[:min(len(h), 4)])
	}
	return strings.Join(parts, " ")
}

func joinedText(d store.Device) string {
	if d.Joined == 0 {
		return "not recorded"
	}
	return stamp(time.Unix(d.Joined, 0))
}

// reportText is the list that a unit reports, for a form.
func reportText(h *link.UsersHave) string {
	if h == nil {
		return ""
	}
	b, _ := json.Marshal(h)
	return string(b)
}

// waitingUnits are the linked units whose key waits to be accepted, and those that are held.
func (s *Server) waitingUnits(v *store.View) (keys, held []waitingUnit) {
	gen := v.Meta().Generation
	for _, id := range s.Reg.UsersWait() {
		d, ok := v.Device(id)
		live := s.Reg.Live(id)
		if !ok || !live.Online || live.Users == nil {
			continue
		}
		u := waitingUnit{ID: id, Name: d.Name, Branch: pathText(v, d.Branch), Joined: joinedText(d), Key: shortKey(live.Users.Key)}
		switch live.Users.State {
		case registry.UsersWaiting:
			u.Replaces, u.Shown = d.UsersKey != "", live.Users.Key
			keys = append(keys, u)
		case registry.UsersHeld:
			u.Why = live.Users.Why
			if h := live.Users.Have; h != nil && userdb.CanSend(gen, *h) {
				u.Shown = reportText(h)
			}
			held = append(held, u)
		}
	}
	byName := func(a, b waitingUnit) int { return strings.Compare(a.Name, b.Name) }
	slices.SortFunc(keys, byName)
	slices.SortFunc(held, byName)
	return keys, held
}

// settle makes one change for the units ticked in the form, each with what was shown of it ("ID
// SHOWN"): one decides for each by itself whether it still is so. Nobody's trouble stops the others.
func (s *Server) settle(r *http.Request, me string, one func(tx *store.Tx, d store.Device, u registry.Users, shown string) error) (done, left []string, err error) {
	picks := r.PostForm["unit"]
	if len(picks) == 0 {
		return nil, nil, badForm("Tick a unit first.")
	}
	none := conflict("")
	err = s.saving(r).Update(me, func(tx *store.Tx) error {
		done, left = nil, nil
		for _, p := range picks {
			id, shown, _ := strings.Cut(p, " ")
			d, ok := tx.Device(id)
			if !ok {
				left = append(left, "a unit that was removed")
				continue
			}
			err := errors.New("it is offline now")
			if live := s.Reg.Live(id); live.Online && live.Users != nil {
				err = one(tx, d, *live.Users, shown)
			}
			if err != nil {
				left = append(left, d.Name+": "+err.Error())
				continue
			}
			done = append(done, d.Name)
		}
		if len(done) == 0 {
			return none
		}
		return nil
	})
	if err == none {
		err = nil
	}
	return done, left, err
}

// settled answers such a form.
func (s *Server) settled(w http.ResponseWriter, r *http.Request, me, what string, done, left []string, err error) {
	if err == nil && len(done) == 0 {
		err = conflict("Nothing was changed. " + strings.Join(left, "; ") + ".")
	}
	if err != nil {
		s.adminView(w, statusOf(err), me, "users", err.Error())
		return
	}
	n := pageNote{notice: what + ": " + strings.Join(done, ", ") + "."}
	if len(left) > 0 {
		n.err = "Not done for " + strings.Join(left, "; ") + "."
	}
	s.setNote(me, usersNote, n)
	s.logf("web: %s: %s (by %s from %s)", what, strings.Join(done, ", "), s.nameOf(me), addrOf(r))
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

const usersNote = "users" // the Users page's key among the flashes

// acceptKeys is POST /users/units/accept: from now on these units get the lists of their users,
// each for the very key that was shown, if the unit still offers that one.
func (s *Server) acceptKeys(w http.ResponseWriter, r *http.Request, me string) {
	err := form(w, r)
	var done, left []string
	if err == nil {
		done, left, err = s.settle(r, me, func(tx *store.Tx, d store.Device, u registry.Users, shown string) error {
			switch {
			case u.State != registry.UsersWaiting:
				return errors.New("its key does not wait to be accepted any more")
			case len(shown) != 96 || shown != u.Key:
				return errors.New("the key has changed, look again") // or the form has less than the whole hash
			}
			d.UsersKey = shown
			return tx.Put(d)
		})
	}
	s.settled(w, r, me, "Keys accepted for the users of", done, left, err)
}

// sendAnyway is POST /users/units/send: held units get their lists all the same.
func (s *Server) sendAnyway(w http.ResponseWriter, r *http.Request, me string) {
	err := form(w, r)
	var done, left []string
	if err == nil {
		done, left, err = s.settle(r, me, func(tx *store.Tx, d store.Device, u registry.Users, shown string) error {
			switch {
			case u.State != registry.UsersHeld || u.Have == nil:
				return errors.New("it is not held any more")
			case shown != reportText(u.Have):
				return errors.New("it reports another list now, look again")
			}
			return userdb.SendAnyway(tx, d.ID, *u.Have)
		})
	}
	s.settled(w, r, me, "The list of this database is sent to", done, left, err)
}

// unitUsersText is where a unit stands with mothership's users, in one line for its page.
func unitUsersText(d store.Device, live registry.Live) string {
	u := live.Users
	switch {
	case live.Hello == nil:
		return "not known until it links"
	case !has(live.Hello.Can, link.CanUsers):
		return "this unit's version does not know users"
	case !live.Online && (d.UsersKey == "" || u == nil || u.State == registry.UsersOff):
		return "offline: not known until it links"
	case !live.Online:
		return "offline since " + stamp(live.Since) + "; it may have an older list"
	case u == nil:
		return "it has not said yet"
	}
	s := ""
	switch u.State {
	case registry.UsersOff:
		return "not switched on (on the unit: Settings, Mothership)"
	case registry.UsersUnread:
		return "none are sent: " + u.Why
	case registry.UsersWaiting:
		return "waits for its key " + shortKey(u.Key) + " to be accepted, on the Users page"
	case registry.UsersHeld:
		return "held: " + u.Why
	case registry.UsersCurrent:
		s = fmt.Sprintf("%d, up to date", u.Count)
	case registry.UsersRefused:
		s = "sent, not taken: " + u.Why
	default:
		if s = "being sent"; u.Why != "" {
			s = "none are sent now: " + u.Why
		}
	}
	if u.LeftOut > 0 {
		s += fmt.Sprintf("; %d more than it takes are left out", u.LeftOut)
	}
	return s
}

// unitPerson is somebody who can log in on a unit directly.
type unitPerson struct{ Name, Level, How string }

// unitPeople are the people in a unit's list as it would be made now, however many it takes: nobody
// while no key of it is accepted.
func unitPeople(v *store.View, d store.Device) []unitPerson {
	if d.UsersKey == "" {
		return nil
	}
	l, _ := userdb.See(v).List(d.ID, pushed.Limits{Users: pushed.MostNumber, Bytes: 1 << 30})
	var out []unitPerson
	for _, u := range l.Users {
		how := "only through a login server of the unit"
		switch {
		case u.Hash != "" && len(u.Keys) > 0:
			how = "password, SSH key"
		case u.Hash != "":
			how = "password"
		case len(u.Keys) > 0:
			how = "SSH key"
		}
		level := u.Level
		if level == pushed.Admin {
			level = "administrator"
		}
		out = append(out, unitPerson{u.Name, level, how})
	}
	slices.SortFunc(out, func(a, b unitPerson) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// reaches says where somebody with these groups may be in a unit's list: the offline units, which have
// what was before until they link, and all units where he is an administrator.
func (s *Server) reaches(v *store.View, u store.User) (offline, admin []string) {
	tree := rights.NewTree(v)
	for _, d := range v.Devices() {
		if d.UsersKey == "" {
			continue
		}
		level := userdb.Level(tree.Level(u.Groups, d.Branch))
		if level == "" {
			continue
		}
		if !s.Reg.Live(d.ID).Online {
			offline = append(offline, d.Name)
		}
		if level == pushed.Admin {
			admin = append(admin, d.Name)
		}
	}
	slices.Sort(offline)
	slices.Sort(admin)
	return offline, admin
}

func (s *Server) reachesOf(userID string) (u store.User, offline, admin []string) {
	s.DB.View(func(v *store.View) {
		var ok bool
		if u, ok = v.User(userID); ok {
			offline, admin = s.reaches(v, u)
		}
	})
	return u, offline, admin
}

// names lists some of many.
func names(all []string) string {
	if n := len(all) - 30; n > 0 {
		return strings.Join(all[:30], ", ") + fmt.Sprintf(" and %d more", n)
	}
	return strings.Join(all, ", ")
}

// stillThere says after a change that offline units have what was before; "" when none has.
func stillThere(offline []string, what string) string {
	if len(offline) == 0 {
		return ""
	}
	return "These units are offline and " + what + " until they link: " + names(offline) + "."
}

const (
	oldPassword = "still take the old password"
	oldKeys     = "still take the old keys"
	oldPerson   = "still let this user in"
)
