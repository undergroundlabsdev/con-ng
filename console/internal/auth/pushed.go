// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"

	"con-ng/console/internal/safefile"
)

// The users that mothership gives the unit (design: docs/superpowers/specs/
// 2026-12-25-pushed-users-design.md) are a second list behind the unit's own: Lookup and Check look
// there when the unit has no user of the name. The unit's own always wins, whole: nothing of
// mothership's user of that name is used. Whatever manages users (Users, Stored, HasAdmin, the last
// administrator, the backup) knows the unit's own only.

// PushedFile is where the service keeps the list it opened and checked, in memory only, for its own
// next start and for root's half, which writes the accounts.
const PushedFile = "/run/con-ng/pushed/users.json"

// PushedUID is what a user's number is added to for the uid: above the unit's own users, and always
// the same person's, on every unit.
const PushedUID = 10000

// MostPushedNumber is the highest number (PushedUser.Number).
const MostPushedNumber = 50000

// The levels mothership gives a person on a unit.
const (
	LevelViewer   = "viewer"
	LevelOperator = "operator"
	LevelManager  = "manager" // manages the ports, and is never more than an ordinary user
	LevelAdmin    = "admin"
)

// PushedUser is one person in the list. Hash is left out if there is none that may be sent.
type PushedUser struct {
	ID     string   `json:"id"`
	Number int      `json:"n"`
	Name   string   `json:"name"`
	Level  string   `json:"level"`
	Hash   string   `json:"hash,omitempty"`
	Keys   []string `json:"keys,omitempty"` // type and key, no comment
}

// Pushed is the second list, as the unit uses it.
type Pushed struct {
	From   string       `json:"mothership"` // its name
	Admins bool         `json:"admins"`     // the unit's switch: its administrators are administrators here too
	Users  []PushedUser `json:"users"`
	// List is which list it is, for the service's next start (package pushkeep).
	List *PushedList `json:"list,omitempty"`
	// NotOpen: the switch is on, but the list is not open (yet, or it cannot be opened).
	NotOpen bool `json:"-"`
	// Most is the most that people of mothership get here on the serial ports and on the systems (the
	// unit's settings), asked at each lookup. It must not ask the store. Nil: nothing.
	Most func() (ports, systems Level) `json:"-"`
}

// PushedList says of a list which one it is: the key it was for (the SHA-384 of the unit's public
// key), where it stands in mothership's order, its content's hash, and whether its block is stored.
type PushedList struct {
	Key        string `json:"key"`
	Generation uint64 `json:"generation"`
	Epoch      uint64 `json:"epoch"`
	Run        string `json:"run"`
	Position   uint64 `json:"position"`
	Hash       string `json:"hash"`
	Made       string `json:"made,omitempty"`
	Stored     bool   `json:"stored"`
}

// PushedState says how the second list stands.
type PushedState int

const (
	PushedOff     PushedState = iota // the unit takes no users from mothership
	PushedNotOpen                    // it does, but who they are is not known now
	PushedOpen
)

// pushedList is the list in use.
type pushedList struct {
	Pushed
	by map[string]int // name: its place in Users
}

// SetPushed puts a list in the place of the one in use; nil: there is none. It holds from the next
// lookup on. The keys are not kept: only the accounts need them.
func (s *Store) SetPushed(p *Pushed) {
	var l *pushedList
	if p != nil {
		l = &pushedList{Pushed: *p, by: make(map[string]int, len(p.Users))}
		l.Users = make([]PushedUser, len(p.Users))
		for i, u := range p.Users {
			u.Keys = nil
			l.Users[i], l.by[u.Name] = u, i
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pushed = l
}

// PushedState is how the second list stands.
func (s *Store) PushedState() PushedState {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.pushed == nil:
		return PushedOff
	case s.pushed.NotOpen:
		return PushedNotOpen
	}
	return PushedOpen
}

// PushedNames are the people of the list in use: name to permanent id.
func (s *Store) PushedNames() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := map[string]string{}
	if s.pushed != nil {
		for _, u := range s.pushed.Users {
			m[u.Name] = u.ID
		}
	}
	return m
}

// FromMothership says whether the user who counts by that name is one that mothership gave.
func (s *Store) FromMothership(name string) bool {
	u, ok := s.Lookup(name)
	return ok && u.PushedID != ""
}

// PushedMark is what follows such a user's name in the activity record.
const PushedMark = " (from mothership)"

// Of is audit.Audit's: PushedMark for such a user, else "".
func (s *Store) Of(name string) string {
	if s.FromMothership(name) {
		return PushedMark
	}
	return ""
}

// ViaOf is how such a user is on a port: "ssh, user from mothership". ("mothership" alone is who
// comes through mothership.)
func (s *Store) ViaOf(name, via string) string {
	if s.FromMothership(name) {
		return via + ViaPushed
	}
	return via
}

const ViaPushed = ", user from mothership"

// AlsoPushed says whether mothership too has a user called name with a right on this unit, and the
// mothership's name: that user counts as soon as the unit's own is gone.
func (s *Store) AlsoPushed(name string) (mothership string, also bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pushed == nil {
		return "", false
	}
	_, also = s.pushed.by[name]
	return s.pushed.From, also
}

// AlsoPushedText is what a person is told of it before, or after, the unit's own user is removed.
func AlsoPushedText(mothership, name string) string {
	return fmt.Sprintf("mothership %s also has a user %s with a right on this unit; it will count from then on", mothership, name)
}

// user is the person called name as a user of the unit, with the rights of now. Called with the
// store's mu held.
func (l *pushedList) user(name string) (User, bool) {
	if l == nil || l.NotOpen {
		return User{}, false
	}
	i, ok := l.by[name]
	if !ok {
		return User{}, false
	}
	var ports, systems Level
	if l.Most != nil {
		ports, systems = l.Most()
	}
	return l.Users[i].user(l.From, l.Admins, ports, systems), true
}

// user is u as a user of the unit. It starts from no right at all: a list that is nil would be "all
// ports".
func (u PushedUser) user(from string, admins bool, ports, systems Level) User {
	out := User{Name: u.Name, Hash: u.Hash, Role: RoleUser, UID: PushedUID + u.Number, Keys: u.Keys,
		Ports: []int{}, From: from, PushedID: u.ID}
	want, wantSystems := None, None
	switch u.Level {
	case LevelViewer:
		want, wantSystems = Watch, Watch
	case LevelOperator:
		want, wantSystems = Use, Use
	case LevelManager, LevelAdmin: // a system is managed on the unit only
		want, wantSystems = Manage, Use
		if u.Level == LevelAdmin && admins {
			out.Role = RoleAdmin
		}
	}
	all := func() []int {
		l := make([]int, MaxPorts)
		for i := range l {
			l[i] = i + 1
		}
		return l
	}
	switch min(want, ports) {
	case Watch:
		out.Watch = all()
	case Use:
		out.Ports = all()
	case Manage:
		out.Manage = all()
	}
	if l := min(wantSystems, systems); l > None {
		out.Systems = make(map[string]string, LastSystem-FirstSystem+1)
		for n := FirstSystem; n <= LastSystem; n++ {
			out.Systems[strconv.Itoa(n)] = l.String()
		}
	}
	return out
}

// Accounts are the people of the list as users with their keys, for the system's accounts, by
// number; but not those whose name is one of own, the unit's own users.
func (p *Pushed) Accounts(own []User) []User {
	names := make(map[string]bool, len(own))
	for _, u := range own {
		names[u.Name] = true
	}
	out := make([]User, 0, len(p.Users))
	for _, u := range p.Users {
		if !names[u.Name] {
			out = append(out, u.user(p.From, p.Admins, None, None))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UID < out[j].UID })
	return out
}

// Same says whether two looks at a name found the same person: the uid, and for one from
// mothership the permanent id, since after a restore there a number may be somebody else's.
func (u User) Same(o User) bool { return u.UID == o.UID && u.PushedID == o.PushedID }

// Stamp is what a web session is bound to: the person, and the password. The hash alone would be
// the same for all who have none.
func (u User) Stamp() string {
	who := u.PushedID
	if who == "" {
		who = strconv.Itoa(u.UID)
	}
	return who + ":" + u.Hash
}

// HasOwnAdmin says whether the unit has an administrator of its own with a password of his own:
// neither the factory one nor one still to be changed. Without one, people from mothership are not
// let in. (It takes a password check for each administrator.)
func (s *Store) HasOwnAdmin() bool {
	s.mu.Lock()
	s.refresh()
	list := make([]User, 0, len(s.list))
	for _, u := range s.list {
		list = append(list, u)
	}
	s.mu.Unlock()
	for _, u := range list {
		if u.Role == RoleAdmin && u.Hash != "" && !u.MustChange && !VerifyPassword(u.Hash, DefaultPassword) {
			return true
		}
	}
	return false
}

// WritePushed keeps the list at path (PushedFile).
func WritePushed(path string, p *Pushed) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return safefile.Write(path, append(b, '\n'), 0o600)
}

// ReadPushed reads what WritePushed kept; nil if there is none.
func ReadPushed(path string) (*Pushed, error) {
	b, err := safefile.Read(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p Pushed
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &p, nil
}
