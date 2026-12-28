// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/safefile"
)

// Rights from the login server (off unless set): what a TACACS+ or RADIUS server says a
// user may do stands in place of the user's own role and ports on the unit. The unit keeps
// what the server said last (RightsFile, not in a backup) and bounds it each time it is
// used (Rule), so that a change of the bounds holds at once.

// RightsFile is the grants' file, beside the users'.
const RightsFile = "user-rights.json"

// Rights is what a server gives a user. The zero value is no right at all.
type Rights struct {
	Admin  bool  `json:"admin,omitempty"`
	Use    []int `json:"use,omitempty"` // serial ports and systems, by number
	Watch  []int `json:"watch,omitempty"`
	Manage []int `json:"manage,omitempty"`
}

// Rule is the administrator's setting: whether a server gives rights, and at most which.
type Rule struct {
	On    bool   `json:"on"`
	Admin bool   `json:"admin"` // a server may make administrators
	Level string `json:"level"` // the most it may give on a port: watch, use or manage
	Ports string `json:"ports"` // the ports it may give (ParsePorts, or NoPorts)
	// Except are the users who keep the unit's own rights whatever a server says: at least
	// one administrator, or a server that sends nothing would leave the unit with none.
	Except []string `json:"except"`
}

// DefaultRule is what the setting starts from: off; no administrators, no managing.
func DefaultRule() Rule { return Rule{Level: "use", Ports: "all", Except: []string{}} }

// LeastRule is the rule while the setting cannot be read: a user with rights from a server
// has none.
func LeastRule() *Rule { return &Rule{On: true, Level: "watch"} }

// NoPorts is a rule's Ports with no port in it.
const NoPorts = "none"

// NoMoreThan says whether r gives no higher a level than o.
func (r Rule) NoMoreThan(o Rule) bool { return systemLevels[r.Level] <= systemLevels[o.Level] }

// PortsText writes a sorted list of ports and systems as a rule has it.
func PortsText(ns []int) string {
	if len(ns) == 0 {
		return NoPorts
	}
	if len(ns) >= MaxPorts && ns[MaxPorts-1] == MaxPorts {
		all := "all"
		if len(ns) > MaxPorts {
			all += "," + portRanges(ns[MaxPorts:])
		}
		return all
	}
	return portRanges(ns)
}

// Validate says whether the rule can be used.
func (r Rule) Validate() error {
	if _, ok := systemLevels[r.Level]; !ok {
		return fmt.Errorf("the most a server may give is watch, use or manage, not %q", r.Level)
	}
	if _, err := ParsePorts(r.Ports); err != nil && r.Ports != NoPorts {
		return fmt.Errorf("the ports a server may give: %w", err)
	}
	if len(r.Except) == 0 {
		return errors.New("name at least one administrator who keeps the unit's own rights")
	}
	if len(r.Except) > 16 {
		return errors.New("at most 16 users who keep the unit's own rights")
	}
	for i, n := range r.Except {
		if !ValidName(n) || slices.Contains(r.Except[:i], n) {
			return fmt.Errorf("users who keep the unit's own rights: %q is not a user name, or is there twice", n)
		}
	}
	return nil
}

// ParsePorts reads a list of ports: numbers and ranges with commas between ("1-4,7"), or
// "all" for the serial ports. The defined systems (101 to 116) and the USB consoles (201 to
// 216) are only ever named by number. Nothing else is taken, no space either.
func ParsePorts(s string) ([]int, error) {
	bad := func() ([]int, error) {
		return nil, fmt.Errorf("%.40q is not a list of ports such as 1-4,7 (1 to %d, systems %d to %d), or all", s, MaxPorts, FirstSystem, LastSystem)
	}
	var got [LastUSB + 1]bool
	for _, part := range strings.Split(s, ",") {
		lo, hi := part, part
		if part == "all" {
			lo, hi = "1", strconv.Itoa(MaxPorts)
		} else if a, b, ok := strings.Cut(part, "-"); ok {
			lo, hi = a, b
		}
		a, aerr := strconv.Atoi(lo)
		b, berr := strconv.Atoi(hi)
		if aerr != nil || berr != nil || strconv.Itoa(a) != lo || strconv.Itoa(b) != hi || a > b ||
			!(a >= 1 && b <= MaxPorts || a >= FirstSystem && b <= LastSystem || a >= FirstUSB && b <= LastUSB) {
			return bad()
		}
		for n := a; n <= b; n++ {
			got[n] = true
		}
	}
	var out []int
	for n, is := range got {
		if is {
			out = append(out, n)
		}
	}
	return out, nil
}

// apply is u with a server's rights in place of its own, no more than the rule lets.
func (r *Rule) apply(u User, g Rights) User {
	u.Role, u.Ports, u.Watch, u.Manage, u.Systems = RoleUser, []int{}, nil, nil, nil
	if g.Admin && r.Admin {
		u.Role = RoleAdmin
		return u
	}
	may, _ := ParsePorts(r.Ports) // none if it cannot be read
	most := systemLevels[r.Level]
	for _, n := range may {
		l := None
		switch {
		case has(g.Manage, n):
			l = Manage
		case has(g.Use, n):
			l = Use
		case has(g.Watch, n):
			l = Watch
		}
		l = min(l, most)
		switch {
		case l == None:
		case n >= FirstSystem:
			if u.Systems == nil {
				u.Systems = map[string]string{}
			}
			u.Systems[strconv.Itoa(n)] = l.String()
		case l == Manage:
			u.Manage = append(u.Manage, n)
		case l == Use:
			u.Ports = append(u.Ports, n)
		default:
			u.Watch = append(u.Watch, n)
		}
	}
	return u
}

// Text is what a server's rights come to under the rule, for people: "administrator",
// "use 1-4,7; watch 8; NET-A manage", or "none".
func (r *Rule) Text(g Rights) string { return rightsText(r.apply(User{}, g)) }

func rightsText(u User) string {
	if u.Role == RoleAdmin {
		return "administrator"
	}
	var parts []string
	for _, l := range []struct {
		name  string
		ports []int
	}{{"use", u.Ports}, {"watch", u.Watch}, {"manage", u.Manage}} {
		if len(l.ports) > 0 {
			parts = append(parts, l.name+" "+portRanges(l.ports))
		}
	}
	for _, r := range [][2]int{{FirstUSB, LastUSB}, {FirstSystem, LastSystem}} {
		for n := r[0]; n <= r[1]; n++ {
			if l := u.Systems[strconv.Itoa(n)]; l != "" {
				parts = append(parts, portlabel.Label(n)+" "+l)
			}
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "; ")
}

// portRanges writes a sorted list as ParsePorts reads it.
func portRanges(p []int) string {
	var out []string
	for i := 0; i < len(p); {
		j := i
		for j+1 < len(p) && p[j+1] == p[j]+1 {
			j++
		}
		if s := strconv.Itoa(p[i]); j > i {
			out = append(out, s+"-"+strconv.Itoa(p[j]))
		} else {
			out = append(out, s)
		}
		i = j + 1
	}
	return strings.Join(out, ",")
}

// grant is what decided a user's last login: a server's rights, or (Local) the unit's own
// password, which gives the unit's own rights.
type grant struct {
	UID   int  `json:"uid"` // the user it was: another made later under the name is not
	Local bool `json:"local,omitempty"`
	Rights
}

type rightsFile struct {
	// Lost: an earlier file could not be read, so a user not in this one has no rights
	// until the next login.
	Lost  bool             `json:"lost,omitempty"`
	Users map[string]grant `json:"users"`
}

func (s *Store) rightsPath() string { return filepath.Join(filepath.Dir(s.path), RightsFile) }

// SetRule sets the rule in force, as the setting's file has it; nil: the unit's own rights
// are what counts. A rule that names no administrator (a file edited or damaged) is taken
// too: see granted for who is then left. After a restore (Freeze) none is taken: the file's is
// then for the systems and USB consoles restored, which this run of the service does not have.
func (s *Store) SetRule(r *Rule) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.frozen {
		return
	}
	if r != nil && s.grants.Users == nil {
		s.grants = readGrants(s.rightsPath())
	}
	s.rule = r
}

// ChangeRule is an administrator's change of the rule: refused if it names no administrator
// of the unit's, written by save, then in force; nil also drops the rights kept. All of it
// at once, so that no user is removed and no login decided in between.
func (s *Store) ChangeRule(r *Rule, save func() error) error {
	unlock, err := s.lock() // no command removes the administrator it names meanwhile
	if err != nil {
		return err
	}
	defer unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	if r != nil && !s.names(r, "") {
		return ErrNoKeeper
	}
	if err := save(); err != nil {
		return err
	}
	s.rule = r
	if r == nil {
		if _, err := s.forget(); err != nil {
			return fmt.Errorf("saved, but the rights the servers gave are still kept: %w", err)
		}
	} else if s.grants.Users == nil {
		s.grants = readGrants(s.rightsPath())
	}
	return nil
}

// ErrNoKeeper: a rule under which no administrator would keep the unit's own rights.
var ErrNoKeeper = errors.New("at least one administrator of the unit's must keep the unit's own rights")

// names says whether r names an administrator of the unit's, other than but. Called with
// mu held.
func (s *Store) names(r *Rule, but string) bool {
	return slices.ContainsFunc(r.Except, func(n string) bool { return n != but && s.list[n].Role == RoleAdmin })
}

// lastAdmin says why the administrator called name can be neither removed nor made an
// ordinary user (nil: it can): the unit always keeps an administrator, and while a login
// server gives the rights, one who keeps the unit's own. An administrator left out of the
// system accounts (LeftOut) goes once there is another, and does not stand in for one. stays: "stays one", "is kept".
// Called with mu held.
func (s *Store) lastAdmin(name, stays string) error {
	if s.list[name].Role != RoleAdmin {
		return nil
	}
	others, left := false, ""
	for n, u := range s.list {
		if n == name || u.Role != RoleAdmin {
			continue
		}
		// One who is left out of the system accounts is none in place of one who is not.
		if LeftOut(n) && !LeftOut(name) {
			left = n
			continue
		}
		others = true
	}
	if !others && left != "" {
		return fmt.Errorf("%s is the last administrator who can log in by SSH and at the serial console and %s (%s has the name of one of the unit's own accounts)", name, stays, left)
	}
	if !others {
		return fmt.Errorf("%s is the last administrator and %s", name, stays)
	}
	if s.rule != nil && s.names(s.rule, "") && !s.names(s.rule, name) {
		return fmt.Errorf("%s is the last administrator who keeps the unit's own rights while the login server gives them: name another first (Password check)", name)
	}
	return nil
}

func readGrants(path string) rightsFile {
	f := rightsFile{}
	data, err := safefile.Read(path)
	if err == nil {
		err = json.Unmarshal(data, &f)
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		f = rightsFile{}
	case err != nil:
		f = rightsFile{Lost: true}
	}
	if f.Users == nil {
		f.Users = map[string]grant{}
	}
	return f
}

// HasAdmin says whether any user is an administrator.
func (s *Store) HasAdmin() bool { return s.HasAdminOf(nil) }

// HasAdminOf says whether one of those r names is an administrator (r nil: any user).
func (s *Store) HasAdminOf(r *Rule) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	if r != nil {
		return s.names(r, "")
	}
	for _, u := range s.list {
		if u.Role == RoleAdmin {
			return true
		}
	}
	return false
}

// HasRights says whether rights a server gave are kept.
func (s *Store) HasRights() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.grants.Users) > 0 || s.grants.Lost
}

// ForgetRights drops every server's rights kept (the setting was switched off), and says
// whether there were any. It does not take the accounts' lock: see grant.
func (s *Store) ForgetRights() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.forget()
}

func (s *Store) forget() (bool, error) {
	if !s.frozen {
		s.grants = rightsFile{}
	}
	err := os.Remove(s.rightsPath())
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// GiveRights keeps what a server said at name's login. They hold even if they cannot be
// written (an error): until the service ends.
func (s *Store) GiveRights(name string, r Rights) error {
	return s.grant(name, grant{Rights: r})
}

// GiveOwnRights: the unit's own password decided name's login, so its own rights hold.
func (s *Store) GiveOwnRights(name string) error { return s.grant(name, grant{Local: true}) }

// grant does not take the accounts' lock (lock.go): a login the server decided must neither
// wait for a command that was stopped with it, nor go on without the server's rights. It
// needs no lock: it changes the grants and their file only, which nobody but the service
// writes, one at a time by mu; of the users it reads the uid, from the file as it is now
// (a user made again within the second is another one).
func (s *Store) grant(name string, g grant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen = fileStamp{}
	s.refresh()
	u, ok := s.list[name]
	if s.rule == nil || !ok || slices.Contains(s.rule.Except, name) {
		return nil
	}
	g.UID = u.UID
	old, had := s.grants.Users[name]
	if had && sameGrant(old, g) || !had && g.Local && !s.grants.Lost {
		return nil // as it is: nothing to write
	}
	if s.grants.Users == nil {
		s.grants.Users = map[string]grant{}
	}
	s.grants.Users[name] = g
	return s.saveGrants()
}

func sameGrant(a, b grant) bool {
	return a.UID == b.UID && a.Local == b.Local && a.Admin == b.Admin &&
		slices.Equal(a.Use, b.Use) && slices.Equal(a.Watch, b.Watch) && slices.Equal(a.Manage, b.Manage)
}

func (s *Store) saveGrants() error {
	if s.frozen {
		return ErrRestored
	}
	b, err := json.MarshalIndent(s.grants, "", "  ")
	if err != nil {
		return err
	}
	if err := safefile.Write(s.rightsPath(), append(b, '\n'), 0o600); err != nil {
		return err
	}
	if os.Geteuid() == 0 { // the commands on the unit: the service's file all the same
		if di, err := os.Stat(filepath.Dir(s.path)); err == nil {
			if sys, ok := di.Sys().(*syscall.Stat_t); ok {
				return os.Chown(s.rightsPath(), int(sys.Uid), int(sys.Gid))
			}
		}
	}
	return nil
}

// granted is u as the rights in force have it, and whether they are a server's. A unit is
// never left without an administrator: when the setting names none that is there (its file,
// or the users', edited or damaged) and the servers' rights leave none of the unit's
// administrators one, they all keep the unit's own. Called with mu held.
func (s *Store) granted(u User) (User, bool) {
	g, ok := s.byServer(u)
	if !ok || u.Role != RoleAdmin || g.Role == RoleAdmin {
		return g, ok
	}
	for _, o := range s.list {
		if o.Role != RoleAdmin {
			continue
		}
		if o, _ := s.byServer(o); o.Role == RoleAdmin {
			return g, ok
		}
	}
	return u, false
}

// byServer is granted, without a thought for the others.
func (s *Store) byServer(u User) (User, bool) {
	if s.rule == nil || slices.Contains(s.rule.Except, u.Name) {
		return u, false
	}
	g, ok := s.grants.Users[u.Name]
	if ok && g.UID != u.UID {
		ok = false
	}
	if g.Local && ok || !ok && !s.grants.Lost {
		return u, false
	}
	if !ok {
		g = grant{}
	}
	return s.rule.apply(u, g.Rights), true
}

// Stored finds a user as kept on the unit, whatever a server said: to show and change it.
func (s *Store) Stored(name string) (User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u, ok := s.list[name]
	return s.view(s.withUSB(u)), ok
}

// ServerRights is what holds for a user in place of the unit's own rights, for people; "":
// the unit's own do.
func (s *Store) ServerRights(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	if u, ok := s.granted(s.list[name]); ok {
		return rightsText(u)
	}
	return ""
}

// AccountUsers are the users for the system's accounts. A shell, and root by doas, is for
// the unit's own administrators only: a server can take that away, never give it.
func (s *Store) AccountUsers() []User {
	out := s.Users()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, u := range out {
		if g, ok := s.granted(u); ok && g.Role != RoleAdmin {
			out[i].Role = RoleUser
		}
	}
	return out
}
