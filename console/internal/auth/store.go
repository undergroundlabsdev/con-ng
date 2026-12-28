// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"bytes"
	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/safefile"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Roles. An administrator may change settings and users; a user may use the ports.
const (
	RoleAdmin = "admin"
	RoleUser  = "user"
)

// User is one account.
type User struct {
	Name string   `json:"name"`
	Hash string   `json:"hash"` // SHA-512 crypt
	Role string   `json:"role"`
	UID  int      `json:"uid,omitempty"`  // the system account's uid on the unit, from FirstUID up
	Keys []string `json:"keys,omitempty"` // SSH public keys, as authorized_keys lines
	// MustChange: the password is the default one; the web UI lets the user do nothing
	// else until it is changed. Any new password clears it.
	MustChange bool `json:"must_change,omitempty"`
	// Ports are the device ports the user may use (an ordinary user; an administrator may
	// use all). Nil: all of them.
	Ports []int `json:"ports"`
	// Watch are ports the user may only watch (see, not type), beyond Ports; Manage are
	// ports the user manages (uses, and sets, disconnects others, finds the speed of).
	Watch  []int `json:"watch,omitempty"`
	Manage []int `json:"manage,omitempty"`
	// Systems are the defined systems (FirstSystem to LastSystem) the user is given, by
	// number ("101"), each with its level: "watch", "use" or "manage". Nil: none. Ports nil
	// ("all") is the serial ports only: a system is reached only through a grant here (or
	// by an administrator). A field of its own so that an older release, whose port lists stop
	// at MaxPorts, reads the file and ignores it. The USB consoles (FirstUSB to LastUSB) are
	// given here too, but never in this file: their rights are kept with them (usbrights.go).
	Systems map[string]string `json:"systems,omitempty"`
	// PasswordSet is when the password was set (Unix time; 0: not known, a file of before
	// 2026-12-23 or a clock not set). OldHashes are the hashes of the passwords before it,
	// newest first, as many as the policy's history asks for (none without one).
	PasswordSet int64    `json:"password_set,omitempty"`
	OldHashes   []string `json:"old_hashes,omitempty"`
	// SeenAhead is when it was first seen that the password's days would count from a time
	// that is well ahead of the clock (Store.NoteAhead); 0: they do not.
	SeenAhead int64 `json:"password_seen_ahead,omitempty"`

	// Not in the file. Expires is when the password expires by the policy (zero: never) and
	// Expired whether it has: like MustChange it then logs in to the web UI only to be
	// changed, and not by SSH. What does not use it goes on: SSH keys, a session already
	// open, and, so that a unit whose network is down can always be reached, the serial
	// console's login and doas (package sysacct does not look at it).
	Expires time.Time `json:"-"`
	Expired bool      `json:"-"`
	// LastDay is that day for the system accounts, whatever the clock says now
	// (Policy.lastDay); 0: never.
	LastDay int64 `json:"-"`
	// Outside: a TACACS+ or RADIUS server decided this login (package aaa), so the unit's
	// own password, and its expiry, are not what it was made with.
	Outside bool `json:"-"`
	// From is the name of the mothership that gave the unit this user, PushedID the user's
	// permanent id there (pushed.go); both "" for the unit's own. Never in a file, never in an
	// answer to a browser.
	From     string `json:"-"`
	PushedID string `json:"-"`
}

// MustRenew says whether a login must first change the password: the default or a reset
// one, or an expired one that the login was made with.
func (u User) MustRenew() bool { return u.MustChange || (u.Expired && !u.Outside) }

// Level is what a user may do on a port, each level including those below it.
type Level int

const (
	None   Level = iota
	Watch        // see the device's output, type nothing
	Use          // type too
	Manage       // and the port's settings, its sessions, its speed
)

func (l Level) String() string {
	return [...]string{"none", "watch", "use", "manage"}[l]
}

func has(ports []int, n int) bool {
	for _, p := range ports {
		if p == n {
			return true
		}
	}
	return false
}

// Access is the user's level on device port n. A defined system (n from FirstSystem up) is
// an administrator's to manage, and otherwise only what the user's grant of it says: the
// port lists, "all ports" included, never reach it.
func (u User) Access(n int) Level {
	if n >= FirstSystem {
		if u.Role == RoleAdmin {
			return Manage
		}
		if !given(n) {
			return None
		}
		return systemLevels[u.Systems[strconv.Itoa(n)]]
	}
	switch {
	case u.Role == RoleAdmin || has(u.Manage, n):
		return Manage
	case u.Ports == nil || has(u.Ports, n):
		return Use
	case has(u.Watch, n):
		return Watch
	}
	return None
}

// MayWatch says whether the user may see port n; MayManage whether the user manages it.
func (u User) MayWatch(n int) bool  { return u.Access(n) >= Watch }
func (u User) MayManage(n int) bool { return u.Access(n) == Manage }

// MaxPorts is the highest port number a user can be given (three I/O boards of 16).
const MaxPorts = 48

// The defined systems' numbers (as package portset and package systems have them).
const (
	FirstSystem = 101
	LastSystem  = 116
)

// The USB consoles' numbers.
const (
	FirstUSB = portlabel.FirstUSB
	LastUSB  = portlabel.LastUSB
)

// given says whether n is a port that is given by itself (User.Systems): a defined system
// or a USB console.
func given(n int) bool { return portlabel.IsSystem(n) || portlabel.IsUSB(n) }

// systemLevels are the levels a system can be given, by their names in the file.
var systemLevels = map[string]Level{"watch": Watch, "use": Use, "manage": Manage}

// CheckSystems says whether grants of systems can be given to a user: each key a system's
// number as the file writes it, each value watch, use or manage.
func CheckSystems(grants map[string]string) error {
	for k, v := range grants {
		n, err := strconv.Atoi(k)
		if err != nil || strconv.Itoa(n) != k || !given(n) {
			return fmt.Errorf("system %q: systems are %d (%s) to %d (%s)", k, FirstSystem, portlabel.Label(FirstSystem), LastSystem, portlabel.Label(LastSystem))
		}
		if _, ok := systemLevels[v]; !ok {
			return fmt.Errorf("system %s: the level is watch, use or manage, not %q", portlabel.Label(n), v)
		}
	}
	return nil
}

// MayUse says whether the user may use (type on) device port n.
func (u User) MayUse(n int) bool { return u.Access(n) >= Use }

// CheckPorts says whether a list of ports can be given to a user.
func CheckPorts(ports []int) error {
	_, err := cleanPorts(ports)
	return err
}

// cleanPorts checks a list of ports and returns it sorted; nil stays nil (all ports), an
// empty list stays empty (none).
func cleanPorts(ports []int) ([]int, error) {
	if ports == nil {
		return nil, nil
	}
	out := append([]int{}, ports...)
	sort.Ints(out)
	for i, p := range out {
		if p < 1 || p > MaxPorts {
			return nil, fmt.Errorf("there is no port %d", p)
		}
		if i > 0 && out[i-1] == p {
			return nil, fmt.Errorf("port %d is there twice", p)
		}
	}
	return out, nil
}

// The user a unit with no users starts with: an administrator whose password must be
// changed at the first login.
const (
	DefaultName     = "admin"
	DefaultPassword = "admin"
)

// FirstUID is the uid of the first user; the system's own accounts are all below it.
const FirstUID = 2000

// User names are also system account names: lower case, as the system's tools take them.
var nameRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// The unit's own accounts, those of every make (backups move between them): a user of the
// service cannot have one of these names. The same list is in console-c/src/users.c;
// tests/test_reserved_names.sh compares both with the accounts the images have.
var systemNames = map[string]bool{"root": true, "uplink": true, "lighttpd": true, "daemon": true, "bin": true, "sys": true, "sync": true,
	"mail": true, "www-data": true, "operator": true, "nobody": true, "sshd": true, "consoled": true,
	"recovery":  true, // the recovery store's device account (package sysacct)
	"con-neigh": true, // con-neighbours' (package/con-ng-console)
	"condev":    true, // con-devtls' (the systems' screens)
	"conproxy":  true, // con-proxyd's (the systems' ports)
	"condial":   true} // con-proxydial's (the devices behind them)

// ValidName says whether name can be a user's name.
func ValidName(name string) bool { return nameRE.MatchString(name) }

// ReservedName says whether name is one of the unit's own accounts, which no user can have.
func ReservedName(name string) bool { return systemNames[name] }

// Store is the accounts file. It is read whole and rewritten whole on a change; a change
// made by another process (the root-run commands on the unit) is seen at the next lookup.
type Store struct {
	*accounts
	held bool // the lock is held for this one's changes (Hold)
}

type accounts struct {
	path   string
	now    func() time.Time
	mu     sync.Mutex
	list   map[string]User
	next   int           // the uid the next new user gets
	noPw   bool          // SSH to the ports takes keys only
	policy *Policy       // the password policy (nil: none was set)
	seen   fileStamp     // the file as last read or written
	frozen bool          // a restore wrote the files: neither read nor written (Freeze)
	turn   chan struct{} // this program's part of the lock (lock.go), taken before mu

	usb USBRights // the rights on the USB consoles; nil: a unit without any

	rule   *Rule      // rights from the login server (rights.go); nil: off
	grants rightsFile // what the servers said; read when a rule is first set

	pushed *pushedList // the users that mothership gave (pushed.go); nil: none are taken
}

type storeFile struct {
	Users   []User `json:"users"`
	NextUID int    `json:"next_uid,omitempty"`
	// NoSSHPasswords: SSH to the device ports takes keys only (by default it takes
	// passwords too).
	NoSSHPasswords bool `json:"no_ssh_passwords,omitempty"`
	// Policy is the password policy; none: DefaultPolicy, and no rule for con-users.
	Policy *Policy `json:"policy,omitempty"`
}

// fileStamp tells one version of the file from another. Every save is a new file renamed
// into place, so the inode alone changes each time; size and time are there for good
// measure (ext2 keeps times to the second).
type fileStamp struct {
	ino  uint64
	size int64
	mod  time.Time
}

func stampOf(fi os.FileInfo) fileStamp {
	st := fileStamp{size: fi.Size(), mod: fi.ModTime()}
	if sys, ok := fi.Sys().(*syscall.Stat_t); ok {
		st.ino = uint64(sys.Ino)
	}
	return st
}

// OpenStore reads the accounts file. A file that does not exist is an empty store; a file
// that cannot be understood, or that others can read, is an error and is left untouched.
func OpenStore(path string) (*Store, error) {
	s := &Store{accounts: &accounts{path: path, now: time.Now, list: map[string]User{}, next: FirstUID, turn: make(chan struct{}, 1)}}
	list, next, stamp, err := readStore(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	s.list, s.next, s.seen = list, next, stamp
	s.readSettings()
	return s, nil
}

// readSettings reads what the file holds beside the users: whether SSH takes passwords, and
// the password policy.
func (s *Store) readSettings() {
	s.noPw, s.policy = false, nil
	data, err := safefile.Read(s.path)
	if err != nil {
		return
	}
	var f storeFile
	if json.Unmarshal(data, &f) != nil {
		return
	}
	s.noPw = f.NoSSHPasswords
	if f.Policy != nil {
		p := f.Policy.clamp()
		s.policy = &p
	}
}

func readStore(path string) (map[string]User, int, fileStamp, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, 0, fileStamp{}, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, 0, fileStamp{}, fmt.Errorf("%s can be read by others (mode %04o): it holds password hashes; want 0600", path, fi.Mode().Perm())
	}
	data, err := safefile.Read(path)
	if err != nil {
		return nil, 0, fileStamp{}, err
	}
	list, next, err := parseStore(path, data)
	if err != nil {
		return nil, 0, fileStamp{}, err
	}
	return list, next, stampOf(fi), nil
}

// parseStore reads the text of the accounts file at path.
func parseStore(path string, data []byte) (map[string]User, int, error) {
	var f storeFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, 0, fmt.Errorf("%s: %w", path, err)
	}
	list := map[string]User{}
	uids := map[int]string{}
	next := max(f.NextUID, FirstUID)
	for _, u := range f.Users {
		if !ValidName(u.Name) || (u.Role != RoleAdmin && u.Role != RoleUser) || u.Hash == "" {
			return nil, 0, fmt.Errorf("%s: user %q is not a valid entry", path, u.Name)
		}
		for _, l := range [][]int{u.Ports, u.Watch, u.Manage} {
			if _, err := cleanPorts(l); err != nil {
				return nil, 0, fmt.Errorf("%s: user %q: %w", path, u.Name, err)
			}
		}
		// Grants are not checked here: one this release does not know (a number or a level
		// of a later release) gives no access (Access) and must not lock everyone out.
		u.Systems = withoutUSB(u.Systems)
		if _, dup := list[u.Name]; dup {
			return nil, 0, fmt.Errorf("%s: user %q is there twice", path, u.Name)
		}
		if u.UID != 0 {
			if u.UID < FirstUID {
				return nil, 0, fmt.Errorf("%s: user %q has uid %d, below %d", path, u.Name, u.UID, FirstUID)
			}
			if other, dup := uids[u.UID]; dup {
				return nil, 0, fmt.Errorf("%s: users %q and %q have the same uid", path, other, u.Name)
			}
			uids[u.UID] = u.Name
			next = max(next, u.UID+1)
		}
		list[u.Name] = u
	}
	// A file from before uids (slice 1): they are given in file order, so that every
	// reader of the same file gives the same ones.
	for _, u := range f.Users {
		if u.UID == 0 {
			u.UID = next
			next++
			u.Systems = withoutUSB(u.Systems)
			list[u.Name] = u
		}
	}
	return list, next, nil
}

// refresh takes in a newer version of the file written by someone else. A version that
// cannot be read leaves the list as it was. Called with mu held.
func (s *Store) refresh() {
	if s.frozen {
		return
	}
	fi, err := os.Stat(s.path)
	if err != nil || stampOf(fi) == s.seen {
		return
	}
	if list, next, stamp, err := readStore(s.path); err == nil {
		s.list, s.next, s.seen = list, next, stamp
		s.readSettings()
	}
}

// SSHPasswords says whether SSH to the device ports takes passwords (as well as keys).
func (s *Store) SSHPasswords() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	return !s.noPw
}

// SetSSHPasswords allows or forbids passwords for SSH to the device ports.
func (s *Store) SetSSHPasswords(on bool) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	old := s.noPw
	s.noPw = !on
	if err := s.save(); err != nil {
		s.noPw = old
		return err
	}
	return nil
}

// Path is the accounts file.
func (s *Store) Path() string { return s.path }

// Users returns the accounts as kept on the unit, by name.
func (s *Store) Users() []User {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	out := make([]User, 0, len(s.list))
	for _, u := range s.list {
		out = append(out, s.view(s.withUSB(u)))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Lookup finds a user by name, with the rights in force (a login server's, if they are
// taken), and if the unit has none of the name, one that mothership gave; Stored has the
// unit's own alone.
func (s *Store) Lookup(name string) (User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u, ok := s.list[name]
	if !ok {
		return s.pushed.user(name)
	}
	u, _ = s.granted(s.withUSB(u))
	return s.view(u), true
}

// A hash to spend the same time on when the name is unknown, so that the time a login
// takes does not tell which names exist. Made at first use: it costs a second on the unit.
var decoyHash = sync.OnceValue(func() string {
	h, _ := HashPassword("decoy")
	return h
})

// Check verifies a name and password. A user without a hash (one that mothership gave) takes the
// time of any other.
func (s *Store) Check(name, password string) (User, bool) {
	u, ok := s.Lookup(name)
	if !ok || u.Hash == "" {
		VerifyPassword(decoyHash(), password)
		return User{}, false
	}
	if !VerifyPassword(u.Hash, password) {
		return User{}, false
	}
	return u, true
}

// SetPassword creates the user or gives an existing one a new password, which the password
// policy must allow if one is set. role may be empty for an existing user (it is kept).
func (s *Store) SetPassword(name, password, role string) error {
	if !ValidName(name) {
		return fmt.Errorf("%q cannot be a user name (lower-case letters, digits, _ and -, starting with a letter or _, at most 32)", name)
	}
	pw, err := s.prepare(name, password)
	if err != nil {
		return err
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u, exists := s.list[name]
	if !exists && systemNames[name] {
		return fmt.Errorf("%q is one of the unit's own accounts and cannot be a user", name)
	}
	if role == "" {
		if !exists {
			return errors.New("a new user needs a role")
		}
		role = u.Role
	}
	if role != RoleAdmin && role != RoleUser {
		return fmt.Errorf("unknown role %q", role)
	}
	if role != RoleAdmin {
		if err := s.lastAdmin(name, "stays one"); err != nil {
			return err
		}
	}
	next := s.next
	nu := u
	if err := pw.give(&nu); err != nil {
		return err
	}
	nu.Name, nu.Role, nu.MustChange = name, role, false
	if !exists {
		nu.UID = s.next
		s.next++
	}
	return s.change(name, nu, exists, u, next)
}

// MakeDefault makes the default administrator if there are no users at all, and says
// whether it did.
func (s *Store) MakeDefault() (bool, error) {
	// A unit with users needs neither the hash nor the lock: another program that holds it
	// must not keep the service from starting.
	if len(s.Users()) > 0 {
		return false, nil
	}
	hash, err := HashPassword(DefaultPassword)
	if err != nil {
		return false, err
	}
	unlock, err := s.lock()
	if err != nil {
		return false, err
	}
	defer unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	if len(s.list) > 0 {
		return false, nil
	}
	u := User{Name: DefaultName, Hash: hash, Role: RoleAdmin, UID: s.next, MustChange: true}
	next := s.next
	s.next++
	return true, s.change(DefaultName, u, false, User{}, next)
}

// SetRole makes a user an administrator or an ordinary user. The last administrator stays
// one.
func (s *Store) SetRole(name, role string) error {
	if role != RoleAdmin && role != RoleUser {
		return fmt.Errorf("unknown role %q (admin or user)", role)
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u, ok := s.list[name]
	if !ok {
		return fmt.Errorf("no user %q", name)
	}
	if role != RoleAdmin {
		if err := s.lastAdmin(name, "stays one"); err != nil {
			return err
		}
	}
	nu := u
	nu.Role = role
	return s.change(name, nu, true, u, s.next)
}

// SetPorts sets the device ports a user may use: nil for all of them.
func (s *Store) SetPorts(name string, ports []int) error {
	clean, err := cleanPorts(ports)
	if err != nil {
		return err
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u, ok := s.list[name]
	if !ok {
		return fmt.Errorf("no user %q", name)
	}
	nu := u
	nu.Ports = clean
	return s.change(name, nu, true, u, s.next)
}

// SetAccess sets the ports a user may only watch and those the user manages (nil or
// empty: none).
func (s *Store) SetAccess(name string, watch, manage []int) error {
	w, err := cleanPorts(watch)
	if err != nil {
		return fmt.Errorf("watch: %w", err)
	}
	m, err := cleanPorts(manage)
	if err != nil {
		return fmt.Errorf("manage: %w", err)
	}
	if len(w) == 0 {
		w = nil
	}
	if len(m) == 0 {
		m = nil
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u, ok := s.list[name]
	if !ok {
		return fmt.Errorf("no user %q", name)
	}
	nu := u
	nu.Watch, nu.Manage = w, m
	return s.change(name, nu, true, u, s.next)
}

// SetSystems sets the defined systems a user is given, and the level of each (see
// User.Systems); nil or empty: none.
func (s *Store) SetSystems(name string, grants map[string]string) error {
	if err := CheckSystems(grants); err != nil {
		return err
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	back, err := s.setUSB(name, grants)
	if err != nil {
		return err
	}
	if err := s.setOwnSystems(name, withoutUSB(grants)); err != nil {
		back() // without mu, as it was given: who looks for adapters asks for the users
		return err
	}
	return nil
}

func (s *Store) setOwnSystems(name string, grants map[string]string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u, ok := s.list[name]
	if !ok {
		return fmt.Errorf("no user %q", name)
	}
	nu := u
	nu.Systems = grants
	if maps.Equal(nu.Systems, u.Systems) {
		return nil
	}
	return s.change(name, nu, true, u, s.next)
}

// DropSystem takes system n away from every user: it is no longer defined, and one
// defined later at its number must not be open to those who had this one.
func (s *Store) DropSystem(n int) error {
	key := strconv.Itoa(n)
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	dropped := false
	for name, g := range s.grants.Users {
		for _, l := range []*[]int{&g.Use, &g.Watch, &g.Manage} {
			if has(*l, n) {
				*l = slices.DeleteFunc(slices.Clone(*l), func(p int) bool { return p == n })
				s.grants.Users[name], dropped = g, true
			}
		}
	}
	if dropped {
		if err := s.saveGrants(); err != nil {
			return err
		}
	}
	old := maps.Clone(s.list)
	changed := false
	for name, u := range s.list {
		if _, had := u.Systems[key]; !had {
			continue
		}
		g := maps.Clone(u.Systems)
		delete(g, key)
		if len(g) == 0 {
			g = nil
		}
		u.Systems = g
		s.list[name] = u
		changed = true
	}
	if !changed {
		return nil
	}
	if err := s.save(); err != nil {
		s.list = old
		return err
	}
	return nil
}

// ResetPassword gives a user a password set by an administrator: the user must change it
// at the next web login.
func (s *Store) ResetPassword(name, password string) error {
	n, err := s.Prepare(name, "", password)
	if err != nil {
		return err
	}
	_, err = s.Give(name, n, true)
	return err
}

// ErrPasswordChanged: the user's password was changed since it was looked at.
var ErrPasswordChanged = errors.New("the password was changed by someone else meanwhile: try again")

// Prepare checks a password for user name and hashes it, which takes long; Give then sets
// it in no time. was is the hash of the password the user has shown to know, "" to replace
// any: a password changed since is not replaced (ErrPasswordChanged).
func (s *Store) Prepare(name, was, password string) (*NewPassword, error) {
	if u, _ := s.Lookup(name); was != "" && u.Hash != was {
		return nil, ErrPasswordChanged
	}
	n, err := s.prepare(name, password)
	if err != nil {
		return nil, err
	}
	if was != "" {
		n.was = was
	}
	return &n, nil
}

// Give gives a user the password made ready for it, unless the user's password was changed
// since (ErrPasswordChanged), and returns the user as saved. mustChange: at the next web
// login the user must change it.
func (s *Store) Give(name string, n *NewPassword, mustChange bool) (User, error) {
	unlock, err := s.lock()
	if err != nil {
		return User{}, err
	}
	defer unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u, ok := s.list[name]
	if !ok {
		return User{}, fmt.Errorf("no user %q", name)
	}
	nu := u
	if err := n.give(&nu); err != nil {
		return User{}, err
	}
	nu.MustChange = mustChange
	if err := s.change(name, nu, true, u, s.next); err != nil {
		return User{}, err
	}
	return s.view(nu), nil
}

// Create makes a new user whole, in one save: everything is checked first.
func (s *Store) Create(name, password, role string, ports []int, keys []string, mustChange bool) error {
	n, err := s.PrepareUser(name, password, role, ports, keys, mustChange)
	if err != nil {
		return err
	}
	return s.Add(n)
}

// NewUser is a user checked and made ready to be added (PrepareUser).
type NewUser struct{ u User }

// PrepareUser checks a new user and hashes the password, which takes long; Add then makes
// the user in no time.
func (s *Store) PrepareUser(name, password, role string, ports []int, keys []string, mustChange bool) (*NewUser, error) {
	if !ValidName(name) {
		return nil, fmt.Errorf("%q cannot be a user name (lower-case letters, digits, _ and -, starting with a letter or _, at most 32)", name)
	}
	if systemNames[name] {
		return nil, fmt.Errorf("%q is one of the unit's own accounts and cannot be a user", name)
	}
	if role != RoleAdmin && role != RoleUser {
		return nil, fmt.Errorf("unknown role %q", role)
	}
	cleanP, err := cleanPorts(ports)
	if err != nil {
		return nil, err
	}
	var cleanK []string
	for _, k := range keys {
		c, err := CleanKey(k)
		if err != nil {
			return nil, err
		}
		cleanK = append(cleanK, c)
	}
	pw, err := s.prepare(name, password)
	if err != nil {
		return nil, err
	}
	return &NewUser{User{Name: name, Hash: pw.hash, PasswordSet: pw.set, Role: role, Keys: cleanK, MustChange: mustChange, Ports: cleanP}}, nil
}

// Add makes a user made ready by PrepareUser, unless there is one of that name by now.
func (s *Store) Add(n *NewUser) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	name := n.u.Name
	if _, exists := s.list[name]; exists {
		return fmt.Errorf("there is already a user %q", name)
	}
	next := s.next
	u := n.u
	u.UID = s.next
	s.next++
	return s.change(name, u, false, User{}, next)
}

// SetKeys replaces a user's SSH public keys. Each is one authorized_keys line of type
// ssh-ed25519 (the only type the unit's SSH server takes), without options.
func (s *Store) SetKeys(name string, keys []string) error {
	clean := make([]string, 0, len(keys))
	for _, k := range keys {
		c, err := CleanKey(k)
		if err != nil {
			return err
		}
		clean = append(clean, c)
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u, ok := s.list[name]
	if !ok {
		return fmt.Errorf("no user %q", name)
	}
	nu := u
	nu.Keys = clean
	if len(clean) == 0 {
		nu.Keys = nil
	}
	return s.change(name, nu, true, u, s.next)
}

// Delete removes a user. The last administrator is kept: without one nobody could manage
// the unit from the web UI.
func (s *Store) Delete(name string) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.remove(name); err != nil {
		return err
	}
	s.dropUSB(name)
	return nil
}

func (s *Store) remove(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u, ok := s.list[name]
	if !ok {
		return fmt.Errorf("no user %q", name)
	}
	if err := s.lastAdmin(name, "is kept"); err != nil {
		return err
	}
	delete(s.list, name)
	if err := s.save(); err != nil {
		s.list[name] = u
		return err
	}
	return nil
}

// change puts nu in place of the user called name and saves; if the save fails, the
// store is as it was (old, if had; next uid oldNext). Called with mu held.
func (s *Store) change(name string, nu User, had bool, old User, oldNext int) error {
	s.list[name] = nu
	if err := s.save(); err != nil {
		if had {
			s.list[name] = old
		} else {
			delete(s.list, name)
		}
		s.next = oldNext
		return err
	}
	return nil
}

// KeyTypes are the types of SSH key the unit's sshd takes (it is built without OpenSSL), for
// keys set here, on mothership or in a directory alike.
var KeyTypes = []string{"ssh-ed25519"}

// CleanKey checks one SSH public key line and returns it with single spaces: type,
// key, and the comment if there is one.
func CleanKey(line string) (string, error) {
	for _, r := range line {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("an SSH key line holds a control character")
		}
	}
	f := strings.Fields(line)
	if len(f) < 2 {
		return "", errors.New("an SSH key line is the key type, the key, and perhaps a comment")
	}
	if !slices.Contains(KeyTypes, f[0]) {
		return "", fmt.Errorf("an SSH key must be of type ssh-ed25519 (the only one the unit takes), without options; this one starts %q", f[0])
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	want := append([]byte{0, 0, 0, 11}, "ssh-ed25519\x00\x00\x00\x20"...)
	if err != nil || len(blob) != 51 || !bytes.Equal(blob[:19], want) {
		return "", errors.New("the key itself is not an ssh-ed25519 public key")
	}
	return strings.Join(f, " "), nil
}

// KeyOnly is a key as CleanKey gives it, without its comment.
func KeyOnly(clean string) string {
	f := strings.SplitN(clean, " ", 3)
	return strings.Join(f[:min(len(f), 2)], " ")
}

// save writes the file whole: a temporary file beside it, then a rename, so that a crash
// leaves the old file or the new one and never half of either. Run as root (the commands
// on the unit), the new file gets the owner of its directory, the service's account.
func (s *Store) save() error {
	if s.frozen {
		return ErrRestored
	}
	f := storeFile{Users: make([]User, 0, len(s.list)), NextUID: s.next, NoSSHPasswords: s.noPw, Policy: s.policy}
	for _, u := range s.list {
		f.Users = append(f.Users, u)
	}
	sort.Slice(f.Users, func(i, j int) bool { return f.Users[i].Name < f.Users[j].Name })
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".users-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if os.Geteuid() == 0 {
		if di, err := os.Stat(dir); err == nil {
			if sys, ok := di.Sys().(*syscall.Stat_t); ok {
				if err := tmp.Chown(int(sys.Uid), int(sys.Gid)); err != nil {
					tmp.Close()
					return err
				}
			}
		}
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := safefile.Rename(tmp.Name(), s.path); err != nil {
		return err
	}
	if fi, err := os.Stat(s.path); err == nil {
		s.seen = stampOf(fi)
	}
	return nil
}

// KeepNextUID gives data, a users' file to put in the place of path's, with the counter of
// the uids no lower than path's (all else as it was): a uid once given is not given to
// another user, who would have what is still kept for the first. A file at path that cannot
// be read has no counter. data is one OpenStore reads.
func KeepNextUID(data []byte, path string) ([]byte, error) {
	_, now, _, err := readStore(path)
	if err != nil {
		return data, nil
	}
	var f storeFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	next := max(f.NextUID, FirstUID)
	for _, u := range f.Users {
		next = max(next, u.UID+1)
	}
	if next >= now {
		return data, nil
	}
	all := map[string]json.RawMessage{} // fields of a later release stay too
	if err := json.Unmarshal(data, &all); err != nil {
		return nil, err
	}
	all["next_uid"] = json.RawMessage(strconv.Itoa(now))
	b, err := json.MarshalIndent(all, "", "  ")
	return append(b, '\n'), err
}
