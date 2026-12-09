// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"bytes"
	"con-ng/console/internal/safefile"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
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
}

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

// Access is the user's level on device port n.
func (u User) Access(n int) Level {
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

// The unit's own accounts: a user of the service cannot have one of these names.
var systemNames = map[string]bool{"root": true, "daemon": true, "bin": true, "sys": true, "sync": true,
	"mail": true, "www-data": true, "operator": true, "nobody": true, "sshd": true, "consoled": true}

// ValidName says whether name can be a user's name.
func ValidName(name string) bool { return nameRE.MatchString(name) }

// Store is the accounts file. It is read whole and rewritten whole on a change; a change
// made by another process (the root-run commands on the unit) is seen at the next lookup.
type Store struct {
	path string
	mu   sync.Mutex
	list map[string]User
	next int       // the uid the next new user gets
	noPw bool      // SSH to the ports takes keys only
	seen fileStamp // the file as last read or written
}

type storeFile struct {
	Users   []User `json:"users"`
	NextUID int    `json:"next_uid,omitempty"`
	// NoSSHPasswords: SSH to the device ports takes keys only (by default it takes
	// passwords too).
	NoSSHPasswords bool `json:"no_ssh_passwords,omitempty"`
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
	s := &Store{path: path, list: map[string]User{}, next: FirstUID}
	list, next, stamp, err := readStore(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	s.list, s.next, s.seen = list, next, stamp
	s.noPw = readFlag(path)
	return s, nil
}

// readFlag reads the store's settings beside the users.
func readFlag(path string) bool {
	data, err := safefile.Read(path)
	if err != nil {
		return false
	}
	var f storeFile
	if json.Unmarshal(data, &f) != nil {
		return false
	}
	return f.NoSSHPasswords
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
	var f storeFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, 0, fileStamp{}, fmt.Errorf("%s: %w", path, err)
	}
	list := map[string]User{}
	uids := map[int]string{}
	next := max(f.NextUID, FirstUID)
	for _, u := range f.Users {
		if !ValidName(u.Name) || (u.Role != RoleAdmin && u.Role != RoleUser) || u.Hash == "" {
			return nil, 0, fileStamp{}, fmt.Errorf("%s: user %q is not a valid entry", path, u.Name)
		}
		for _, l := range [][]int{u.Ports, u.Watch, u.Manage} {
			if _, err := cleanPorts(l); err != nil {
				return nil, 0, fileStamp{}, fmt.Errorf("%s: user %q: %w", path, u.Name, err)
			}
		}
		if _, dup := list[u.Name]; dup {
			return nil, 0, fileStamp{}, fmt.Errorf("%s: user %q is there twice", path, u.Name)
		}
		if u.UID != 0 {
			if u.UID < FirstUID {
				return nil, 0, fileStamp{}, fmt.Errorf("%s: user %q has uid %d, below %d", path, u.Name, u.UID, FirstUID)
			}
			if other, dup := uids[u.UID]; dup {
				return nil, 0, fileStamp{}, fmt.Errorf("%s: users %q and %q have the same uid", path, other, u.Name)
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
			list[u.Name] = u
		}
	}
	return list, next, stampOf(fi), nil
}

// refresh takes in a newer version of the file written by someone else. A version that
// cannot be read leaves the list as it was. Called with mu held.
func (s *Store) refresh() {
	fi, err := os.Stat(s.path)
	if err != nil || stampOf(fi) == s.seen {
		return
	}
	if list, next, stamp, err := readStore(s.path); err == nil {
		s.list, s.next, s.seen = list, next, stamp
		s.noPw = readFlag(s.path)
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

// Users returns the accounts, by name.
func (s *Store) Users() []User {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	out := make([]User, 0, len(s.list))
	for _, u := range s.list {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Lookup finds a user by name.
func (s *Store) Lookup(name string) (User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u, ok := s.list[name]
	return u, ok
}

// A hash to spend the same time on when the name is unknown, so that the time a login
// takes does not tell which names exist. Made at first use: it costs a second on the unit.
var decoyHash = sync.OnceValue(func() string {
	h, _ := HashPassword("decoy")
	return h
})

// Check verifies a name and password.
func (s *Store) Check(name, password string) (User, bool) {
	u, ok := s.Lookup(name)
	if !ok {
		VerifyPassword(decoyHash(), password)
		return User{}, false
	}
	if !VerifyPassword(u.Hash, password) {
		return User{}, false
	}
	return u, true
}

// SetPassword creates the user or gives an existing one a new password. role may be empty
// for an existing user (it is kept).
func (s *Store) SetPassword(name, password, role string) error {
	if !ValidName(name) {
		return fmt.Errorf("%q cannot be a user name (lower-case letters, digits, _ and -, starting with a letter or _, at most 32)", name)
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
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
	next := s.next
	nu := u
	nu.Name, nu.Hash, nu.Role, nu.MustChange = name, hash, role, false
	if !exists {
		nu.UID = s.next
		s.next++
	}
	return s.change(name, nu, exists, u, next)
}

// MakeDefault makes the default administrator if there are no users at all, and says
// whether it did.
func (s *Store) MakeDefault() (bool, error) {
	hash, err := HashPassword(DefaultPassword)
	if err != nil {
		return false, err
	}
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
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u, ok := s.list[name]
	if !ok {
		return fmt.Errorf("no user %q", name)
	}
	if u.Role == RoleAdmin && role != RoleAdmin {
		admins := 0
		for _, o := range s.list {
			if o.Role == RoleAdmin {
				admins++
			}
		}
		if admins == 1 {
			return fmt.Errorf("%s is the last administrator and stays one", name)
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

// ResetPassword gives a user a password set by an administrator: the user must change it
// at the next web login.
func (s *Store) ResetPassword(name, password string) error {
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u, ok := s.list[name]
	if !ok {
		return fmt.Errorf("no user %q", name)
	}
	nu := u
	nu.Hash, nu.MustChange = hash, true
	return s.change(name, nu, true, u, s.next)
}

// Create makes a new user whole, in one save: everything is checked first.
func (s *Store) Create(name, password, role string, ports []int, keys []string, mustChange bool) error {
	if !ValidName(name) {
		return fmt.Errorf("%q cannot be a user name (lower-case letters, digits, _ and -, starting with a letter or _, at most 32)", name)
	}
	if systemNames[name] {
		return fmt.Errorf("%q is one of the unit's own accounts and cannot be a user", name)
	}
	if role != RoleAdmin && role != RoleUser {
		return fmt.Errorf("unknown role %q", role)
	}
	cleanP, err := cleanPorts(ports)
	if err != nil {
		return err
	}
	var cleanK []string
	for _, k := range keys {
		c, err := CleanKey(k)
		if err != nil {
			return err
		}
		cleanK = append(cleanK, c)
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	if _, exists := s.list[name]; exists {
		return fmt.Errorf("there is already a user %q", name)
	}
	next := s.next
	u := User{Name: name, Hash: hash, Role: role, UID: s.next, Keys: cleanK, MustChange: mustChange, Ports: cleanP}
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
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u, ok := s.list[name]
	if !ok {
		return fmt.Errorf("no user %q", name)
	}
	if u.Role == RoleAdmin {
		admins := 0
		for _, o := range s.list {
			if o.Role == RoleAdmin {
				admins++
			}
		}
		if admins == 1 {
			return fmt.Errorf("%s is the last administrator and is kept", name)
		}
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
	if f[0] != "ssh-ed25519" {
		return "", fmt.Errorf("an SSH key must be of type ssh-ed25519 (the only one the unit takes), without options; this one starts %q", f[0])
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	want := append([]byte{0, 0, 0, 11}, "ssh-ed25519\x00\x00\x00\x20"...)
	if err != nil || len(blob) != 51 || !bytes.Equal(blob[:19], want) {
		return "", errors.New("the key itself is not an ssh-ed25519 public key")
	}
	return strings.Join(f, " "), nil
}

// save writes the file whole: a temporary file beside it, then a rename, so that a crash
// leaves the old file or the new one and never half of either. Run as root (the commands
// on the unit), the new file gets the owner of its directory, the service's account.
func (s *Store) save() error {
	f := storeFile{Users: make([]User, 0, len(s.list)), NextUID: s.next, NoSSHPasswords: s.noPw}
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
