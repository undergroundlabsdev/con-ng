// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"unicode"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/safefile"
	"con-ng/console/internal/sysacct"
)

// File is the setting's name in the service's state directory (root's alone: it holds
// the shared secret).
const File = "aaa.json"

// MaxServers is how many servers can be set, tried in order.
const MaxServers = 3

// Validate says whether the setting can be used.
func (c Config) Validate() error {
	switch c.Mode {
	case "off", "":
		return nil
	case "tacacs", "radius":
	case "ldap":
		if c.LDAP == nil {
			return fmt.Errorf("unknown mode %q (off, tacacs, radius)", c.Mode)
		}
	default:
		return fmt.Errorf("unknown mode %q (off, tacacs, radius)", c.Mode)
	}
	if len(c.Servers) == 0 || len(c.Servers) > MaxServers {
		return fmt.Errorf("1 to %d servers", MaxServers)
	}
	for _, s := range c.Servers {
		host, port, err := net.SplitHostPort(s)
		if err != nil || host == "" || port == "" || strings.ContainsAny(s, " \t\r\n") {
			return fmt.Errorf("server %q: an address or name with its port, such as 10.0.0.9:49", s)
		}
	}
	switch {
	case c.Mode == "ldap":
		if c.Secret != "" || c.Transport != "" {
			return errors.New("the shared secret and the transport are RADIUS's and TACACS+'s")
		}
		if c.Rule() != nil {
			return errors.New("LDAP gives no rights: a user's role and ports are set on the unit")
		}
		if err := c.Lost(); err != nil {
			return fmt.Errorf("%w: enter it again", err)
		}
		if err := c.LDAP.Validate(); err != nil {
			return err
		}
	case c.Transport == "":
		if err := c.Lost(); err != nil {
			return fmt.Errorf("%w: enter it again", err)
		}
		if c.Secret == "" || len(c.Secret) > 128 || strings.ContainsAny(c.Secret, "\r\n") {
			return errors.New("the shared secret: 1 to 128 characters, on one line")
		}
	case c.Transport == "tls":
		if c.MAOptional {
			return errors.New("over TLS no Message-Authenticator is required anyway")
		}
	default:
		return fmt.Errorf("unknown transport %q (classic, or tls)", c.Transport)
	}
	if c.MAOptional && c.Mode != "radius" {
		return errors.New("the Message-Authenticator is RADIUS's")
	}
	if c.Rule() != nil {
		if c.MAOptional { // anyone on the way could make an administrator
			return errors.New("rights are taken from RADIUS answers only with a Message-Authenticator")
		}
		if err := c.Rights.Validate(); err != nil {
			return err
		}
	}
	if len(c.ServerName) > 253 || strings.ContainsAny(c.ServerName, " \t\r\n/") {
		return fmt.Errorf("the server name %q: a DNS name or an address", c.ServerName)
	}
	if c.TimeoutS < 0 || c.TimeoutS > 10 {
		return errors.New("the time to wait for a server: 1 to 10 seconds (0: 3)")
	}
	return nil
}

// Name is the mode's name, for people.
func (c Config) Name() string {
	switch c.Mode {
	case "tacacs":
		return "TACACS+"
	case "radius":
		return "RADIUS"
	case "ldap":
		return "LDAP"
	}
	return "none"
}

// Load reads the setting (off if there is none), with its TLS files when it uses TLS.
func Load(path string) (Config, error) {
	c, err := LoadPlain(path)
	if err != nil {
		return c, err
	}
	if c.Mode != "off" && c.Transport == "tls" {
		if c.TLS, err = loadTLS(filepath.Dir(path)); err != nil {
			return Config{}, err
		}
	}
	if c.Mode == "ldap" {
		if c.ca, err = ldapCA(filepath.Dir(path)); err != nil {
			return Config{}, err
		}
		c = c.besides(c.ca) // (the file may have changed since LoadPlain)
	}
	return c, nil
}

// unreadError is a file of the setting that is there but could not be read: what it says is not
// known, so it is neither off nor damaged.
type unreadError struct{ err error }

func (e *unreadError) Error() string { return "there, but it cannot be read: " + e.err.Error() }
func (e *unreadError) Unwrap() error { return e.err }

// absent says whether nothing is at path (asked without a descriptor: with none left, opening
// a file that is not there fails for want of one).
func absent(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}

// LoadPlain reads the setting without its TLS files (to show it). One that needs its shared
// secret and cannot read it cannot be used: a LostError (LoadKept gives it all the same).
func LoadPlain(path string) (Config, error) {
	c, err := LoadKept(path)
	if err == nil && c.needsSecret() && c.Lost() != nil {
		return Config{}, c.Lost()
	}
	if err == nil && c.Mode == "ldap" && c.unread != nil {
		return Config{}, c.unread
	}
	return c, err
}

// Save keeps the setting, root's alone, whole or not at all.
func Save(path string, c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if c.Mode == "" {
		c.Mode = "off"
	}
	if c.Mode != "off" && c.Transport == "tls" {
		if _, err := loadTLS(filepath.Dir(path)); err != nil {
			return err
		}
	}
	if c.Mode == "ldap" {
		ca, err := ldapCA(filepath.Dir(path))
		if err != nil {
			return err
		}
		if c.LDAP.CA == "" { // new: the password is for the CA there is
			own := *c.LDAP
			own.CA = CASum(ca)
			c.LDAP = &own
		}
	}
	return masterkey.Locked(filepath.Dir(path), true, func() error {
		data, err := Encode(c) // with the lock held: the form wanted is that of this moment
		if err != nil {
			return err
		}
		return masterkey.Put(path, data)
	})
}

// Checker decides logins, for the web UI and for SSH (through the unit's PAM module): the
// user must be one of the unit's; with an outside server set, its answer is final; with
// none reachable, the unit's own password.
type Checker struct {
	Users *auth.Store
	Path  string // the setting (File in the state directory)
	Log   func(string)
	LDAP  *LDAP // asks with the mode "ldap"; nil: every login is then refused

	ask func(ctx context.Context, c Config, user, password, from string) Result // Check; tests replace it

	setting sync.Mutex // the file read or written, and its rule put in force, as one
	last    *Config    // the setting last read or written since the start (nil: none, or no file)

	mu   sync.Mutex
	down bool              // the last try reached no server (logged once until one answers)
	said map[string]string // Look's alerts
}

// took puts a setting that was read in force. ch.setting is held.
func (ch *Checker) took(c Config) {
	rule := c.RuleIn(ch.Users)
	ch.Users.SetRule(rule)
	if rule == nil && ch.Users.HasRights() { // switched off by command (con-users login-servers off)
		ch.Users.ForgetRights()
	}
	ch.last = &c
}

// current is the setting in force. One that is there but cannot be used does not switch the
// outside check off: the last one read since the start holds (and with it the rule for the
// rights). With none read since the start, a file that cannot be read refuses every
// password, since what it says is not known (often it passes by itself: no descriptors
// left); a damaged one, which will not mend by itself, leaves the unit's own passwords, as
// silent servers do, so that an administrator can log in and set it again.
func (ch *Checker) current() (c Config, refused bool) {
	ch.setting.Lock()
	defer ch.setting.Unlock()
	c, err := Load(ch.Path)
	if err == nil {
		c, err = ch.whole(c)
	}
	if err == nil {
		ch.took(c)
		if absent(ch.Path) {
			ch.last = nil
		}
		return c, false
	}
	var unread *unreadError
	what := "the outside password check's setting: %v; "
	switch {
	case ch.last != nil:
		ch.note(fmt.Sprintf(what+"the one last read holds", err))
		return *ch.last, false
	case errors.As(err, &unread):
		ch.note(fmt.Sprintf(what+"no password is taken until it can be read", err))
		return Config{}, true
	}
	if kept, e := LoadKept(ch.Path); IsLost(err) && e == nil { // as with servers that are silent
		ch.Users.SetRule(kept.RuleIn(ch.Users))
	}
	if IsLost(err) && masterkey.Unsure() { // nobody knows that it is lost
		ch.note(fmt.Sprintf(what+"no password is taken until it can be read", err))
		return Config{}, true
	}
	ch.note(fmt.Sprintf(what+"the unit's own passwords until it is set again", err))
	return Config{Mode: "off"}, false
}

// Login says whether password is user's, the user, and how it was decided.
func (ch *Checker) Login(ctx context.Context, user, password, from string) (auth.User, bool, string) {
	u, ok, how, _ := ch.LoginOrBusy(ctx, user, password, from)
	return u, ok, how
}

// LoginOrBusy is Login; busy: refused only because the unit could not ask the servers just now (not
// because none answered). That is so for a name that no user has too: it must not tell which there are.
func (ch *Checker) LoginOrBusy(ctx context.Context, user, password, from string) (u auth.User, ok bool, how string, busy bool) {
	u, ok, how = ch.login(ctx, user, password, from, &busy)
	return u, ok, how, busy
}

func (ch *Checker) login(ctx context.Context, user, password, from string, busy *bool) (auth.User, bool, string) {
	u, exists := ch.Users.Lookup(user)
	c, refused := ch.current()
	if refused {
		if !exists {
			return auth.User{}, false, "no such user"
		}
		if password != auth.DefaultPassword && chosen(ch.Path).own(ch.Users, user) {
			u, ok := ch.own(user, password)
			return u, ok, "the unit's own password (always, by the setting)"
		}
		return u, false, "refused: the outside password check's setting cannot be read"
	}
	// (The factory password is never taken: the choice does not hold with it.)
	if exists && c.Mode != "off" && password != auth.DefaultPassword && c.own(ch.Users, user) {
		u, ok := ch.own(user, password)
		return u, ok, "the unit's own password (always, by the setting)"
	}
	if c.Mode == "ldap" && ch.LDAP != nil {
		return ch.ldapLogin(ctx, u, exists, user, password, busy)
	}
	check := ch.ask
	if check == nil {
		check = Check
	}
	notAsked := func(r Result, user string) bool {
		if r.Reached || !r.Cut {
			return false
		}
		*busy = true
		ch.note(fmt.Sprintf("the %s servers could not be asked (%s): the login of %s refused", c.Name(), clean(r.Message), user))
		return true
	}
	if !exists {
		// The time a known name would take: the server's answer (thrown away), or with no
		// server answering, a password check.
		// The recovery store's device account is never sent to an outside server.
		r := Result{}
		if c.Mode != "off" && user != sysacct.RecoveryName {
			r = check(ctx, c, user, password, from)
		}
		if !notAsked(r, "an unknown user") && silent(r) {
			ch.Users.Check(user, password)
		}
		return auth.User{}, false, "no such user"
	}
	if c.Mode == "off" {
		u, ok := ch.own(user, password)
		return u, ok, passwordOf(u)
	}
	r := check(ctx, c, user, password, from)
	if notAsked(r, user) {
		return u, false, "refused: the " + c.Name() + " servers could not be asked"
	}
	if r.Reached {
		ch.mu.Lock()
		if ch.down {
			ch.down = false
			ch.mu.Unlock()
			ch.note(fmt.Sprintf("%s server %s answers again", c.Name(), clean(r.Server)))
		} else {
			ch.mu.Unlock()
		}
		how := c.Name() + " server " + clean(r.Server)
		if r.OK && c.Rule() != nil && u.PushedID == "" && !slices.Contains(c.Rights.Except, user) {
			if r.RightsErr != nil {
				r.Rights = auth.Rights{}
				how += ", which gave no rights: " + clean(r.RightsErr.Error())
			}
			if err := ch.Users.GiveRights(user, r.Rights); err != nil {
				ch.note(fmt.Sprintf("the server's rights for %s hold, but were not written: %v", user, err))
			}
			u, exists = ch.Users.Lookup(user)
			u.Outside = true
			return u, exists, how
		}
		u.Outside = true // the unit's own password, and its expiry, had no part in it
		return u, r.OK, how
	}
	ch.mu.Lock()
	first := !ch.down
	ch.down = true
	ch.mu.Unlock()
	if first {
		ch.note(fmt.Sprintf("no %s server answered (%s): the unit's own passwords until one does", c.Name(), clean(r.Message)))
	}
	u, ok := ch.own(user, password)
	return u, ok, passwordOf(u) + " (no " + c.Name() + " server answered)"
}

// passwordOf says whose password it is that decides when no server does.
func passwordOf(u auth.User) string {
	if u.PushedID != "" {
		return "the password from mothership"
	}
	return "the unit's own password"
}

// Change writes an administrator's new setting and puts its rule for the rights in force;
// refused (auth.ErrNoKeeper) if the rule names no administrator, or (OwnError) if the one chosen
// to log in by the unit's own password always cannot be. users are the accounts as
// the caller changes them (auth.Store.Hold). Their lock is taken before the setting's: a
// login, which needs the setting, does not wait for whoever has the accounts.
func (ch *Checker) Change(users *auth.Store, c Config) error { return ch.ChangeCA(users, c, nil) }

// ChangeCA is Change with another CA for the servers' certificates (PEM; nil: the one there is), so
// that the setting is never in force with the CA of another.
func (ch *Checker) ChangeCA(users *auth.Store, c Config, ca []byte) error {
	users, release, err := users.Hold()
	if err != nil {
		return err
	}
	defer release()
	if err := c.checkOwn(users); err != nil {
		return err
	}
	if ch.LDAP != nil {
		defer ch.LDAP.Wake()
	}
	ch.setting.Lock()
	defer ch.setting.Unlock()
	if err := users.ChangeRule(c.RuleIn(users), func() error { return saveWithCA(ch.Path, c, ca) }); err != nil {
		return err
	}
	// Known from here on, whether or not it can be read back at the next login.
	if set, err := Load(ch.Path); err == nil {
		ch.last = &set
	} else if c.Transport != "tls" {
		ch.last = &c
	} else {
		ch.last = nil
	}
	return nil
}

func saveWithCA(path string, c Config, ca []byte) error {
	if ca == nil {
		return Save(path, c)
	}
	dir := filepath.Dir(path)
	was, err := safefile.Read(filepath.Join(dir, CAFile))
	if err != nil && !absent(filepath.Join(dir, CAFile)) {
		return err
	}
	if err := SetCA(dir, ca); err != nil {
		return err
	}
	err = Save(path, c)
	if err != nil && was != nil {
		SetCA(dir, was)
	} else if err != nil {
		os.Remove(filepath.Join(dir, CAFile)) // there was none before
	}
	return err
}

// silent says whether no server answered, each having had its time: only then does the
// unit's own password count.
func silent(r Result) bool { return !r.Reached && !r.Cut }

// own checks the unit's own password; with it, the unit's own rights hold again.
func (ch *Checker) own(user, password string) (auth.User, bool) {
	u, ok := ch.Users.Check(user, password)
	if !ok {
		u, _ = ch.Users.Lookup(user)
		return u, false
	}
	if err := ch.Users.GiveOwnRights(user); err != nil {
		ch.note(fmt.Sprintf("the unit's own rights for %s hold, but that was not written: %v", user, err))
	}
	return ch.Users.Lookup(user)
}

// clean makes a server's text one printable line of at most 200 characters (it goes into
// the log and the activity record).
func clean(s string) string {
	b := []rune{}
	for _, r := range s {
		if !unicode.IsPrint(r) { // also what turns the direction of a line, or ends it
			r = ' '
		}
		b = append(b, r)
		if len(b) >= 200 {
			break
		}
	}
	return string(b)
}

func (ch *Checker) note(s string) {
	if ch.Log != nil {
		ch.Log(s)
	}
}

// Test asks the servers about one login, for the setting's panel: the answer, or why none.
func Test(ctx context.Context, c Config, user, password string) Result {
	r := Check(ctx, c, user, password, "")
	r.Message = clean(r.Message)
	return r
}
