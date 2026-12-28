// SPDX-License-Identifier: GPL-2.0-only

package systems

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portlabel"
)

// A system with a screen (VNC, RDP, iLO 4) is drawn by the browser, on a page of its own. It
// has no terminal, no port on this unit, no host key and no port log. How it is logged in to
// (Sec, and Cert where there is one) is what an administrator accepted at First connection:
// only that is used from then on, and nothing opens before.
// (docs/superpowers/specs/2026-12-25-screens-design.md, section 3)

// Screen is what a system with a screen has beside the members of all systems.
type Screen struct {
	// User and Domain are the login at the device; Domain for RDP only.
	User   string `json:"user"`
	Domain string `json:"domain"`
	// Sec is the accepted login (ways), "" for none; TLS the strength accepted with it: "new",
	// "old", or "" for a login without TLS. Only AcceptScreen sets them.
	Sec string `json:"sec"`
	TLS string `json:"tls"`
	// Via is "mothership" if the mothership saw what was accepted, not this unit, and there is
	// no certificate to say so.
	Via string `json:"via,omitempty"`
	// ViewOnly: nobody can type or click, whatever their right.
	ViewOnly bool `json:"view_only"`
}

// Cert is a device's accepted certificate.
type Cert struct {
	SHA384 string `json:"sha384"`          // of the DER, 96 hex digits
	TLS    string `json:"tls"`             // the version it was accepted with: "ssl3", "1.0" to "1.3"
	At     string `json:"at"`              // the day it was accepted
	Until  string `json:"until,omitempty"` // the day it ends (RDP)
	Via    string `json:"via,omitempty"`   // "mothership": seen by it, not by this unit
}

// way is a login that a protocol knows: whether the device shows a certificate, whether the
// login may be saved, and the strengths of TLS it can have.
type way struct {
	cert, save bool
	tls        []string // of "new" and "old"; none for a login without TLS
}

var (
	bothTLS = []string{"new", "old"}
	oldTLS  = []string{"old"}
)

var ways = map[string]map[string]way{
	VNC: {
		"x509-plain": {cert: true, save: true, tls: bothTLS},
		"x509-vnc":   {cert: true, save: true, tls: bothTLS},
		"tls-vnc":    {save: true, tls: bothTLS},
		"vnc":        {save: true},
		// The password itself goes to whoever pretends to be the device: typed each time.
		"tls-plain": {tls: bothTLS},
		"x509-none": {cert: true, tls: bothTLS},
		"tls-none":  {tls: bothTLS},
		"none":      {},
	},
	RDP: {
		"nla":     {cert: true, save: true, tls: bothTLS},
		"nla-old": {cert: true, save: true, tls: bothTLS},
		"tls":     {cert: true, tls: bothTLS}, // people log in on Windows' own screen
	},
	ILO4: {
		"login": {cert: true, save: true, tls: oldTLS}, // its key has 1024 bits
	},
}

var screenNames = map[string]string{VNC: "VNC", RDP: "RDP", ILO4: "iLO 4"}

// The limits of a system with a screen.
const (
	MaxScreenText  = 256 // bytes of User and Domain
	MinScreenIdle  = 5   // minutes
	idleIfNotGiven = 60
)

var (
	// ErrScreen refuses what only a system reached by SSH has.
	ErrScreen = errors.New("this system is shown as a screen: it has no host key, no key and no terminal")
	// ErrNotAccepted: a screen does not open, and nothing is saved for it, before First connection.
	ErrNotAccepted = errors.New("nothing is accepted for this device yet: an administrator has to make the first connection")
)

// ErrChanged refuses a decision that was made on what the system was before.
var ErrChanged = errors.New("this system was changed meanwhile, and nothing was done: look at it again")

// Place is where a device was looked at.
type Place struct {
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	TCPPort  int    `json:"tcp_port"`
}

// Place is where the system is.
func (d Def) Place() Place { return Place{d.Proto(), d.Host, d.TCPPort} }

// Shown is what a person had before them when they decided on a system's password: where it
// goes, as whom, and what the device proves itself with.
type Shown struct {
	Place
	User   string `json:"user"`
	Domain string `json:"domain"`
	Sec    string `json:"sec"`
	TLS    string `json:"tls"`
	// Pin is the accepted certificate's SHA-384, or the host key's fingerprint; "" for none.
	Pin string `json:"pin"`
}

// Shown is the system as it is now.
func (d Def) Shown() Shown {
	v := Shown{Place: d.Place(), Pin: pinOf(d)}
	v.User, v.Domain = d.login()
	if d.Screen != nil {
		v.Sec, v.TLS = d.Screen.Sec, d.Screen.TLS
	}
	if v.Pin == "none" {
		v.Pin = ""
	}
	return v
}

// IsScreen says whether the system is shown as a screen.
func (d Def) IsScreen() bool { return ways[d.Protocol] != nil }

// way is the accepted login's.
func (d Def) way() (way, bool) {
	if d.Screen == nil {
		return way{}, false
	}
	w, ok := ways[d.Protocol][d.Screen.Sec]
	return w, ok
}

// ScreenReady says why the system's screen cannot be opened: nil if it can.
func (d Def) ScreenReady() error {
	if !d.IsScreen() {
		return errors.New("this system has no screen")
	}
	if _, ok := d.way(); !ok {
		return ErrNotAccepted
	}
	return nil
}

// ScreenIdle is how long a screen of it stays without a key or the mouse.
func (d Def) ScreenIdle() time.Duration {
	if d.IdleMin == 0 {
		return idleIfNotGiven * time.Minute
	}
	return time.Duration(d.IdleMin) * time.Minute
}

// maySave says why no password can be saved for the system's screen: nil if one can.
func (d Def) maySave() error {
	if err := d.ScreenReady(); err != nil {
		return err
	}
	if w, _ := d.way(); w.save {
		return nil
	}
	if d.Screen.Sec == "tls-plain" {
		return errors.New("this login is typed each time: somebody who pretends to be the device would get the password")
	}
	return errors.New("con-ng does not log in to this device: there is no password to save")
}

// boundTo is what a password was saved for, as its record has it: "" for SSH, whose records have
// always been without it, "vnc/x509-plain/new" for a screen.
func (d Def) boundTo() string {
	switch {
	case d.Proto() == SSH:
		return ""
	case !d.IsScreen() || d.Screen == nil:
		return d.Protocol
	}
	tls := d.Screen.TLS
	if tls == "" {
		tls = "none"
	}
	return d.Protocol + "/" + d.Screen.Sec + "/" + tls
}

// checkScreen is checkProtocol for a system with a screen.
func (d Def) checkScreen() error {
	if d.Username != "" || d.Key != "" || !d.Algorithms.empty() || d.HostKey != "" {
		return ErrScreen
	}
	if d.Present != "" || d.OpenMin != 0 {
		return errors.New("a screen has no presentation and no time")
	}
	if !d.SSHOff || d.SSHPort != 0 {
		return errors.New("a screen has no port on this unit")
	}
	if len(d.Alerts) != 0 || d.LogOff {
		return errors.New("a screen has no port log and no texts to alert on")
	}
	if d.IdleMin != 0 && (d.IdleMin < MinScreenIdle || d.IdleMin > portcfg.MaxIdleMin) {
		return fmt.Errorf("idle time %d minutes: %d to %d (a screen's place is not kept for ever)", d.IdleMin, MinScreenIdle, portcfg.MaxIdleMin)
	}
	if d.Screen == nil {
		return errors.New("the screen's settings are needed")
	}
	for _, s := range []string{d.Screen.User, d.Screen.Domain} {
		if len(s) > MaxScreenText || hasControl(s) || !utf8.ValidString(s) {
			return fmt.Errorf("the user name and the domain at the device: at most %d bytes, no control characters", MaxScreenText)
		}
	}
	if d.Protocol != RDP && d.Screen.Domain != "" {
		return fmt.Errorf("%s has no domain", screenNames[d.Protocol])
	}
	if d.Protocol == RDP && d.Screen.ViewOnly {
		return errors.New("RDP has no view only: con-ng could not enforce it")
	}
	return nil
}

// checkAccepted says whether what is accepted for the screen, if anything is, is one of the
// protocol's logins with what belongs to it.
func (d Def) checkAccepted() error {
	sc := d.Screen
	if sc.Sec == "" {
		if sc.TLS != "" || sc.Via != "" || d.Cert != nil {
			return errors.New("a certificate without a login")
		}
		return nil
	}
	w, ok := d.way()
	switch {
	case !ok:
		return fmt.Errorf("%s has no login %q", screenNames[d.Protocol], sc.Sec)
	case w.tls == nil && sc.TLS != "", w.tls != nil && !slices.Contains(w.tls, sc.TLS):
		return fmt.Errorf("the login %q with the strength %q", sc.Sec, sc.TLS)
	case w.cert != (d.Cert != nil):
		return fmt.Errorf("the login %q needs a certificate, or has none", sc.Sec)
	case sc.Via != "" && (sc.Via != viaMothership || d.Cert != nil):
		return fmt.Errorf("seen by %q", sc.Via)
	}
	if d.Cert != nil {
		return d.Cert.check()
	}
	return nil
}

const viaMothership = "mothership"

// certNotice is how long before its end a certificate's end is said, clockSet 2026-01-01: a clock
// before it was never set.
const (
	certNotice = 45 * 24 * time.Hour
	clockSet   = 1767225600
)

// CertEnds is the day until which the accepted certificate of a Windows is good, if that is
// soon or past: Windows makes a new one by itself, which an administrator then has to accept.
// Otherwise, and while the unit's clock is not set, "".
func (d Def) CertEnds(now time.Time) string {
	if d.Protocol != RDP || d.Cert == nil || d.Cert.Until == "" || now.Unix() < clockSet {
		return ""
	}
	end, err := time.Parse(time.DateOnly, d.Cert.Until)
	if err != nil || end.Sub(now) > certNotice {
		return ""
	}
	return d.Cert.Until
}

func (c *Cert) check() error {
	if len(c.SHA384) != 96 || strings.Trim(c.SHA384, "0123456789abcdef") != "" {
		return errors.New("a certificate is named by its SHA-384, 96 hex digits")
	}
	switch c.TLS {
	case "ssl3", "1.0", "1.1", "1.2", "1.3":
	default:
		return fmt.Errorf("there is no TLS version %q", c.TLS)
	}
	for _, day := range []string{c.At, c.Until} {
		if _, err := time.Parse(time.DateOnly, day); err != nil && (day != "" || c.At == "") {
			return fmt.Errorf("%q is not a day", day)
		}
	}
	if c.Via != "" && c.Via != viaMothership {
		return fmt.Errorf("seen by %q", c.Via)
	}
	return nil
}

// loadedScreen is loaded for a system with a screen. What an older version may have changed
// (it takes the system for one reached by SSH) is put right, and an accepted login that is not
// one here (a newer version's) is not accepted: First connection again.
func loadedScreen(d Def) Def {
	d.Username, d.HostKey, d.Key, d.Algorithms = "", "", "", Algos{}
	d.SSHOff, d.SSHPort, d.LogOff, d.Alerts = true, 0, false, nil
	d.Present, d.OpenMin = "", 0
	if d.IdleMin > 0 && d.IdleMin < MinScreenIdle {
		d.IdleMin = MinScreenIdle
	}
	if d.Screen == nil {
		d.Screen = &Screen{}
	}
	if d.checkAccepted() != nil {
		d = unaccepted(d)
	}
	return d
}

// unaccepted is d with nothing accepted.
func unaccepted(d Def) Def {
	sc := *d.Screen
	sc.Sec, sc.TLS, sc.Via = "", "", ""
	d.Screen, d.Cert = &sc, nil
	return d
}

// withAccepted is def, a changed definition, with what was accepted for old: as long as it is
// the same device by the same protocol.
func withAccepted(def, old Def, unpin bool) Def {
	def = unaccepted(def)
	if unpin || old.Protocol != def.Protocol || old.Host != def.Host || old.TCPPort != def.TCPPort {
		return def
	}
	def.Screen.Sec, def.Screen.TLS, def.Screen.Via, def.Cert = old.Screen.Sec, old.Screen.TLS, old.Screen.Via, old.Cert
	return clone(def)
}

// Accepted is what an administrator accepts at First connection.
type Accepted struct {
	Sec, TLS string
	Cert     *Cert  // for a login where the device shows one
	Via      string // "mothership": it saw this, not the unit
	// better: the same device by a better login (BetterLogin), as long as this is what is accepted.
	better *Def
}

// AcceptScreen makes a the one login used with system n's screen; the zero Accepted takes what
// was accepted away. A saved password goes on being used with what is accepted now, another
// certificate or another login, as an SSH system's does with another host key (PinKey). It is
// removed only if con-ng saves none for that login. at
// is where the device was looked at: ErrChanged if the system is elsewhere by now.
func (s *Store) AcceptScreen(n int, at Place, a Accepted, by string) error {
	if err := s.refused(); err != nil {
		return err
	}
	if err := s.acceptScreen(n, at, a, by); err != nil {
		if lost := (*PasswordLost)(nil); !errors.As(err, &lost) {
			return err
		}
		s.changed()
		return err
	}
	s.changed()
	return nil
}

// BetterLogin has con-ng use NLA as it is since Microsoft's update of March 2018 with system was, whose
// accepted login is the older form: the server has just made the new one, with the accepted
// certificate. From then on the older one is refused. The saved password stays.
func (s *Store) BetterLogin(was Def) error {
	if was.Protocol != RDP || was.Screen == nil || was.Screen.Sec != "nla-old" || was.Cert == nil {
		return errors.New("there is no better login")
	}
	return s.AcceptScreen(was.N, was.Place(), Accepted{Sec: "nla", TLS: was.Screen.TLS, Cert: was.Cert, better: &was}, "con-ng")
}

func (s *Store) acceptScreen(n int, at Place, a Accepted, by string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.defs[n]
	if !ok {
		return fmt.Errorf("there is no system %s", portlabel.Label(n))
	}
	if !old.IsScreen() {
		return errors.New("this system has no screen")
	}
	if old.Place() != at || a.better != nil && old.Shown() != a.better.Shown() {
		return ErrChanged
	}
	d := unaccepted(clone(old))
	d.Screen.Sec, d.Screen.TLS = a.Sec, a.TLS
	if a.Cert != nil {
		c := *a.Cert
		if a.Via != "" {
			c.Via = a.Via
		}
		d.Cert = &c
	} else {
		d.Screen.Via = a.Via
	}
	if err := d.checkAccepted(); err != nil {
		return err
	}
	next := maps.Clone(s.defs)
	next[n] = d
	if err := s.writeDefs(next); err != nil {
		return err
	}
	s.defs = next
	line := fmt.Sprintf("system %s: nothing is accepted for its screen any more", portlabel.Label(n))
	if a.Sec != "" {
		line = fmt.Sprintf("system %s: accepted for its screen: %s, login %s", portlabel.Label(n), screenNames[d.Protocol], a.Sec)
		if a.TLS != "" {
			line += ", " + a.TLS + " TLS"
		}
		if d.Cert != nil {
			line += ", certificate SHA-384 " + d.Cert.SHA384
		}
		if a.Via != "" {
			line += ", seen by the mothership"
		}
	}
	if a.better != nil {
		line = fmt.Sprintf("system %s: the server has been updated: from now on only the login nla is used, no longer nla-old", portlabel.Label(n))
	}
	stays := d.maySave() == nil
	sec, had := s.secrets[n]
	kept := recordOf(sec, d)
	switch {
	case had && !stays && a.Sec == "":
		line += "; its saved password is removed"
	case had && !stays:
		line += "; its saved password is removed: con-ng saves none for this login"
	case had && kept != sec:
		line += "; its saved password goes on being used"
	}
	s.audit(by, line, audit.About(n))
	switch {
	case had && !stays:
		return s.dropSecret(n)
	case had && kept != sec: // sealed anew: it is bound to what is accepted
		if err := s.keepSecret(n, kept); err != nil {
			delete(s.secrets, n) // as Load would find it: saved for the old one
			return &PasswordLost{n, "its password could not be kept", err}
		}
	}
	if sec, ok := s.lost[n]; ok && !(sec.savedFor(d) && sec.HostKeyFP == pinOf(d)) { // it cannot be sealed for what is accepted now
		return s.dropLost(n, by, "another login or certificate was accepted")
	}
	return nil
}

// keepSecret writes sec as system n's; dropSecret takes n's away. Called with s.mu held.
func (s *Store) keepSecret(n int, sec Secret) error {
	secs := maps.Clone(s.secrets)
	secs[n] = sec
	if err := s.writeSecrets(secs, s.priv); err != nil {
		return err
	}
	s.secrets = secs
	return nil
}

func (s *Store) dropSecret(n int) error {
	secs := maps.Clone(s.secrets)
	delete(secs, n)
	s.secrets = secs // Load leaves it out too: it was not saved for this definition
	if err := s.writeSecrets(secs, s.priv); err != nil {
		return &PasswordLost{n, "its old password could not be removed", err}
	}
	return nil
}

// HasWay says whether a protocol has a login of that name.
func HasWay(protocol, sec string) bool { _, ok := ways[protocol][sec]; return ok }

// WayHasCert says whether the device shows a certificate for a login.
func WayHasCert(protocol, sec string) bool { return ways[protocol][sec].cert }

// WayHasTLS says whether a login is inside TLS.
func WayHasTLS(protocol, sec string) bool { return ways[protocol][sec].tls != nil }

// Asks is what the accepted login needs: a user name, a password. Neither: con-ng does not log
// in, and people do it on the device's own screen, if at all.
func (d Def) Asks() (user, password bool) {
	if d.Screen == nil {
		return false, false
	}
	switch d.Screen.Sec {
	case "x509-plain", "tls-plain", "nla", "nla-old", "login":
		return true, true
	case "x509-vnc", "tls-vnc", "vnc":
		return false, true
	}
	return false, false
}

// vncOrder is the order in which con-ng proposes a VNC server's logins.
var vncOrder = []string{"x509-plain", "x509-vnc", "tls-vnc", "vnc", "tls-plain", "x509-none", "tls-none", "none"}

// Propose is the login of those offered that con-ng proposes, "" for none: one without a login
// is never proposed while one with a login is offered; and where the best are one that can give
// the password away and one that lets anybody in, the administrator chooses.
func Propose(protocol string, offered []string) string {
	if protocol == RDP && len(offered) == 1 { // the server has chosen
		return offered[0]
	}
	if protocol != VNC {
		return ""
	}
	for _, s := range vncOrder {
		if !slices.Contains(offered, s) {
			continue
		}
		if s == "tls-plain" && slices.Contains(offered, "x509-none") {
			return ""
		}
		return s
	}
	return ""
}
