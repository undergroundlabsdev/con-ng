// SPDX-License-Identifier: GPL-2.0-only

package systems

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"slices"
	"strings"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/portlabel"
)

// A system can be reached through a TCP port of this unit: con-ng ends the user's TLS there and
// passes the bytes to the device, unchanged and not looked at. The "web" protocols differ from
// the others only in the form and in what a click does; "HTTP" says that a browser can open it.
// (docs/superpowers/specs/2026-12-24-tls-proxy-and-login-guard-design.md, B1)

// The protocols of such systems.
const (
	WebTLS    = "web-tls"
	WebOldTLS = "web-oldtls"
	WebTCP    = "web-tcp"
	TLS       = "tls"
	OldTLS    = "oldtls"
	TCP       = "tcp"
)

var proxyNames = map[string]string{
	WebTLS:    "a web page over TLS",
	WebOldTLS: "a web page over old SSL/TLS (insecure)",
	WebTCP:    "a web page (not encrypted)",
	TLS:       "a port, TLS",
	OldTLS:    "a port, old SSL/TLS (insecure)",
	TCP:       "a port, TCP (not encrypted)",
}

// The limits of Def.OpenMin, minutes, and what is meant by none.
const (
	MinOpen     = 5
	MaxOpen     = 1440
	DefaultOpen = 60
)

// Links' ports are picked from here first: a browser keeps storage and service workers for a
// name and port, so a number should not come again soon for another device.
const (
	firstPick, lastPick = 3300, 3999
	FirstPort           = 1024 // the lowest port of a system
)

// ErrProxied refuses what only a system reached by SSH has.
var ErrProxied = errors.New("this system is reached through a port of its own: people log in at the device itself, and nothing is saved for it")

// Proxied says whether the system is reached through a TCP port of this unit.
func (d Def) Proxied() bool { return proxyNames[d.Protocol] != "" }

// IsWeb says whether a browser opens it.
func (d Def) IsWeb() bool { return d.Proxied() && strings.HasPrefix(d.Protocol, "web-") }

// DeviceTLS is what con-ng speaks with the device: "none", "new" or "old".
func (d Def) DeviceTLS() string {
	switch d.Protocol {
	case WebTLS, TLS:
		return "new"
	case WebOldTLS, OldTLS:
		return "old"
	}
	return "none"
}

// Shows is what people get: "link" (a click opens the page), "port" (they are told the
// port) or "both".
func (d Def) Shows() string {
	switch {
	case !d.IsWeb():
		return "port"
	case d.Present == "":
		return "link"
	}
	return d.Present
}

// OpenFor is how long a click opens the port, in minutes.
func (d Def) OpenFor() int {
	if d.OpenMin == 0 {
		return DefaultOpen
	}
	return d.OpenMin
}

// PortAt is the system's port on this unit, 0 for a system that has none.
func (d Def) PortAt() int {
	if !d.Proxied() {
		return 0
	}
	return d.SSHPort
}

// ProxyReady says why the system cannot be opened on this unit: nil if it can.
func (d Def) ProxyReady() error {
	switch {
	case !d.Proxied():
		return errors.New("this system has no port to open")
	case d.DeviceTLS() == "none":
		return nil
	case d.Cert == nil:
		return errors.New("no certificate is accepted for this device yet: an administrator has to make the first connection")
	case d.Cert.Via != "":
		return errors.New("through mothership only: this unit cannot speak with the device itself")
	}
	return nil
}

func usedBy(port int, who string) error {
	return fmt.Errorf("TCP port %d is used by %s", port, who)
}

// checkProxied is checkProtocol for such a system.
func (d Def) checkProxied(saved bool) error {
	if d.Username != "" || d.Key != "" || !d.Algorithms.empty() || d.HostKey != "" {
		return ErrProxied
	}
	if d.Screen != nil {
		return errors.New("a system reached through a port has no screen")
	}
	if saved {
		return nil // loadedProxied has put it right
	}
	if d.LogOff || d.IdleMin != 0 || len(d.Alerts) != 0 {
		return errors.New("such a system has no port log, no idle time and no texts to alert on")
	}
	switch {
	case d.Present != "" && !d.IsWeb():
		return errors.New("only a web page has a presentation")
	case !slices.Contains([]string{"", "link", "port", "both"}, d.Present):
		return fmt.Errorf("the presentation %q: link, port or both", d.Present)
	case d.OpenMin != 0 && (d.OpenMin < MinOpen || d.OpenMin > MaxOpen):
		return fmt.Errorf("open for %d minutes: %d to %d", d.OpenMin, MinOpen, MaxOpen)
	case d.Shows() == "link" && d.SSHPort == 0: // con-ng picks it
	case d.SSHPort == 443:
		return errors.New("TCP port 443 is the web UI")
	case d.SSHPort < FirstPort || d.SSHPort > 65535:
		return fmt.Errorf("the port on this unit: %d to 65535", FirstPort)
	}
	return nil
}

// checkCert says whether c can be the accepted certificate of d's device.
func (d Def) checkCert(c *Cert) error {
	if err := c.check(); err != nil {
		return err
	}
	switch old := c.TLS != "1.2" && c.TLS != "1.3"; d.DeviceTLS() {
	case "none":
		return errors.New("this system's connection has no certificate")
	case "new":
		if old {
			return fmt.Errorf("TLS %s is old: choose old SSL/TLS", c.TLS)
		}
	case "old":
		if c.TLS == "1.3" {
			return errors.New("TLS 1.3 is not old: choose TLS")
		}
	}
	return nil
}

// loadedProxied is loaded for such a system. What an older version may have changed (it takes
// the system for one reached by SSH) is put right; what is not understood gets the careful
// default. A port that cannot be is none, and MendPorts looks after it.
func loadedProxied(d Def) Def {
	d.Username, d.HostKey, d.Key, d.Algorithms = "", "", "", Algos{}
	d.SSHOff, d.LogOff, d.IdleMin, d.Alerts, d.Screen = true, false, 0, nil, nil
	if !d.IsWeb() || d.Present != "port" && d.Present != "both" {
		d.Present = ""
	}
	if d.OpenMin < MinOpen || d.OpenMin > MaxOpen {
		d.OpenMin = 0
	}
	if d.SSHPort < FirstPort || d.SSHPort > 65535 {
		d.SSHPort = 0
	}
	if d.Cert != nil && d.checkCert(d.Cert) != nil {
		d.Cert = nil
	}
	return d
}

// PickPort is a free port for a link: at random from 3300 to 3999, or, if all are taken, the
// first free one from 1024 on. random nil: the system's.
func PickPort(taken func(int) bool, random io.Reader) (int, error) {
	if random == nil {
		random = rand.Reader
	}
	var free []int
	for p := firstPick; p <= lastPick; p++ {
		if !taken(p) {
			free = append(free, p)
		}
	}
	if len(free) > 0 {
		i, err := rand.Int(random, big.NewInt(int64(len(free))))
		if err != nil {
			return 0, err
		}
		return free[i.Int64()], nil
	}
	for p := FirstPort; p <= 65535; p++ {
		if !taken(p) {
			return p, nil
		}
	}
	return 0, errors.New("no TCP port of this unit is free")
}

// TakenBy is what has TCP port port of this unit, for system n: "port 5", "NET-C", "the web UI";
// "" for nothing.
func (s *Store) TakenBy(n, port int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.takenBy(n, port)
}

func (s *Store) takenBy(n, port int) string {
	for _, m := range sortedNumbers(s.defs) {
		if d := s.defs[m]; m != n && port != 0 && (d.SSHAt() == port || d.PortAt() == port) {
			return portlabel.Label(m)
		}
	}
	if s.Taken != nil {
		return s.Taken(n, port)
	}
	return ""
}

func (s *Store) pick(n int) (int, error) {
	return PickPort(func(p int) bool { return s.takenBy(n, p) != "" }, nil)
}

// settlePort gives def its port and keeps what is accepted for its device, as long as it is the
// same one and the same way to it. A link's port is con-ng's to choose, once; any other is
// checked. Called with s.mu held, by set.
func (s *Store) settlePort(def *Def, old Def, unpin bool) error {
	if !def.Proxied() {
		if p := def.SSHAt(); p != 0 {
			for _, m := range sortedNumbers(s.defs) {
				if m != def.N && s.defs[m].PortAt() == p {
					return usedBy(p, portlabel.Label(m))
				}
			}
		}
		return nil
	}
	def.SSHOff = true // it has no SSH server, in no version
	if def.Present == "link" {
		def.Present = "" // the default is not written
	}
	if def.OpenMin == DefaultOpen {
		def.OpenMin = 0
	}
	has := old.PortAt()
	if def.Shows() == "link" {
		def.SSHPort = has
	}
	switch {
	case def.SSHPort == 0:
		p, err := s.pick(def.N)
		if err != nil {
			return err
		}
		def.SSHPort = p
	case def.SSHPort != has:
		if who := s.takenBy(def.N, def.SSHPort); who != "" {
			return usedBy(def.SSHPort, who)
		}
	}
	if !unpin && old.Cert != nil && old.DeviceTLS() == def.DeviceTLS() && old.Host == def.Host && old.TCPPort == def.TCPPort {
		c := *old.Cert
		def.Cert = &c
	}
	return nil
}

// MendPorts gives each link whose port something else has (after a restore) another one. Any
// other system keeps its number, and stays closed while it is taken (TakenBy).
func (s *Store) MendPorts() error {
	if s.broken != nil {
		return nil
	}
	mended, err := s.mendPorts()
	if mended {
		s.changed()
	}
	return err
}

func (s *Store) mendPorts() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next, lines := maps.Clone(s.defs), map[int]string{}
	was := s.defs
	defer func() { s.defs = was }()
	s.defs = next // each is picked beside those picked before it
	for _, n := range sortedNumbers(next) {
		d := next[n]
		if !d.Proxied() || d.Shows() != "link" {
			continue
		}
		who := s.takenBy(n, d.SSHPort)
		if d.SSHPort != 0 && who == "" {
			continue
		}
		p, err := s.pick(n)
		if err != nil {
			return false, err
		}
		if who == "" {
			lines[n] = fmt.Sprintf("system %s: it has TCP port %d now", portlabel.Label(n), p)
		} else {
			lines[n] = fmt.Sprintf("system %s: TCP port %d is used by %s: it has TCP port %d now", portlabel.Label(n), d.SSHPort, who, p)
		}
		d.SSHPort = p
		next[n] = d
	}
	if len(lines) == 0 {
		return false, nil
	}
	if err := s.writeDefs(next); err != nil {
		return false, err
	}
	was = next
	for _, n := range slices.Sorted(maps.Keys(lines)) {
		s.audit("-", lines[n], audit.About(n))
	}
	return true, nil
}

// AcceptCert makes c, as it was shown to an administrator, the certificate that system n's
// device must have; nil takes the accepted one away. at is where the device was looked at, and
// with which strength: ErrChanged if the system is another by now.
func (s *Store) AcceptCert(n int, at Place, c *Cert, by string) error {
	if err := s.refused(); err != nil {
		return err
	}
	if err := s.acceptCert(n, at, c, by); err != nil {
		return err
	}
	s.changed()
	return nil
}

func (s *Store) acceptCert(n int, at Place, c *Cert, by string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.defs[n]
	switch {
	case !ok:
		return fmt.Errorf("there is no system %s", portlabel.Label(n))
	case !d.Proxied():
		return errors.New("this system has no certificate")
	case d.Place() != at:
		return ErrChanged
	}
	line := fmt.Sprintf("system %s: no certificate is accepted any more", portlabel.Label(n))
	d.Cert = nil
	if c != nil {
		if err := d.checkCert(c); err != nil {
			return err
		}
		k := *c
		d.Cert = &k
		how := "TLS"
		if d.DeviceTLS() == "old" {
			how = "old SSL/TLS (insecure)"
		}
		line = fmt.Sprintf("system %s: certificate accepted for %s, version %s: SHA-384 %s", portlabel.Label(n), how, c.TLS, c.SHA384)
		if c.Via != "" {
			line += ", seen by mothership, not by this unit"
		}
	}
	next := maps.Clone(s.defs)
	next[n] = d
	if err := s.writeDefs(next); err != nil {
		return err
	}
	s.defs = next
	s.audit(by, line, audit.About(n))
	return nil
}
