// SPDX-License-Identifier: GPL-2.0-only

// Package netcfg is the unit's network settings: its host name, and for each Ethernet
// socket DHCP, a fixed address, or off; and the DNS servers. It checks them and makes the
// files root applies them from (BusyBox ifupdown's interfaces, resolv.conf, the host name).
// The service keeps them in network.json in its state; it never applies them itself.
package netcfg

import (
	"con-ng/console/internal/safefile"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Iface is one Ethernet socket's settings.
type Iface struct {
	Mode    string `json:"mode"`              // "dhcp", "static" or "off"
	Address string `json:"address,omitempty"` // static: "192.0.2.10/24"
	Gateway string `json:"gateway,omitempty"` // static, optional: "192.0.2.1"
	// IPv6: "auto" (router advertisements), "static", "off"; "" follows IPv4 (auto while
	// IPv4 is on, off while it is off).
	V6        string `json:"v6,omitempty"`
	V6Address string `json:"v6_address,omitempty"` // static: "2001:db8::10/64"
	V6Gateway string `json:"v6_gateway,omitempty"` // static, optional; may be link-local (fe80::1)
}

// v6 is a socket's IPv6 mode, "" resolved.
func (i Iface) v6() string {
	if i.V6 != "" {
		return i.V6
	}
	if i.Mode == "off" {
		return "off"
	}
	return "auto"
}

// on says whether a socket is used at all.
func (i Iface) on() bool { return i.Mode != "off" || i.v6() != "off" }

// v6prefix checks a fixed IPv6 address and its gateway.
func v6prefix(name string, i Iface) error {
	p, err := netip.ParsePrefix(i.V6Address)
	if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() < 1 {
		return fmt.Errorf("%s: the IPv6 address %q is not an IPv6 address with its prefix, such as 2001:db8::10/64", name, i.V6Address)
	}
	if p.Addr().IsLinkLocalUnicast() || p.Addr().IsMulticast() || p.Addr().IsLoopback() {
		return fmt.Errorf("%s: %s cannot be a fixed address (link-local, multicast or loopback)", name, p.Addr())
	}
	if i.V6Gateway != "" {
		g, err := netip.ParseAddr(i.V6Gateway)
		if err != nil || g.Zone() != "" || !g.Is6() || g.Is4In6() || (!g.IsLinkLocalUnicast() && !p.Masked().Contains(g)) || g == p.Addr() {
			return fmt.Errorf("%s: the IPv6 gateway %q is neither link-local nor another address in %s", name, i.V6Gateway, p.Masked())
		}
	}
	return nil
}

// address4or6 says whether s is an IPv4 or IPv6 address (never one with a zone: what
// follows "%" is free text, and these values end up in files root acts on).
func address4or6(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Zone() == "" && (a.Is4() || (a.Is6() && !a.Is4In6()))
}

// canon is an address as it is written into root's files: re-made from its parsed form,
// never the text as given. A host name (already checked) is kept as it is.
func canon(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String()
	}
	return s
}

// Config is the unit's network settings.
type Config struct {
	Hostname string   `json:"hostname"`
	Eth0     Iface    `json:"eth0"` // the top socket
	Eth1     Iface    `json:"eth1"`
	DNS      []string `json:"dns,omitempty"` // used when no socket takes DHCP
	// NTP are the time servers (addresses or names); none: those DHCP offers, if any.
	NTP []string `json:"ntp,omitempty"`
	// Syslog is a server the unit's log (alerts included) is sent to: an address or a
	// name, with ":port" if not 514; "" for none.
	Syslog string `json:"syslog,omitempty"`
	// RollbackMinutes is how long a change waits to be confirmed before it is undone: 2, 4,
	// 6, 8 or 10; 0 (not set) is 2. A change is on trial for the time in the confirmed
	// settings, not for the one it sets itself.
	RollbackMinutes int `json:"rollback_minutes,omitempty"`
	// Trial is the id of a change waiting to be confirmed; empty once it is.
	Trial string `json:"trial,omitempty"`
}

// DefaultRollbackMinutes is the rollback time when none is set.
const DefaultRollbackMinutes = 2

// Rollback is the rollback time in minutes, the default resolved.
func (c Config) Rollback() int {
	if c.RollbackMinutes == 0 {
		return DefaultRollbackMinutes
	}
	return c.RollbackMinutes
}

// Default is what a unit has before anyone sets anything: as the image starts it.
func Default() Config {
	return Config{Hostname: "con-ng", Eth0: Iface{Mode: "dhcp"}, Eth1: Iface{Mode: "off"}}
}

var label = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if !label.MatchString(l) {
			return false
		}
	}
	return true
}

// prefix checks a static socket's address: IPv4, /8 to /30, neither the network's own
// address nor its broadcast.
func prefix(name string, i Iface) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(i.Address)
	if err != nil {
		return p, fmt.Errorf("%s: the address %q is not an address with its prefix, such as 192.0.2.10/24", name, i.Address)
	}
	if !p.Addr().Is4() {
		return p, fmt.Errorf("%s: only IPv4 addresses", name)
	}
	if p.Bits() < 8 || p.Bits() > 30 {
		return p, fmt.Errorf("%s: a prefix from /8 to /30", name)
	}
	nw := p.Masked()
	a := p.Addr().As4()
	n := nw.Addr().As4()
	host := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	base := uint32(n[0])<<24 | uint32(n[1])<<16 | uint32(n[2])<<8 | uint32(n[3])
	last := base | (1<<(32-p.Bits()) - 1)
	if host == base || host == last {
		return p, fmt.Errorf("%s: %s is the network's own address or its broadcast", name, p.Addr())
	}
	return p, nil
}

// Validate says whether the settings can be applied, and why not.
func (c Config) Validate() error {
	if !validHost(c.Hostname) {
		return fmt.Errorf("the host name %q: letters, digits and '-' (not first or last), in parts joined by '.'", c.Hostname)
	}
	if m := c.RollbackMinutes; m != 0 && (m < 2 || m > 10 || m%2 != 0) {
		return fmt.Errorf("the rollback time %d minutes: 2, 4, 6, 8 or 10", m)
	}
	var nets []netip.Prefix
	gateways, on := 0, 0
	for _, s := range []struct {
		name string
		i    Iface
	}{{"eth0", c.Eth0}, {"eth1", c.Eth1}} {
		switch s.i.V6 {
		case "", "auto", "off":
		case "static":
			if err := v6prefix(s.name, s.i); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s: IPv6 %q is not auto, static or off", s.name, s.i.V6)
		}
		if s.i.on() {
			on++
		}
		switch s.i.Mode {
		case "off", "dhcp":
			continue
		case "static":
		default:
			return fmt.Errorf("%s: %q is not dhcp, static or off", s.name, s.i.Mode)
		}
		p, err := prefix(s.name, s.i)
		if err != nil {
			return err
		}
		for _, o := range nets {
			if o.Overlaps(p) {
				return fmt.Errorf("%s: %s overlaps the other socket's network", s.name, p.Masked())
			}
		}
		nets = append(nets, p)
		if s.i.Gateway != "" {
			g, err := netip.ParseAddr(s.i.Gateway)
			if err != nil || !g.Is4() || !p.Masked().Contains(g) || g == p.Addr() {
				return fmt.Errorf("%s: the gateway %q is not another address in %s", s.name, s.i.Gateway, p.Masked())
			}
			gateways++
		}
	}
	if on == 0 {
		return errors.New("at least one socket must be on: with both off nobody could reach the unit")
	}
	if gateways > 1 {
		return errors.New("one gateway at most")
	}
	if len(c.DNS) > 3 {
		return errors.New("at most 3 DNS servers")
	}
	for _, d := range c.DNS {
		if !address4or6(d) {
			return fmt.Errorf("the DNS server %q is not an IPv4 or IPv6 address", d)
		}
	}
	if c.Syslog != "" {
		if _, err := syslogTarget(c.Syslog); err != nil {
			return err
		}
	}
	if len(c.NTP) > 3 {
		return errors.New("at most 3 time servers")
	}
	for _, n := range c.NTP {
		if !address4or6(n) && !validHost(n) {
			return fmt.Errorf("the time server %q is not an address or a host name", n)
		}
	}
	return nil
}

// Load reads the settings; no file gives the defaults. A file that cannot be read or holds
// settings that cannot be applied is an error.
func Load(path string) (Config, error) {
	data, err := safefile.Read(path)
	if errors.Is(err, os.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return Config{}, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Save writes the settings whole (temporary file, rename), mode 0600.
func Save(path string, c Config) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".network-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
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
	return safefile.Rename(tmp.Name(), path)
}

// Interfaces is the settings as BusyBox ifupdown's interfaces file. A socket that is off is
// not in it.
func Interfaces(c Config) string {
	var b strings.Builder
	b.WriteString("# Made by con-consoled network-files from the network settings.\nauto lo\niface lo inet loopback\n")
	for _, s := range []struct {
		name string
		i    Iface
	}{{"eth0", c.Eth0}, {"eth1", c.Eth1}} {
		if !s.i.on() {
			continue
		}
		fmt.Fprintf(&b, "\nauto %s\n", s.name)
		switch s.i.Mode {
		case "dhcp":
			fmt.Fprintf(&b, "iface %s inet dhcp\n", s.name)
		case "static":
			p, _ := netip.ParsePrefix(s.i.Address)
			mask := net.IP(net.CIDRMask(p.Bits(), 32)).String()
			fmt.Fprintf(&b, "iface %s inet static\n\taddress %s\n\tnetmask %s\n", s.name, p.Addr(), mask)
			if s.i.Gateway != "" {
				fmt.Fprintf(&b, "\tgateway %s\n", canon(s.i.Gateway))
			}
		}
		switch s.i.v6() {
		case "static":
			p, _ := netip.ParsePrefix(s.i.V6Address)
			fmt.Fprintf(&b, "iface %s inet6 static\n\taddress %s\n\tnetmask %d\n", s.name, p.Addr(), p.Bits())
			if s.i.V6Gateway != "" {
				fmt.Fprintf(&b, "\tgateway %s\n", canon(s.i.V6Gateway))
			}
		case "auto":
			if s.i.Mode == "off" { // IPv6 alone: the link must still come up
				fmt.Fprintf(&b, "iface %s inet6 manual\n\tup ip link set dev %s up\n\tdown ip link set dev %s down\n", s.name, s.name, s.name)
			}
		}
	}
	return b.String()
}

// IPv6 is each socket's IPv6 mode, one a line, as root applies it to the kernel's
// per-socket settings: "eth0 auto", "eth0 static" (with " ra" when no gateway is set, so
// that routes still come from router advertisements), "eth0 off".
func IPv6(c Config) string {
	var b strings.Builder
	for _, s := range []struct {
		name string
		i    Iface
	}{{"eth0", c.Eth0}, {"eth1", c.Eth1}} {
		m := s.i.v6()
		if m == "static" && s.i.V6Gateway == "" {
			m += " ra"
		}
		fmt.Fprintf(&b, "%s %s\n", s.name, m)
	}
	return b.String()
}

// syslogTarget makes a syslog server setting into "host:port" (IPv6 in brackets).
func syslogTarget(s string) (string, error) {
	host, port := s, "514"
	if h, p, err := net.SplitHostPort(s); err == nil {
		host, port = h, p
	} else if strings.HasPrefix(s, "[") {
		return "", fmt.Errorf("the syslog server %q: an IPv6 address with a port is [address]:port", s)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("the syslog server %q: the port is 1 to 65535", s)
	}
	if !address4or6(host) && !validHost(host) {
		return "", fmt.Errorf("the syslog server %q is not an address or a host name", s)
	}
	return net.JoinHostPort(canon(host), strconv.Itoa(n)), nil
}

// Syslog is the syslog server as syslogd -R takes it, "" for none.
func Syslog(c Config) string {
	t, _ := syslogTarget(c.Syslog)
	if c.Syslog == "" {
		return ""
	}
	return t
}

// NTP is the time servers, one a line ("" when none are set: DHCP's are used).
func NTP(c Config) string {
	var b strings.Builder
	for _, n := range c.NTP {
		b.WriteString(canon(n) + "\n")
	}
	return b.String()
}

// Resolv is resolv.conf for the DNS servers, or "" when a socket takes DHCP (the DHCP
// client writes resolv.conf then).
func Resolv(c Config) string {
	if c.Eth0.Mode == "dhcp" || c.Eth1.Mode == "dhcp" {
		return ""
	}
	var b strings.Builder
	for _, d := range c.DNS {
		fmt.Fprintf(&b, "nameserver %s\n", canon(d))
	}
	return b.String()
}

// Running gives the settings in force, and whether the last change was undone: the wanted
// ones, unless their change is neither on trial nor the good one and was written longer
// ago than root's round takes (then root put the good ones back, the defaults if there are
// none). A next change starts from what Running gives.
func Running(wanted Config, written time.Time, good Config, onTrial bool) (Config, bool) {
	if !onTrial && wanted.Trial != "" && wanted.Trial != good.Trial && time.Since(written) > 10*time.Second {
		return good, true
	}
	return wanted, false
}
