// SPDX-License-Identifier: GPL-2.0-only

// Package netcfg is the unit's network settings: its host name, and for each Ethernet
// socket DHCP, a fixed address, or off; and the DNS servers. It checks them and makes the
// files root applies them from (BusyBox ifupdown's interfaces, resolv.conf, the host name).
// The service keeps them in network.json in its state; it never applies them itself.
package netcfg

import (
	"con-ng/console/internal/safefile"
	"encoding/binary"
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
)

// Iface is one Ethernet socket's settings.
type Iface struct {
	Mode    string `json:"mode"`              // "dhcp", "static" or "off"; "both" where net-both is offered
	Address string `json:"address,omitempty"` // static: "192.0.2.10/24"
	Gateway string `json:"gateway,omitempty"` // static, optional: "192.0.2.1"
	// IPv6: "auto" (router advertisements), "static", "off"; "" follows IPv4 (auto while
	// IPv4 is on, link-local only if router advertisements are not accepted; off while it
	// is off).
	V6        string `json:"v6,omitempty"`
	V6Address string `json:"v6_address,omitempty"` // static: "2001:db8::10/64"
	V6Gateway string `json:"v6_gateway,omitempty"` // static, optional; may be link-local (fe80::1)
	// AcceptRA, where accept-ra is offered: whether the socket takes router advertisements
	// (addresses and routes); nil is on where V6 says "auto" (so that settings from before
	// this keep working), else the socket's default, on for eth0 and off for eth1.
	AcceptRA *bool `json:"accept_ra,omitempty"`
	// DHCPServer, on a static socket where dhcp-server is offered: addresses handed out. This
	// is its name in the web API; the settings' files keep it elsewhere (FileJSON).
	DHCPServer *DHCPRange `json:"dhcp_server,omitempty"`
}

// DHCPRange is the addresses a socket's DHCP server hands out, first and last.
type DHCPRange struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Extensions a unit may offer beyond the SLC's network settings (the page's offers).
const (
	OfferBoth       = "net-both"
	OfferDHCPServer = "dhcp-server"
	OfferAcceptRA   = "accept-ra"
	// OfferDHCPServerEth1, beside OfferDHCPServer, narrows it: on eth1 only, the emergency
	// management port, never on the socket that is on the site's network.
	OfferDHCPServerEth1 = "dhcp-server-eth1"
)

// SLCOffers are those of the extensions that the SLC offers, and every unit with its software (see Offers).
var SLCOffers = []string{OfferAcceptRA, OfferDHCPServer, OfferDHCPServerEth1}

func offered(offers []string, name string) bool {
	for _, o := range offers {
		if o == name {
			return true
		}
	}
	return false
}

// dhcpRange checks a socket's DHCP server range against its prefix p and address.
func dhcpRange(name string, i Iface, p netip.Prefix) error {
	r := i.DHCPServer
	from, err1 := netip.ParseAddr(r.From)
	to, err2 := netip.ParseAddr(r.To)
	inside := func(a netip.Addr) bool {
		return a.Is4() && a.Zone() == "" && p.Masked().Contains(a) && a != p.Masked().Addr() && a != lastAddr(p)
	}
	if err1 != nil || err2 != nil || !inside(from) || !inside(to) {
		return fmt.Errorf("%s: the DHCP server's addresses must be inside %s", name, p.Masked())
	}
	if to.Less(from) {
		return fmt.Errorf("%s: the DHCP server's range is the wrong way round", name)
	}
	if !p.Addr().Less(from) && !to.Less(p.Addr()) {
		return fmt.Errorf("%s: the DHCP server's range holds the socket's own address", name)
	}
	f, t := from.As4(), to.As4()
	n := (uint32(t[0])<<24 | uint32(t[1])<<16 | uint32(t[2])<<8 | uint32(t[3])) -
		(uint32(f[0])<<24 | uint32(f[1])<<16 | uint32(f[2])<<8 | uint32(f[3]))
	if n >= 254 {
		return fmt.Errorf("%s: the DHCP server's range holds more than 254 addresses", name)
	}
	return nil
}

// lastAddr is the broadcast address of an IPv4 prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	h := uint32(1)<<(32-p.Bits()) - 1
	return netip.AddrFrom4([4]byte{a[0] | byte(h>>24), a[1] | byte(h>>16), a[2] | byte(h>>8), a[3] | byte(h)})
}

// AcceptsRA says whether the socket, which is name ("eth0" or "eth1"), accepts router
// advertisements: the setting; with none, yes where IPv6 is said to be "auto" (a file from
// before the setting keeps working), else eth0 does, eth1 does not, so that a laptop
// plugged into it and sharing its connection does not become the unit's IPv6 route.
func (i Iface) AcceptsRA(name string) bool {
	if i.AcceptRA != nil {
		return *i.AcceptRA
	}
	return name == "eth0" || i.V6 == "auto"
}

// v6 is a socket's IPv6 mode, "" resolved: "auto", "static", "off", or "local"
// (link-local only). ra: the socket accepts router advertisements.
func (i Iface) v6(ra bool) string {
	switch {
	case i.V6 != "":
		return i.V6
	case i.Mode == "off":
		return "off"
	case !ra:
		return "local"
	}
	return "auto"
}

// on says whether a socket is used at all.
func (i Iface) on() bool { return i.Mode != "off" || (i.V6 != "" && i.V6 != "off") }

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
	Hostname string `json:"hostname"`
	Eth0     Iface  `json:"eth0"` // the top socket
	Eth1     Iface  `json:"eth1"`
	// Joined: the two sockets used as one, with eth0's settings: "failover", "lacp", or ""
	// (joined.go); at the top so that a version without it ignores the name and starts eth0
	// alone, on the same address.
	Joined string   `json:"joined,omitempty"`
	DNS    []string `json:"dns,omitempty"` // used when no socket takes DHCP
	// NTP are the time servers (addresses or names); none: those DHCP offers, else the built-in ones.
	NTP []string `json:"ntp,omitempty"`
	// Syslog is a server the unit's log (alerts included) is sent to: an address or a
	// name, with ":port" if not 514; "" for none.
	Syslog string `json:"syslog,omitempty"`
	// Neighbours is listening for LLDP and CDP and sending them (the units that offer
	// "neighbours"); nil: as by default. A version without it ignores the name, and the rest
	// applies.
	Neighbours *Neighbours `json:"neighbours,omitempty"`
	// Routes are the static routes (routes.go), at the top so that a version without them
	// ignores the name and the rest applies. In a request, nil is "not said" and an empty list
	// none.
	Routes []Route `json:"routes,omitempty"`
	// RollbackMinutes is how long a change waits to be confirmed before it is undone: 2, 4,
	// 6, 8 or 10; 0 (not set) is 2. A change is on trial for the time in the confirmed
	// settings, not for the one it sets itself.
	RollbackMinutes int `json:"rollback_minutes,omitempty"`
	// Trial is the id of a change waiting to be confirmed; empty once it is.
	Trial string `json:"trial,omitempty"`
}

// Neighbours is what the unit does with LLDP and CDP; nothing set is the default: it listens
// on both sockets and sends nothing.
type Neighbours struct {
	Eth0 NeighbourPort `json:"eth0,omitzero"`
	Eth1 NeighbourPort `json:"eth1,omitzero"`
	// SendVersion: what is sent also tells the exact version of the unit's software.
	SendVersion bool `json:"send_version,omitempty"`
}

// NeighbourPort is one socket's part of it.
type NeighbourPort struct {
	Off      bool `json:"off,omitempty"` // not listened on
	SendLLDP bool `json:"send_lldp,omitempty"`
	SendCDP  bool `json:"send_cdp,omitempty"`
}

// NeighboursSet is the setting, the default resolved.
func (c Config) NeighboursSet() Neighbours {
	if c.Neighbours == nil {
		return Neighbours{}
	}
	return *c.Neighbours
}

// SetNeighbours sets it; the default is not written.
func (c *Config) SetNeighbours(n Neighbours) {
	c.Neighbours = &n
	if n == (Neighbours{}) {
		c.Neighbours = nil
	}
}

// Listens gives the sockets listened on.
func (n Neighbours) Listens() []string { return n.which(func(p NeighbourPort) bool { return !p.Off }) }

func (n Neighbours) which(is func(NeighbourPort) bool) (out []string) {
	if is(n.Eth0) {
		out = append(out, "eth0")
	}
	if is(n.Eth1) {
		out = append(out, "eth1")
	}
	return out
}

// Args is the file root starts con-neighbours from: its options for the sockets on one line
// (empty: it does not run), and "version" on the next if the version is to be sent.
func (n Neighbours) Args() string {
	var out []string
	for _, o := range []struct {
		name  string
		ports []string
	}{
		{"-listen", n.Listens()},
		{"-lldp", n.which(func(p NeighbourPort) bool { return p.SendLLDP })},
		{"-cdp", n.which(func(p NeighbourPort) bool { return p.SendCDP })},
	} {
		if len(o.ports) > 0 {
			out = append(out, o.name, strings.Join(o.ports, ","))
		}
	}
	text := strings.Join(out, " ") + "\n"
	if n.SendVersion {
		text += "version\n"
	}
	return text
}

// String says it for people (con-net show, the audit record).
func (n Neighbours) String() string {
	return "heard on " + portsText(n.Listens()) + ", " + n.Sends()
}

// Sends is String without the listening: a unit with too little memory for that only sends
// (the C service's words: console-c/src/netcfg.c).
func (n Neighbours) Sends() string {
	s := "LLDP sent on " + portsText(n.which(func(p NeighbourPort) bool { return p.SendLLDP })) +
		", CDP sent on " + portsText(n.which(func(p NeighbourPort) bool { return p.SendCDP }))
	if n.SendVersion {
		s += ", with the exact version"
	}
	return s
}

// SendsAny says whether anything is sent on any port.
func (n Neighbours) SendsAny() bool {
	return len(n.which(func(p NeighbourPort) bool { return p.SendLLDP || p.SendCDP })) > 0
}

func portsText(ports []string) string {
	if len(ports) == 0 {
		return "no port"
	}
	return strings.Join(ports, " and ")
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

// Validate says whether the settings can be applied, and why not: for a unit that offers
// none of the extensions (the SLC).
func (c Config) Validate() error { return c.ValidateFor(nil) }

// ValidateFor is Validate for a unit with these offers: "net-both" allows the socket mode
// "both" (DHCP plus a fixed address), "dhcp-server" a DHCP server on a fixed-address socket
// ("dhcp-server-eth1" with it: on eth1 only),
// "accept-ra" the router advertisement setting (IPv6 "auto" is then refused where it is off).
// Checks run in this order for each socket (eth0, then eth1): IPv6; router advertisements
// (offered, then "auto" with them off); a DHCP server set
// (offered, then on a socket that may have one, then with the mode static); the mode; the address (prefix) and its
// overlap with the other socket; for "both", no gateway; the DHCP server's range (inside
// the prefix, wrong way round, the socket's own address, at most 254 addresses); the
// gateway. Then, for the whole unit: a socket on, one gateway, joined sockets, DNS, syslog, NTP, the routes.
func (c Config) ValidateFor(offers []string) error {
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
		if s.i.AcceptRA != nil && !offered(offers, OfferAcceptRA) {
			return fmt.Errorf("%s: this unit has no router advertisement setting", s.name)
		}
		if offered(offers, OfferAcceptRA) && s.i.V6 == "auto" && !s.i.AcceptsRA(s.name) {
			return errors.New("IPv6 auto needs router advertisements: turn them on, or choose static or off")
		}
		if s.i.on() {
			on++
		}
		if s.i.DHCPServer != nil {
			if !offered(offers, OfferDHCPServer) {
				return fmt.Errorf("%s: this unit has no DHCP server", s.name)
			}
			if s.name != "eth1" && offered(offers, OfferDHCPServerEth1) {
				return fmt.Errorf("%s: a DHCP server only on eth1", s.name)
			}
			if s.i.Mode != "static" {
				return fmt.Errorf("%s: a DHCP server only on a socket with a fixed address", s.name)
			}
		}
		switch s.i.Mode {
		case "off", "dhcp":
			continue
		case "static":
		case "both":
			if !offered(offers, OfferBoth) {
				return fmt.Errorf("%s: %q is not dhcp, static or off", s.name, s.i.Mode)
			}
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
		if s.i.Mode == "both" && s.i.Gateway != "" {
			return fmt.Errorf("%s: DHCP and a fixed address take no gateway (DHCP gives the route)", s.name)
		}
		if s.i.DHCPServer != nil {
			if err := dhcpRange(s.name, s.i, p); err != nil {
				return err
			}
		}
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
	if err := c.validJoined(offers); err != nil {
		return err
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
	return c.validRoutes()
}

// Load reads the settings; no file gives the defaults. A file that cannot be read or holds
// settings that cannot be applied is an error.
func Load(path string) (Config, error) { return LoadFor(path, nil) }

// LoadFor is Load for a unit with these offers (see ValidateFor).
func LoadFor(path string, offers []string) (Config, error) {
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
	if err := c.serversFrom(data); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	if !offered(offers, OfferJoined) {
		c.Joined = ""
	}
	if err := c.ValidateFor(offers); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// fileConfig is the settings as FileJSON writes them: the DHCP servers beside the sockets,
// not in them.
type fileConfig struct {
	Config
	DHCPServers *dhcpServers `json:"dhcp_servers,omitempty"`
}

type dhcpServers struct {
	Eth0 *DHCPRange `json:"eth0,omitempty"`
	Eth1 *DHCPRange `json:"eth1,omitempty"`
}

// serversFrom takes the ranges a file holds at the top (FileJSON) into the sockets.
func (c *Config) serversFrom(data []byte) error {
	type Config struct { // the name an error gives, as for the rest of the file
		DHCPServers dhcpServers `json:"dhcp_servers"`
	}
	var f Config
	if err := json.Unmarshal(data, &f); err != nil {
		return err
	}
	if f.DHCPServers.Eth0 != nil {
		c.Eth0.DHCPServer = f.DHCPServers.Eth0
	}
	if f.DHCPServers.Eth1 != nil {
		c.Eth1.DHCPServer = f.DHCPServers.Eth1
	}
	return nil
}

// FileJSON is the settings as every file of them holds them (network.json, root's confirmed
// copy, a backup): as the API's JSON, but with the DHCP servers' ranges at the top, under
// "dhcp_servers", never in a socket. A version that has no DHCP server refuses the whole
// file over a socket's "dhcp_server", and a unit that fell back to such a bank would have
// lost its address with it; a name at the top that it does not know it ignores, and the
// rest applies, without the server. LoadFor still reads a range in a socket (the Opengear's
// files of before); one at the top wins.
func FileJSON(c Config) ([]byte, error) {
	f := fileConfig{Config: c}
	if c.Eth0.DHCPServer != nil || c.Eth1.DHCPServer != nil {
		f.DHCPServers = &dhcpServers{c.Eth0.DHCPServer, c.Eth1.DHCPServer}
		f.Eth0.DHCPServer, f.Eth1.DHCPServer = nil, nil
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// Save writes the settings whole (FileJSON; temporary file, rename), mode 0600.
func Save(path string, c Config) error {
	data, err := FileJSON(c)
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
	if _, err := tmp.Write(data); err != nil {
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
	for _, s := range c.inUse() {
		// A socket with the mode "both" is not rendered: the SLC never applies it (it does
		// not offer it); the Opengear applies it with its own net-apply, not through
		// ifupdown. A DHCP server has a file of its own (Udhcpd).
		if !s.i.on() || s.i.Mode == "both" {
			continue
		}
		fmt.Fprintf(&b, "\nauto %s\n", s.dev)
		switch s.i.Mode {
		case "dhcp":
			fmt.Fprintf(&b, "iface %s inet dhcp\n", s.dev)
			if s.dev == bond { // not every server by eth1 is to be believed
				b.WriteString("\tscript /usr/lib/con-ng/net-lease\n")
			}
		case "static":
			p, _ := netip.ParsePrefix(s.i.Address)
			mask := net.IP(net.CIDRMask(p.Bits(), 32)).String()
			fmt.Fprintf(&b, "iface %s inet static\n\taddress %s\n\tnetmask %s\n", s.dev, p.Addr(), mask)
			if s.i.Gateway != "" {
				fmt.Fprintf(&b, "\tgateway %s\n", canon(s.i.Gateway))
			}
		}
		switch s.i.v6(s.i.AcceptsRA(s.name)) {
		case "static":
			p, _ := netip.ParsePrefix(s.i.V6Address)
			fmt.Fprintf(&b, "iface %s inet6 static\n\taddress %s\n\tnetmask %d\n", s.dev, p.Addr(), p.Bits())
			if s.i.V6Gateway != "" {
				fmt.Fprintf(&b, "\tgateway %s\n", canon(s.i.V6Gateway))
			}
		case "auto":
			if s.i.Mode == "off" { // IPv6 alone: the link must still come up
				fmt.Fprintf(&b, "iface %s inet6 manual\n\tup ip link set dev %s up\n\tdown ip link set dev %s down\n", s.dev, s.dev, s.dev)
			}
		}
	}
	return b.String()
}

// Udhcpd is BusyBox udhcpd's configuration for the socket's DHCP server, "" if it has none,
// byte for byte as the Opengear's C program writes it (console-c/src/netcfg.c): the range, as
// many leases as it holds, the netmask, an hour's lease; no router and no name server, so
// that a laptop on the port keeps its own way to the Internet and never routes through the
// unit.
func Udhcpd(name string, i Iface) string {
	if i.DHCPServer == nil || i.Mode != "static" {
		return ""
	}
	p, err := netip.ParsePrefix(i.Address)
	from, err1 := netip.ParseAddr(i.DHCPServer.From)
	to, err2 := netip.ParseAddr(i.DHCPServer.To)
	if err != nil || err1 != nil || err2 != nil || !from.Is4() || !to.Is4() {
		return "" // checked: cannot happen
	}
	f, t := from.As4(), to.As4()
	n := binary.BigEndian.Uint32(t[:]) - binary.BigEndian.Uint32(f[:]) + 1
	return fmt.Sprintf("# Made by con-consoled network-files from the network settings: %s's DHCP server.\n"+
		"interface %s\nstart %s\nend %s\nmax_leases %d\n"+
		"lease_file /run/con-ng/udhcpd-%s.leases\npidfile /run/con-ng/udhcpd-%s.pid\n"+
		"option subnet %s\noption lease 3600\n",
		name, name, from, to, n, name, name, net.IP(net.CIDRMask(p.Bits(), 32)))
}

// IPv6 is each socket's IPv6 mode, one a line, as root applies it to the kernel's
// per-socket settings: "eth0 auto", "eth0 static" (with " ra" when no gateway is set, so
// that routes still come from router advertisements, where those are accepted), "eth0
// local" (link-local only: no router advertisements), "eth0 off". While the sockets are joined
// bond0's, and both sockets off.
func IPv6(c Config) string {
	var b strings.Builder
	for _, s := range c.inUse() {
		ra := s.i.AcceptsRA(s.name)
		m := s.i.v6(ra)
		if m == "static" && s.i.V6Gateway == "" && ra {
			m += " ra"
		}
		fmt.Fprintf(&b, "%s %s\n", s.dev, m)
	}
	if c.Joined != "" {
		b.WriteString("eth0 off\neth1 off\n")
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

// NTP is the time servers, one a line ("" when none are set: DHCP's or the built-in ones are used).
func NTP(c Config) string {
	var b strings.Builder
	for _, n := range c.NTP {
		b.WriteString(canon(n) + "\n")
	}
	return b.String()
}

func takesDHCP(i Iface) bool { return i.Mode == "dhcp" || i.Mode == "both" }

// UsesDHCP says whether a socket in use takes DHCP: its client writes resolv.conf then.
func (c Config) UsesDHCP() bool {
	for _, s := range c.inUse() {
		if takesDHCP(s.i) {
			return true
		}
	}
	return false
}

// Resolv is resolv.conf for the DNS servers, or "" when a socket takes DHCP (the DHCP
// client writes resolv.conf then).
func Resolv(c Config) string {
	if c.UsesDHCP() {
		return ""
	}
	var b strings.Builder
	for _, d := range c.DNS {
		fmt.Fprintf(&b, "nameserver %s\n", canon(d))
	}
	return b.String()
}
