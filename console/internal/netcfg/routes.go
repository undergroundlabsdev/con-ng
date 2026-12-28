// SPDX-License-Identifier: GPL-2.0-only

package netcfg

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Route is a static route: the network To ("198.51.100.0/24", "2001:db8:1::/48") is reached
// by the gateway Via on the socket Dev ("eth0", "eth1"). For the unit's own traffic: it
// forwards nothing.
type Route struct {
	To  string `json:"to"`
	Via string `json:"via"`
	Dev string `json:"dev"`
}

// maxRoutes is the most static routes.
const maxRoutes = 16

// validRoutes checks the routes against the sockets, which are checked already.
func (c Config) validRoutes() error {
	if len(c.Routes) > maxRoutes {
		return fmt.Errorf("at most %d static routes", maxRoutes)
	}
	seen := map[netip.Prefix]bool{}
	for _, r := range c.Routes {
		to, err := netip.ParsePrefix(r.To)
		if err != nil || to.Addr().Is4In6() {
			return fmt.Errorf("the route to %q: not a network with its prefix, such as 198.51.100.0/24 or 2001:db8:1::/48", r.To)
		}
		a := to.Addr()
		switch {
		case to.Bits() == 0:
			return fmt.Errorf("the route to %s: the default route is the socket's gateway", to)
		case to != to.Masked():
			return fmt.Errorf("the route to %s: that is an address in the network %s", to, to.Masked())
		case a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast():
			return fmt.Errorf("the route to %s: not to a loopback, link-local or multicast network", to)
		}
		var i Iface
		switch r.Dev {
		case "eth0":
			i = c.Eth0
		case "eth1":
			if c.Joined != "" {
				return fmt.Errorf("the route to %s: eth1 is bonded with eth0", to)
			}
			i = c.Eth1
		default:
			return fmt.Errorf("the route to %s: the socket %q is not eth0 or eth1", to, r.Dev)
		}
		if err := i.reaches(r, to); err != nil {
			return fmt.Errorf("the route to %s: %w", to, err)
		}
		for _, s := range []struct {
			name string
			i    Iface
		}{{"eth0", c.Eth0}, {"eth1", c.Eth1}} {
			own, ok := s.i.fixed(a.Is4())
			if ok && to.Bits() >= own.Bits() && own.Contains(a) {
				return fmt.Errorf("the route to %s: it is in %s's own network %s", to, s.name, own.Masked())
			}
		}
		if seen[to] {
			return fmt.Errorf("the route to %s is there twice", to)
		}
		seen[to] = true
	}
	return nil
}

// fixed is the socket's fixed address in a family, if it has one.
func (i Iface) fixed(v4 bool) (netip.Prefix, bool) {
	text := i.V6Address
	if v4 {
		text = i.Address
	}
	if v4 && i.Mode != "static" && i.Mode != "both" || !v4 && i.V6 != "static" {
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(text)
	return p, err == nil
}

// reaches says whether the route's gateway can be one on this socket. Where the socket's
// addresses come from the network (DHCP, router advertisements), only its form can be told.
func (i Iface) reaches(r Route, to netip.Prefix) error {
	v4 := to.Addr().Is4()
	family := "IPv6"
	if v4 {
		family = "IPv4"
	}
	g, err := netip.ParseAddr(r.Via)
	if err != nil || g.Zone() != "" || g.Is4() != v4 || g.Is4In6() || g.IsUnspecified() || g.IsMulticast() || g.IsLoopback() {
		return fmt.Errorf("the gateway %q is not an %s address", r.Via, family)
	}
	if v4 && i.Mode == "off" || !v4 && i.v6(true) == "off" {
		return fmt.Errorf("%s has no %s", r.Dev, family)
	}
	own, ok := i.fixed(v4)
	switch {
	case !ok:
	case i.Mode == "both" && v4: // or a gateway in the lease's network
		if g == own.Addr() {
			return fmt.Errorf("the gateway %s is %s's own address", g, r.Dev)
		}
	case v4 && (!own.Contains(g) || g == own.Addr()):
		return fmt.Errorf("the gateway %s is not another address in %s", g, own.Masked())
	case !v4 && (!g.IsLinkLocalUnicast() && !own.Contains(g) || g == own.Addr()):
		return fmt.Errorf("the gateway %s is neither link-local nor another address in %s", g, own.Masked())
	}
	return nil
}

// OnLink says, for whoever saves the settings, which static routes net-routes will not set as
// things are: those to a network a socket is on by now, or into one. Only for the sockets
// whose addresses come from the network (the fixed ones are refused); now is a socket's
// addresses at the moment, "10.1.2.3/24". "" for none.
func (c Config) OnLink(now func(dev string) []string) string {
	var out []string
	for _, r := range c.Routes {
		to, err := netip.ParsePrefix(r.To)
		if err != nil {
			continue
		}
		own := func(s used) bool {
			if _, fixed := s.i.fixed(to.Addr().Is4()); fixed && s.i.Mode != "both" {
				return false
			}
			for _, a := range now(s.dev) {
				if p, err := netip.ParsePrefix(a); err == nil && to.Bits() >= p.Bits() && p.Contains(to.Addr()) {
					out = append(out, fmt.Sprintf("the route to %s is not set while %s is on that network itself (%s)", to, s.name, p))
					return true
				}
			}
			return false
		}
		for _, s := range c.inUse() {
			if own(s) {
				break
			}
		}
	}
	return strings.Join(out, "; ")
}

// SetRoute adds the route to a network, in place of one there is.
func (c *Config) SetRoute(r Route) {
	c.DropRoute(r.To)
	c.Routes = append(c.Routes, r)
}

// DropRoute removes the route to a network.
func (c *Config) DropRoute(to string) error {
	for k, r := range c.Routes {
		if canonNet(r.To) == canonNet(to) {
			c.Routes = append(append([]Route{}, c.Routes[:k]...), c.Routes[k+1:]...)
			return nil
		}
	}
	return errors.New("there is no route to " + to)
}

// canonNet is a network as it is written into root's files and compared.
func canonNet(s string) string {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.String()
	}
	return s
}

// RoutesFile is the static routes as root's net-routes reads them, one a line: the socket,
// the network, the gateway; "" for none.
func RoutesFile(c Config) string {
	var b strings.Builder
	for _, r := range c.Routes {
		fmt.Fprintf(&b, "%s %s %s\n", c.Device(r.Dev), canonNet(r.To), canon(r.Via))
	}
	return b.String()
}

// RoutesText says the routes for people (con-net show, the activity record).
func (c Config) RoutesText() string {
	var out []string
	for _, r := range c.Routes {
		out = append(out, canonNet(r.To)+" via "+canon(r.Via)+" "+r.Dev)
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ", ")
}
