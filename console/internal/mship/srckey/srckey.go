// SPDX-License-Identifier: GPL-2.0-only

// Package srckey names the source a limit is counted for: an IPv4 address (also when
// mapped into IPv6) as it is, any other IPv6 address as its /64 (one subscriber has a whole
// /64), a link-local one with its interface (fe80::/64%eth0: every link has the same /64).
// Link-local addresses are not counted one by one: anyone on the link can take as many as
// they like. Everything that counts by sender uses it: the unit's logins (web and SSH) and
// web connections, and mothership's logins, web connections and link listener. console-c's
// srckey.c has the same rule.
package srckey

import "net/netip"

// Of is the source of addr, an IP address or host:port. What is no address is returned
// unchanged.
func Of(addr string) string {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			return addr
		}
		a = ap.Addr()
	}
	a = a.Unmap()
	if a.Is4() {
		return a.String()
	}
	p := netip.PrefixFrom(a, 64).Masked().String() // without the interface
	if a.IsLinkLocalUnicast() && a.Zone() != "" {
		p += "%" + a.Zone()
	}
	return p
}
