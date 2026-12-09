// SPDX-License-Identifier: GPL-2.0-only

// Package srckey names the source a limit is counted for: an IPv4 address (also when
// mapped into IPv6) as it is, any other IPv6 address as its /64 (one subscriber has a whole
// /64). mothership's web logins and its link listener count by it.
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
	return netip.PrefixFrom(a, 64).Masked().String()
}
