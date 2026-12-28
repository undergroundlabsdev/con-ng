// SPDX-License-Identifier: GPL-2.0-only

package neigh

// Field types of CDP.
const (
	cdpDevice   = 0x0001
	cdpAddrs    = 0x0002
	cdpPort     = 0x0003
	cdpCaps     = 0x0004
	cdpVersion  = 0x0005
	cdpPlatform = 0x0006
	cdpVLAN     = 0x000a
	cdpMgmt     = 0x0016
)

// parseCDP reads what follows the Ethernet header of a frame whose length field is size: the
// LLC and SNAP header, then version, TTL, checksum and the fields. The checksum is not looked
// at: the frame's own CRC held, and it proves nothing about who sent it. A length past the
// data's end refuses it all; a device id must be there.
func parseCDP(size int, b []byte) (Neighbour, error) {
	n := Neighbour{Proto: CDP}
	if size > len(b) || size < len(snapCDP)+4 {
		return n, errShort
	}
	if [8]byte(b[:8]) != snapCDP {
		return n, errOther
	}
	b = b[8:size] // without the padding
	if b[0] != 1 && b[0] != 2 {
		return n, errOther
	}
	n.TTL = int(b[1])
	device, port := "", ""
	for b = b[4:]; len(b) > 0; {
		if len(b) < 4 {
			return n, errShort
		}
		kind, l := be16(b), be16(b[2:])
		if l < 4 || l > len(b) {
			return n, errShort
		}
		v := b[4:l]
		b = b[l:]
		switch kind {
		case cdpDevice:
			if device != "" {
				return n, errTwice
			}
			device = string(v)
			n.Name = Clean(v, MaxText)
		case cdpPort:
			if port != "" {
				return n, errTwice
			}
			port = string(v)
			n.Port = Clean(v, MaxText)
		case cdpPlatform:
			n.Model = Clean(v, MaxText)
		case cdpVersion:
			n.System = Clean(v, MaxDesc)
		case cdpVLAN:
			if len(v) == 2 {
				n.VLAN = vlan(be16(v))
			}
		case cdpAddrs, cdpMgmt:
			n.cdpAddresses(v)
		}
	}
	if n.Name == "" {
		return n, errNoID
	}
	n.key = device + "\x00" + port
	return n, nil
}

// cdpAddresses reads a list of addresses: their number (4 bytes), then for each the
// protocol's type, length and bytes, and the address's length (2 bytes) and bytes. It ends at
// the first that does not fit, or once there are enough.
func (n *Neighbour) cdpAddresses(v []byte) {
	if len(v) < 4 {
		return
	}
	for v = v[4:]; len(v) >= 2 && len(n.Addrs) < MaxAddrs; {
		pl := int(v[1])
		if len(v) < 2+pl+2 {
			return
		}
		proto := v[2 : 2+pl]
		al := be16(v[2+pl:])
		v = v[2+pl+2:]
		if al > len(v) {
			return
		}
		// IPv4 is protocol cc; IPv6 is named by its SNAP header, which ends in its frame type.
		if al == 4 && pl == 1 && proto[0] == 0xcc || al == 16 && pl == 8 && be16(proto[6:]) == 0x86dd {
			n.addAddr(v[:al])
		}
		v = v[al:]
	}
}
