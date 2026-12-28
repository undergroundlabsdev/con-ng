// SPDX-License-Identifier: GPL-2.0-only

package neigh

// TLV types of LLDP, and the organisations' of interest.
const (
	lldpEnd      = 0
	lldpChassis  = 1
	lldpPort     = 2
	lldpTTL      = 3
	lldpPortDesc = 4
	lldpSysName  = 5
	lldpSysDesc  = 6
	lldpCaps     = 7
	lldpMgmt     = 8
	lldpOrg      = 127

	org8021    = 0x0080c2 // subtype 1: the port's VLAN id
	orgLLDPmed = 0x0012bb // subtype 10: the model name
)

// parseLLDP reads an LLDPDU: chassis id, port id and TTL, in this order and once each, then any
// others. A length past the data's end refuses it all; an optional field that makes no sense
// is left out. The end field may be missing if the data ends with a field (what follows it is
// padding).
func parseLLDP(b []byte) (Neighbour, error) {
	n := Neighbour{Proto: LLDP}
	chassis := ""
	i := 0
	for ; len(b) > 0; i++ {
		if len(b) < 2 {
			return n, errShort
		}
		head := be16(b)
		kind, size := head>>9, head&0x1ff
		if size > len(b)-2 {
			return n, errShort
		}
		v := b[2 : 2+size]
		b = b[2+size:]
		if i < 3 && kind != i+1 {
			return n, errOrder
		}
		if i >= 3 && kind >= lldpChassis && kind <= lldpTTL {
			return n, errTwice
		}
		switch kind {
		case lldpEnd:
			if size != 0 {
				return n, errField
			}
			b = nil
		case lldpChassis, lldpPort:
			if size < 2 || size > 256 {
				return n, errField
			}
			n.key += string(v) + "\x00"
			if kind == lldpChassis {
				chassis = idText(v[0], v[1:], 4, 5)
			} else {
				n.Port = idText(v[0], v[1:], 3, 4)
			}
		case lldpTTL:
			if size < 2 {
				return n, errField
			}
			n.TTL = be16(v)
		case lldpPortDesc:
			n.Desc = Clean(v, MaxText)
		case lldpSysName:
			n.Name = Clean(v, MaxText)
		case lldpSysDesc:
			n.System = Clean(v, MaxDesc)
		case lldpMgmt:
			// length of the address with its subtype, the subtype (1 IPv4, 2 IPv6), the address
			if size < 2 {
				break
			}
			l := int(v[0])
			if l < 2 || l > size-1 {
				break
			}
			if a := v[2 : 1+l]; v[1] == 1 && len(a) == 4 || v[1] == 2 && len(a) == 16 {
				n.addAddr(a)
			}
		case lldpOrg:
			if size < 4 {
				break
			}
			switch org := int(v[0])<<16 | be16(v[1:]); {
			case org == org8021 && v[3] == 1 && size == 6:
				n.VLAN = vlan(be16(v[4:]))
			case org == orgLLDPmed && v[3] == 10:
				n.Model = Clean(v[4:], MaxText)
			}
		}
	}
	if i < 3 {
		return n, errOrder
	}
	if n.Name == "" {
		n.Name = chassis
	}
	return n, nil
}

// idText is a chassis or port id: a MAC address (subtype mac), a network address (subtype
// addr: its family, then the address), or text.
func idText(sub byte, v []byte, mac, addr byte) string {
	switch {
	case sub == mac && len(v) == 6:
		return hexColons(v)
	case sub == addr && (len(v) == 5 && v[0] == 1 || len(v) == 17 && v[0] == 2):
		var n Neighbour
		n.addAddr(v[1:])
		if len(n.Addrs) == 1 {
			return n.Addrs[0]
		}
	}
	return Clean(v, MaxText)
}

// vlan is a VLAN id, 0 for none and for what is none.
func vlan(id int) int {
	if id > 4094 {
		return 0
	}
	return id
}
