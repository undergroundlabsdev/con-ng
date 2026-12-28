// SPDX-License-Identifier: GPL-2.0-only

package neigh

import "net/netip"

// How often each is sent, and for how long a neighbour keeps it, in seconds (the protocols'
// customary values).
const (
	LLDPEvery = 30
	lldpHold  = 120
	CDPEvery  = 60
	cdpHold   = 180
)

// LLDPHoldMinute is LLDP's TTL of a unit that sends once a minute: four times its interval, as
// lldpHold is. It is con-announce's (console-c/announce), the C program that sends these same
// frames on units with too little memory to listen; vectors_test.go holds the two together.
const LLDPHoldMinute = 240

// Self is what the unit says of itself on a port. All that the frames below tell is listed on the
// page (static/neighbours.js) and in the user guide: what is added here is added there.
type Self struct {
	MAC     [6]byte
	Port    string // eth0
	Name    string // the host name
	Model   string
	Version string       // "" unless it was chosen to say it
	Addrs   []netip.Addr // the port's own: the first IPv4 and the first IPv6 are said
	Hold    byte         // LLDP's TTL; 0: lldpHold
}

const software = "con-ng"

func (s Self) software() string {
	if s.Version == "" {
		return software
	}
	return software + " " + s.Version
}

// addrs are the first IPv4 address and the first IPv6 address, those there are.
func (s Self) addrs() []netip.Addr {
	var out []netip.Addr
	four, six := false, false
	for _, a := range s.Addrs {
		if a.Is4() && !four || a.Is6() && !six {
			out = append(out, a)
			four, six = four || a.Is4(), six || a.Is6()
		}
	}
	return out
}

// cut is s as it goes into a frame: clean and not over max bytes.
func cut(s string, max int) string { return Clean([]byte(s), max) }

// LLDPFrame is the frame that tells a port's neighbours who the unit is; bye: that it goes.
func (s Self) LLDPFrame(bye bool) []byte {
	b := append(make([]byte, 0, 512), lldpGroups[0][:]...)
	b = append(b, s.MAC[:]...)
	b = append(b, lldpType>>8, lldpType&0xff)
	tlv := func(kind int, parts ...string) {
		n := 0
		for _, p := range parts {
			n += len(p)
		}
		b = append(b, byte(kind<<1|n>>8), byte(n))
		for _, p := range parts {
			b = append(b, p...)
		}
	}
	tlv(lldpChassis, "\x04", string(s.MAC[:])) // a MAC address
	tlv(lldpPort, "\x05", cut(s.Port, 32))     // the interface's name
	if bye {
		tlv(lldpTTL, "\x00\x00")
		tlv(lldpEnd)
		return pad(b)
	}
	hold := s.Hold
	if hold == 0 {
		hold = lldpHold
	}
	tlv(lldpTTL, string([]byte{0, hold}))
	tlv(lldpPortDesc, cut(s.Port, 32))
	tlv(lldpSysName, cut(s.Name, 253))
	desc := s.software()
	if s.Model != "" {
		desc = s.Model + ", " + desc
	}
	tlv(lldpSysDesc, cut(desc, 200))
	tlv(lldpCaps, "\x00\x80\x00\x80") // station only, able and enabled
	for _, a := range s.addrs() {
		family := "\x01"
		if a.Is6() {
			family = "\x02"
		}
		raw := string(a.AsSlice())
		// the address with its family; interface numbering unknown; no object id
		tlv(lldpMgmt, string([]byte{byte(1 + len(raw))}), family, raw, "\x01\x00\x00\x00\x00", "\x00")
	}
	tlv(lldpEnd)
	return pad(b)
}

// CDPFrame is the same in CDP; bye: that it goes (a TTL of 0).
func (s Self) CDPFrame(bye bool) []byte {
	b := append(make([]byte, 0, 512), cdpGroup[:]...)
	b = append(b, s.MAC[:]...)
	b = append(b, 0, 0) // the length, below
	b = append(b, snapCDP[:]...)
	hold := byte(cdpHold)
	if bye {
		hold = 0
	}
	const body = etherHeader + len(snapCDP)
	b = append(b, 2, hold, 0, 0) // version 2, TTL, the checksum, below
	tlv := func(kind int, parts ...string) {
		at := len(b)
		b = append(b, byte(kind>>8), byte(kind), 0, 0)
		for _, p := range parts {
			b = append(b, p...)
		}
		n := len(b) - at
		b[at+2], b[at+3] = byte(n>>8), byte(n)
	}
	tlv(cdpDevice, cut(s.Name, 253))
	list := []string{""}
	for _, a := range s.addrs() {
		raw := string(a.AsSlice())
		if a.Is4() {
			list = append(list, "\x01\x01\xcc\x00\x04", raw)
		} else {
			list = append(list, "\x02\x08\xaa\xaa\x03\x00\x00\x00\x86\xdd\x00\x10", raw)
		}
	}
	list[0] = string([]byte{0, 0, 0, byte(len(list) / 2)})
	if len(list) > 1 {
		tlv(cdpAddrs, list...)
	}
	tlv(cdpPort, cut(s.Port, 32))
	tlv(cdpCaps, "\x00\x00\x00\x10") // a host
	tlv(cdpVersion, cut(s.software(), 200))
	platform := cut(s.Model, 100)
	if platform == "" {
		platform = software
	}
	// An even number of bytes in all: devices do not agree on the checksum of an odd one.
	if (len(b)-body+4+len(platform))%2 != 0 {
		platform += " "
	}
	tlv(cdpPlatform, platform)
	n := len(b) - etherHeader
	b[12], b[13] = byte(n>>8), byte(n)
	sum := checksum(b[body:])
	b[body+2], b[body+3] = byte(sum>>8), byte(sum)
	return pad(b)
}

// checksum is the Internet checksum of an even number of bytes.
func checksum(b []byte) int {
	sum := 0
	for ; len(b) >= 2; b = b[2:] {
		sum += be16(b)
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^sum & 0xffff
}

// pad makes a frame as long as Ethernet's shortest (60 bytes, without its CRC).
func pad(b []byte) []byte {
	for len(b) < 60 {
		b = append(b, 0)
	}
	return b
}
