// SPDX-License-Identifier: GPL-2.0-only

// Package neigh reads and makes the frames by which network devices tell their neighbours who
// they are: LLDP (IEEE 802.1AB) and CDP (Cisco's), and keeps the neighbours heard.
//
// What comes in is from strangers: anyone on the segment can send it. So every length is
// checked against the frame, a frame with one that does not fit is refused whole, every text is
// cleaned (Clean) and cut, and nothing here acts on what a frame says. The package uses no fmt,
// json, reflect or net: the program that listens (cmd/con-neighbours) stays small.
package neigh

import (
	"errors"
	"net/netip"
)

// The protocols' names.
const (
	LLDP = "LLDP"
	CDP  = "CDP"
)

// Limits on what is kept of a neighbour.
const (
	MaxText  = 128  // characters of a text
	MaxDesc  = 256  // of the description
	MaxAddrs = 4    // management addresses
	MaxTTL   = 3600 // seconds a neighbour is kept unheard, whatever it asks for
	MaxFrame = 1518 // bytes of a frame that are looked at (an Ethernet frame has no more)
)

// Neighbour is a device as it describes itself.
type Neighbour struct {
	Proto  string // LLDP or CDP
	MAC    string // the frame's sender
	Name   string // LLDP: the system name, else the chassis id; CDP: the device id
	Port   string // its port, by its id
	Desc   string // its port's description (LLDP)
	Model  string // CDP: the platform; LLDP: the model of its LLDP-MED inventory
	System string // LLDP: the system description; CDP: the software's version text
	Addrs  []string
	VLAN   int    // the port's untagged VLAN, 0 if not given
	TTL    int    // seconds
	key    string // what tells it from others: protocol, chassis and port
}

// Errors of the parsers: a frame is one of these protocols' or it is refused, whole.
var (
	errShort = errors.New("cut short")
	errOther = errors.New("neither LLDP nor CDP")
	errOrder = errors.New("not the LLDP fields that must come first")
	errTwice = errors.New("a field that may be there once is there twice")
	errField = errors.New("a field of a wrong length")
	errNoID  = errors.New("no device id")
)

const etherHeader = 14

// Group addresses.
var (
	lldpGroups = [3][6]byte{ // nearest bridge, nearest non-TPMR bridge, nearest customer bridge
		{0x01, 0x80, 0xc2, 0, 0, 0x0e}, {0x01, 0x80, 0xc2, 0, 0, 0x03}, {0x01, 0x80, 0xc2, 0, 0, 0}}
	cdpGroup = [6]byte{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}
)

const lldpType = 0x88cc

// snapCDP is CDP's LLC and SNAP header: AA AA 03, Cisco's 00000C, protocol 2000.
var snapCDP = [8]byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00}

// Parse reads an Ethernet frame. The neighbour's TTL is 0 when it says it goes.
func Parse(frame []byte) (Neighbour, error) {
	if len(frame) > MaxFrame {
		frame = frame[:MaxFrame]
	}
	if len(frame) < etherHeader {
		return Neighbour{}, errShort
	}
	dst := [6]byte(frame[:6])
	kind := be16(frame[12:])
	var n Neighbour
	var err error
	switch {
	case kind == lldpType && (dst == lldpGroups[0] || dst == lldpGroups[1] || dst == lldpGroups[2]):
		n, err = parseLLDP(frame[etherHeader:])
	case dst == cdpGroup:
		n, err = parseCDP(kind, frame[etherHeader:])
	default:
		err = errOther
	}
	if err != nil {
		return Neighbour{}, err
	}
	n.MAC = hexColons(frame[6:12])
	if n.TTL > MaxTTL {
		n.TTL = MaxTTL
	}
	return n, nil
}

func be16(b []byte) int { return int(b[0])<<8 | int(b[1]) }

// addAddr keeps a management address of 4 or 16 bytes, once, up to MaxAddrs.
func (n *Neighbour) addAddr(b []byte) {
	a, ok := netip.AddrFromSlice(b)
	if !ok || a.IsUnspecified() || len(n.Addrs) >= MaxAddrs {
		return
	}
	s := a.Unmap().String()
	for _, have := range n.Addrs {
		if have == s {
			return
		}
	}
	n.Addrs = append(n.Addrs, s)
}

// Clean is a stranger's text as it may be shown, in a terminal or a page, at most max
// characters of it: printable ASCII stays; line ends, tabs and spaces in a row are one space;
// every other byte is "?" (one for a run of them), so that no control character, no text
// direction and no look-alike letter gets through.
func Clean(b []byte, max int) string {
	out := make([]byte, 0, min(len(b), max))
	for _, c := range b {
		switch {
		case c == ' ' || c == '\n' || c == '\r' || c == '\t':
			c = ' '
			if len(out) == 0 || out[len(out)-1] == ' ' {
				continue
			}
		case c < ' ' || c > '~':
			c = '?'
			if len(out) > 0 && out[len(out)-1] == '?' {
				continue
			}
		}
		if len(out) == max {
			break
		}
		out = append(out, c)
	}
	for len(out) > 0 && out[len(out)-1] == ' ' {
		out = out[:len(out)-1]
	}
	return string(out)
}

const hexDigits = "0123456789abcdef"

// hexColons is bytes as a MAC address is written.
func hexColons(b []byte) string {
	out := make([]byte, 0, 3*len(b))
	for i, c := range b {
		if i > 0 {
			out = append(out, ':')
		}
		out = append(out, hexDigits[c>>4], hexDigits[c&15])
	}
	return string(out)
}
