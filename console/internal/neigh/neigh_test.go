// SPDX-License-Identifier: GPL-2.0-only

package neigh

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

var peer = []byte{0x00, 0x1b, 0x54, 0xaa, 0xbb, 0x01}

func ether(dst [6]byte, kind int, body []byte) []byte {
	b := append([]byte{}, dst[:]...)
	b = append(b, peer...)
	b = append(b, byte(kind>>8), byte(kind))
	return append(b, body...)
}

func tlv(kind int, v string) string {
	return string([]byte{byte(kind<<1 | len(v)>>8), byte(len(v))}) + v
}

// must are the three fields every LLDPDU begins with, TTL 120.
var must = tlv(1, "\x04\x00\x1b\x54\xaa\xbb\x00") + tlv(2, "\x05Gi1/0/7") + tlv(3, "\x00\x78")

func lldp(fields string) []byte { return ether(lldpGroups[0], lldpType, []byte(fields)) }

func field(kind int, v string) string {
	n := len(v) + 4
	return string([]byte{byte(kind >> 8), byte(kind), byte(n >> 8), byte(n)}) + v
}

func cdp(fields string) []byte {
	b := string(snapCDP[:]) + "\x02\xb4\x00\x00" + fields
	return pad(ether(cdpGroup, len(b), []byte(b)))
}

func TestLLDP(t *testing.T) {
	n, err := Parse(pad(lldp(must + tlv(4, "to the rack") + tlv(5, "sw1.example") + tlv(6, "Some OS\r\nversion 1") +
		tlv(7, "\x00\x14\x00\x04") + tlv(8, "\x05\x01\xc0\x00\x02\x01\x02\x00\x00\x00\x01\x00") +
		tlv(8, "\x11\x02\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x02\x00\x00\x00\x01\x00") +
		tlv(127, "\x00\x80\xc2\x01\x00\x0a") + tlv(127, "\x00\x12\xbb\x0aWS-C2960") + tlv(0, ""))))
	if err != nil {
		t.Fatal(err)
	}
	want := "{LLDP 00:1b:54:aa:bb:01 sw1.example Gi1/0/7 to the rack WS-C2960 Some OS version 1 [192.0.2.1 2001:db8::1] 10 120}"
	n.key = ""
	if got := strings.Replace(fmt.Sprint(n), " }", "}", 1); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	// No system name: the chassis id stands for it. No end field: the data's end is one.
	if n, err := Parse(lldp(must)); err != nil || n.Name != "00:1b:54:aa:bb:00" {
		t.Errorf("the least: %+v, %v", n, err)
	}
	if n, err := Parse(lldp(tlv(1, "\x05\x01\xc0\x00\x02\x09") + tlv(2, "\x03\x00\x1b\x54\xaa\xbb\x07") + tlv(3, "\x00\x00"))); err != nil ||
		n.Name != "192.0.2.9" || n.Port != "00:1b:54:aa:bb:07" || n.TTL != 0 {
		t.Errorf("ids that are addresses, going: %+v, %v", n, err)
	}
	if n, _ := Parse(lldp(tlv(1, "\x07sw") + tlv(2, "\x07p") + tlv(3, "\xff\xff"))); n.TTL != MaxTTL {
		t.Errorf("the longest TTL is kept for %d s", n.TTL)
	}
}

func TestLLDPRefused(t *testing.T) {
	for name, f := range map[string][]byte{
		"empty":                    lldp(""),
		"only an end":              lldp(tlv(0, "")),
		"no TTL":                   lldp(must[:len(must)-4]),
		"another order":            lldp(tlv(2, "\x05p") + tlv(1, "\x07c") + tlv(3, "\x00\x78")),
		"an end too early":         lldp(must[:9] + tlv(0, "")),
		"a second TTL":             lldp(must + tlv(3, "\x00\x78")),
		"a second chassis":         lldp(must + tlv(1, "\x07c")),
		"an empty chassis id":      lldp(tlv(1, "\x07") + tlv(2, "\x05p") + tlv(3, "\x00\x78")),
		"a port id too long":       lldp(tlv(1, "\x07c") + tlv(2, "\x05"+strings.Repeat("p", 256)) + tlv(3, "\x00\x78")),
		"a TTL of one byte":        lldp(tlv(1, "\x07c") + tlv(2, "\x05p") + tlv(3, "\x78")),
		"a name past the end":      lldp(must + "\x0a\x0aabc"),
		"the longest past the end": lldp(must + "\x0b\xffabc"),
		"half a header":            lldp(must + "\x0a"),
		"an end with something":    lldp(must + tlv(0, "x")),
		"another group":            ether([6]byte{1, 0, 0x5e, 0, 0, 1}, lldpType, []byte(must)),
		"to the unit alone":        ether([6]byte{2, 0, 0, 0, 0, 1}, lldpType, []byte(must)),
		"IPv4":                     ether(lldpGroups[0], 0x800, []byte(must)),
		"no frame":                 nil,
		"13 bytes":                 make([]byte, 13),
	} {
		if n, err := Parse(f); err == nil {
			t.Errorf("%s: taken: %+v", name, n)
		}
	}
	// Optional fields that make no sense are left out, the neighbour stays.
	for name, f := range map[string]string{
		"an address longer than its field": tlv(8, "\xff\x01\xc0\x00\x02\x01"),
		"an address of no length":          tlv(8, "\x00\x01\xc0\x00\x02\x01"),
		"an empty address field":           tlv(8, ""),
		"IPv4 of 16 bytes":                 tlv(8, "\x11\x01"+strings.Repeat("a", 16)+"\x02\x00\x00\x00\x01\x00"),
		"0.0.0.0":                          tlv(8, "\x05\x01\x00\x00\x00\x00\x02\x00\x00\x00\x01\x00"),
		"an empty organisation's":          tlv(127, ""),
		"a VLAN of 7 bytes":                tlv(127, "\x00\x80\xc2\x01\x00\x0a\x00"),
		"VLAN 4095":                        tlv(127, "\x00\x80\xc2\x01\x0f\xff"),
	} {
		if n, err := Parse(lldp(must + f)); err != nil || len(n.Addrs) != 0 || n.VLAN != 0 {
			t.Errorf("%s: %+v, %v", name, n, err)
		}
	}
}

func TestCDP(t *testing.T) {
	n, err := Parse(cdp(field(1, "Router.example") + field(2, "\x00\x00\x00\x02\x01\x01\xcc\x00\x04\xc0\x00\x02\x05"+
		"\x02\x08\xaa\xaa\x03\x00\x00\x00\x86\xdd\x00\x10\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x05") +
		field(3, "GigabitEthernet0/7") + field(4, "\x00\x00\x00\x28") + field(5, "Some Software,\nVersion 12.2") +
		field(6, "cisco WS-C2960-24TT-L") + field(0xa, "\x00\x0a") + field(0x16, "\x00\x00\x00\x01\x01\x01\xcc\x00\x04\xc0\x00\x02\x05")))
	if err != nil {
		t.Fatal(err)
	}
	n.key = ""
	want := "{CDP 00:1b:54:aa:bb:01 Router.example GigabitEthernet0/7  cisco WS-C2960-24TT-L Some Software, Version 12.2 [192.0.2.5 2001:db8::5] 10 180 }"
	if got := fmt.Sprint(n); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestCDPRefused(t *testing.T) {
	id := field(1, "r")
	raw := func(size int, body string) []byte { return ether(cdpGroup, size, []byte(body)) }
	head := string(snapCDP[:]) + "\x02\xb4\x00\x00"
	for name, f := range map[string][]byte{
		"no fields":                cdp(""),
		"no device id":             cdp(field(3, "p")),
		"an empty device id":       cdp(field(1, "")),
		"a device id of nothing":   cdp(field(1, " \n ")),
		"two device ids":           cdp(id + id),
		"two ports":                cdp(id + field(3, "a") + field(3, "b")),
		"a field of 3 bytes":       cdp(id + "\x00\x03\x00\x03"),
		"a field of no length":     cdp(id + "\x00\x03\x00\x00"),
		"a field past the end":     cdp(id + "\x00\x03\x00\x09abcd"),
		"the longest field":        cdp(id + "\x00\x03\xff\xffabcd"),
		"half a header":            cdp(id + "\x00\x03\x00"),
		"version 3":                raw(len(head+id), string(snapCDP[:])+"\x03\xb4\x00\x00"+id),
		"a length past the frame":  raw(len(head+id)+1, head+id),
		"a length of 11":           raw(11, head+id),
		"no length but a type":     raw(0x2000, head+id),
		"VTP, to the same address": raw(len(head+id), "\xaa\xaa\x03\x00\x00\x0c\x20\x03\x02\xb4\x00\x00"+id),
		"cut in the header":        raw(12, head[:10]),
	} {
		if n, err := Parse(f); err == nil {
			t.Errorf("%s: taken: %+v", name, n)
		}
	}
	for name, f := range map[string]string{
		"no count":                     field(2, "\x00\x00"),
		"a count of too many":          field(2, "\xff\xff\xff\xff"),
		"a protocol past the end":      field(2, "\x00\x00\x00\x01\x01\xff\xcc\x00\x04\xc0\x00\x02\x05"),
		"an address past the end":      field(2, "\x00\x00\x00\x01\x01\x01\xcc\xff\xff\xc0\x00\x02\x05"),
		"another protocol, 4 bytes":    field(2, "\x00\x00\x00\x01\x01\x01\x81\x00\x04\xc0\x00\x02\x05"),
		"no protocol, 4 bytes":         field(2, "\x00\x00\x00\x01\x01\x00\x00\x04\xc0\x00\x02\x05"),
		"DECnet by its SNAP, 16 bytes": field(2, "\x00\x00\x00\x01\x02\x08\xaa\xaa\x03\x00\x00\x00\x60\x03\x00\x10"+strings.Repeat("a", 16)),
	} {
		if n, err := Parse(cdp(id + f)); err != nil || len(n.Addrs) != 0 {
			t.Errorf("%s: %+v, %v", name, n, err)
		}
	}
	many := "\x00\x00\x00\x20"
	for i := range 32 {
		many += "\x01\x01\xcc\x00\x04\xc0\x00\x02" + string([]byte{byte(i + 1)})
	}
	if n, _ := Parse(cdp(id + field(2, many))); len(n.Addrs) != MaxAddrs {
		t.Errorf("%d addresses kept", len(n.Addrs))
	}
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                      "plain",
		"":                           "",
		"\x1b[2J\x1b]0;title\x07":    "?[2J?]0;title?",
		" a \r\n\t b ":               "a b",
		"caf\xc3\xa9":                "caf?",
		"\xe2\x80\xaereversed":       "?reversed",
		"a\x00\x00\x00b\x7f":         "a?b?",
		"<b>\"x\"&\\</b>":            "<b>\"x\"&\\</b>", // text: the page writes it as text
		"123456789012345678901234 5": "12345678901234567890",
		"1234567890123456789 12345":  "1234567890123456789",
	} {
		if got := Clean([]byte(in), 20); got != want {
			t.Errorf("%q: %q, not %q", in, got, want)
		}
	}
}

func TestTable(t *testing.T) {
	tab := NewTable("eth0", "eth1")
	n := func(id string, ttl int) Neighbour { return Neighbour{Proto: LLDP, Name: id, TTL: ttl, key: id} }
	names := func(port int) string {
		s := ""
		for _, e := range tab.ports[port].entries {
			s += e.Name + " "
		}
		return s
	}
	tab.Hear("eth0", n("a", 100), 10)
	tab.Hear("eth0", n("b", 20), 10)
	tab.Hear("eth1", n("a", 100), 10)
	tab.Hear("eth9", n("x", 100), 10)
	other := n("a", 100)
	other.Proto = CDP
	tab.Hear("eth0", other, 10) // the same ids in the other protocol are another entry
	if names(0) != "a b a " || names(1) != "a " {
		t.Fatalf("heard: %q %q", names(0), names(1))
	}
	if gone, next := tab.Expire(29); gone || next != 30 {
		t.Errorf("at 29: %v, next %d", gone, next)
	}
	if gone, next := tab.Expire(30); !gone || next != 110 || names(0) != "a a " {
		t.Errorf("at 30: %v, next %d, %q", gone, next, names(0))
	}
	tab.Hear("eth0", n("a", 0), 31) // it says that it goes
	if names(0) != "a " {
		t.Errorf("gone: %q", names(0))
	}
	tab.Hear("eth0", n("never heard", 0), 31)
	if names(0) != "a " {
		t.Errorf("a stranger going: %q", names(0))
	}

	// A full port: counted, not kept; one that is quiet gives way; those there are refreshed.
	tab = NewTable("eth0")
	for i := range 100000 {
		tab.Hear("eth0", n(fmt.Sprint(i), 3600), 100)
	}
	if len(tab.ports[0].entries) != MaxPerPort || tab.ports[0].more != 100000-MaxPerPort {
		t.Errorf("a flood: %d kept, %d counted", len(tab.ports[0].entries), tab.ports[0].more)
	}
	for i := 1; i < MaxPerPort; i++ {
		tab.Hear("eth0", n(fmt.Sprint(i), 3600), 200)
	}
	tab.Hear("eth0", n("real", 120), 100+Quiet-1)
	if strings.Contains(names(0), "real") {
		t.Error("took a place too early")
	}
	tab.Hear("eth0", n("real", 120), 100+Quiet)
	if !strings.HasPrefix(names(0), "real 1 2 ") {
		t.Errorf("the quiet one did not give way: %s", names(0))
	}
}

func TestJSON(t *testing.T) {
	tab := NewTable("eth0", "eth1")
	if got := string(tab.JSON(5)); got != `{"at":5,"ports":[{"port":"eth0","more":0,"neighbours":[]},{"port":"eth1","more":0,"neighbours":[]}]}`+"\n" {
		t.Errorf("empty: %s", got)
	}
	// The largest: every character escaped. It must fit the reader's limit (128 KiB) and,
	// twice, the status folder's filesystem (256 KiB).
	all := strings.Repeat(`"`, MaxDesc)
	for i := range MaxPerPort + 5 {
		for _, p := range []string{"eth0", "eth1"} {
			tab.Hear(p, Neighbour{Proto: LLDP, MAC: "00:00:00:00:00:00", Name: all[:MaxText], Port: all[:MaxText], Desc: all[:MaxText], Model: all[:MaxText],
				System: all, Addrs: []string{"a", "b", "c", "d\x1b\n"}, VLAN: 4094, TTL: MaxTTL, key: fmt.Sprint(i)}, 1<<40)
		}
	}
	out := tab.JSON(1 << 40)
	if !json.Valid(out) || len(out) > 100<<10 {
		t.Errorf("full: %d bytes, valid %v", len(out), json.Valid(out))
	}
	if bytes.ContainsAny(out[:len(out)-1], "\x1b\n") {
		t.Error("a control character in the file")
	}
}

func TestFrames(t *testing.T) {
	s := Self{MAC: [6]byte{0, 0x80, 0xa3, 1, 2, 3}, Port: "eth0", Name: "unit-7", Model: "Lantronix SLC16", Addrs: []netip.Addr{
		netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("2001:db8::10")}}
	for _, f := range [][]byte{s.LLDPFrame(false), s.CDPFrame(false)} {
		n, err := Parse(f)
		if err != nil {
			t.Fatal(err)
		}
		if n.Name != "unit-7" || n.Port != "eth0" || strings.Join(n.Addrs, " ") != "192.0.2.10 2001:db8::10" || n.TTL < 120 || n.MAC != "00:80:a3:01:02:03" ||
			!strings.Contains(n.Model+n.System, "SLC16") || !strings.Contains(n.System, "con-ng") {
			t.Errorf("heard again: %+v", n)
		}
	}
	// The version only by choice.
	s.Version = "1.2.3-secret"
	for _, f := range [][]byte{s.LLDPFrame(false), s.CDPFrame(false)} {
		if !bytes.Contains(f, []byte("con-ng 1.2.3-secret")) {
			t.Error("chosen, the version is not said")
		}
	}
	s.Version = ""
	for _, f := range [][]byte{s.LLDPFrame(true), s.CDPFrame(true)} {
		if n, err := Parse(f); err != nil || n.TTL != 0 || len(f) < 60 {
			t.Errorf("going: %+v, %v, %d bytes", n, err, len(f))
		}
	}
	// Whatever the settings hold, a frame is whole, of an even CDP length and with a right checksum.
	for l := range 300 {
		s := Self{Port: strings.Repeat("p", l), Name: strings.Repeat("n", l+1), Model: strings.Repeat("m", l), Version: strings.Repeat("v", l)}
		c := s.CDPFrame(false)
		n := be16(c[12:])
		if _, err := Parse(c); err != nil || n%2 != 0 || checksum(c[22:14+n]) != 0 || len(c) > MaxFrame {
			t.Fatalf("CDP with texts of %d: %v, length %d", l, err, n)
		}
		if _, err := Parse(s.LLDPFrame(false)); err != nil && l > 0 {
			t.Fatalf("LLDP with texts of %d: %v", l, err)
		}
	}
}

// holds is what must be so of anything Parse takes.
func holds(t *testing.T, frame []byte) {
	n, err := Parse(frame)
	if err != nil {
		if n.Name != "" || n.key != "" {
			t.Error("refused, and yet something is given")
		}
		return
	}
	if n.TTL < 0 || n.TTL > MaxTTL || n.VLAN < 0 || n.VLAN > 4094 || len(n.Addrs) > MaxAddrs || n.key == "" || len(n.key) > MaxFrame {
		t.Errorf("past a limit: %+v", n)
	}
	for _, s := range append([]string{n.Proto, n.MAC, n.Name, n.Port, n.Desc, n.Model}, n.Addrs...) {
		if len(s) > MaxText || Clean([]byte(s), MaxText) != s {
			t.Errorf("not clean: %q", s)
		}
	}
	if len(n.System) > MaxDesc || Clean([]byte(n.System), MaxDesc) != n.System {
		t.Errorf("not clean: %q", n.System)
	}
	tab := NewTable("eth0")
	tab.Hear("eth0", n, 1)
	if out := tab.JSON(1); !json.Valid(out) {
		t.Errorf("not JSON: %s", out)
	}
}

func FuzzLLDP(f *testing.F) {
	s := Self{Port: "eth0", Name: "u", Model: "m", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}}
	f.Add(s.LLDPFrame(false)[14:])
	f.Add([]byte(must + tlv(127, "\x00\x80\xc2\x01\x00\x0a") + tlv(127, "\x00\x12\xbb\x0aM")))
	f.Fuzz(func(t *testing.T, b []byte) { holds(t, ether(lldpGroups[0], lldpType, b)) })
}

func FuzzCDP(f *testing.F) {
	s := Self{Port: "eth0", Name: "u", Model: "m", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}}
	f.Add(s.CDPFrame(false)[22:])
	f.Add([]byte("\x02\xb4\x00\x00" + field(1, "r") + field(0xa, "\x00\x0a")))
	f.Fuzz(func(t *testing.T, b []byte) {
		b = append(append([]byte{}, snapCDP[:]...), b...)
		holds(t, ether(cdpGroup, len(b), b))
	})
}

func FuzzFrame(f *testing.F) {
	f.Add(lldp(must))
	f.Add(cdp(field(1, "r")))
	f.Fuzz(func(t *testing.T, b []byte) { holds(t, b) })
}
