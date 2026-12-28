// SPDX-License-Identifier: GPL-2.0-only

package neigh

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
)

// vectorsFile holds the frames of this package for many units, for con-announce, the C program
// that sends the same ones: console-c/tests/test_announce.c makes each line's frame and compares
// it. One a line: PROTOCOL hello|bye HOLD MAC PORT NAME MODEL VERSION ADDRESSES FRAME; the texts
// and the frame in hex, "-" for an empty one, the addresses joined by commas.
const vectorsFile = "../../../console-c/tests/fixtures/neigh/frames.txt"

func vectors() string {
	mac := [6]byte{0x00, 0x13, 0xc6, 0x01, 0x02, 0xff}
	addrs := func(list ...string) (out []netip.Addr) {
		for _, a := range list {
			out = append(out, netip.MustParseAddr(a))
		}
		return out
	}
	units := []Self{
		{Port: "eth0", Name: "con-ng", Model: "Opengear IM4248", Addrs: addrs("192.0.2.10")},
		{Port: "eth1", Name: "con-ng", Model: "Opengear IM4248", Version: "fc42081c"},
		{Port: "eth0", Name: "rack-7.example", Model: "Opengear IM4216", Version: "0.1.0", Addrs: addrs("192.0.2.10", "192.168.0.1", "2001:db8::10", "2001:db8::11")},
		{Port: "eth0", Name: "u", Addrs: addrs("2001:db8::10", "192.0.2.10")},
		{Port: "eth1", Name: "unit-7", Model: "Lantronix SLC16", Addrs: addrs("2001:db8:1:2:3:4:5:6")},
		{},
		{Port: "e", Name: "odd\tname\r\n \x01\x02\xc3\xa9 ??\x7f x ", Model: "  m\x1b[31m  ", Version: " v "},
		{Port: strings.Repeat("p", 40), Name: strings.Repeat("n", 300), Model: strings.Repeat("m", 300), Version: strings.Repeat("v", 300), Addrs: addrs("10.0.0.1", "fd00::1")},
		{Port: "eth0", Name: strings.Repeat("n", 252) + "  x", Model: strings.Repeat("m", 99) + " mm"},
		{Port: "eth0", Name: "x", Model: "\x01\x01"},
		{Port: "eth0", Name: "x", Model: "\n"},
	}
	// Every length of the texts, for the padding and CDP's even number of bytes.
	for n := range 9 {
		units = append(units, Self{Port: "eth0", Name: strings.Repeat("a", n), Model: "M"}, Self{Port: "eth0", Name: "ab", Model: strings.Repeat("m", n), Version: "1"})
	}
	h := func(s string) string {
		if s == "" {
			return "-"
		}
		return hex.EncodeToString([]byte(s))
	}
	var b strings.Builder
	for i, u := range units {
		u.MAC = mac
		u.MAC[4] = byte(i)
		var list []string
		for _, a := range u.Addrs {
			list = append(list, a.String())
		}
		ip := strings.Join(list, ",")
		if ip == "" {
			ip = "-"
		}
		for _, bye := range []bool{false, true} {
			word := "hello"
			if bye {
				word = "bye"
			}
			line := func(proto string, hold int, frame []byte) {
				fmt.Fprintf(&b, "%s %s %d %x %s %s %s %s %s %x\n", proto, word, hold, u.MAC, h(u.Port), h(u.Name), h(u.Model), h(u.Version), ip, frame)
			}
			u.Hold = 0
			line(LLDP, lldpHold, u.LLDPFrame(bye))
			u.Hold = LLDPHoldMinute
			line(LLDP, LLDPHoldMinute, u.LLDPFrame(bye))
			line(CDP, cdpHold, u.CDPFrame(bye))
		}
	}
	return b.String()
}

// The vectors are this package's frames as they are now. NEIGH_VECTORS=write writes them.
func TestVectors(t *testing.T) {
	want := vectors()
	if os.Getenv("NEIGH_VECTORS") == "write" {
		if err := os.WriteFile(vectorsFile, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(vectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Error("the frames are not those of " + vectorsFile + ": if they were to change, write it again (NEIGH_VECTORS=write), and console-c/announce with it")
	}
}

// A frame that is kept for as long as it says outlasts lost ones: at one a minute LLDP's outlasts
// two in a row, and CDP's one.
func TestHoldsOutlastLostFrames(t *testing.T) {
	const minute, late = 60, 5
	if LLDPHoldMinute <= 3*minute+late || cdpHold <= 2*minute+late || lldpHold <= 3*LLDPEvery {
		t.Error("a neighbour would forget the unit")
	}
	n, err := Parse(Self{Port: "eth0", Name: "u", Hold: LLDPHoldMinute}.LLDPFrame(false))
	if err != nil || n.TTL != LLDPHoldMinute {
		t.Errorf("%+v, %v", n, err)
	}
}
