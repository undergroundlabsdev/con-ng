// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/neigh"
)

func TestParseArgs(t *testing.T) {
	o, err := parseArgs(strings.Fields("-user lldp -dir /run/x -model M -listen eth0,eth1 -lldp eth0 -version v1"))
	if err != nil || fmt.Sprint(o) != "{lldp /run/x M v1 [eth0 eth1] [eth0] []}" {
		t.Errorf("%v, %v", o, err)
	}
	for _, bad := range []string{"", "-user a -dir b", "-dir b -listen eth0", "-user a -dir b -listen", "-user a -dir b -listen eth0 -listen eth1",
		"-user a -dir b -listen eth0,", "-user a -dir b -listen ../x", "-user a -dir b -listen eth0 -send yes", "-user a -dir b -listen eth0 more"} {
		if _, err := parseArgs(strings.Fields(bad)); err == nil {
			t.Errorf("%q: taken", bad)
		}
	}
}

func TestLookup(t *testing.T) {
	p := filepath.Join(t.TempDir(), "passwd")
	os.WriteFile(p, []byte("root:x:0:0::/:/bin/sh\nlldp:x:105:106::/:/bin/false\nbad:x:-1:1::/:\nshort:x\n"), 0o600)
	if a, err := lookup(p, "lldp"); err != nil || a != (account{105, 106}) {
		t.Errorf("%v, %v", a, err)
	}
	for _, n := range []string{"root", "bad", "short", "nobody", ""} {
		if _, err := lookup(p, n); err == nil {
			t.Errorf("%q: taken", n)
		}
	}
}

func TestFindPort(t *testing.T) {
	d := t.TempDir()
	put := func(f, s string) {
		os.MkdirAll(filepath.Dir(filepath.Join(d, f)), 0o700)
		os.WriteFile(filepath.Join(d, f), []byte(s), 0o600)
	}
	put("eth0/ifindex", "2\n")
	put("eth0/address", "00:80:a3:01:02:ff\n")
	put("tun0/ifindex", "3\n")
	put("tun0/address", "\n")
	if p, err := findPort(d, "eth0"); err != nil || p.index != 2 || p.mac != [6]byte{0, 0x80, 0xa3, 1, 2, 0xff} {
		t.Errorf("%+v, %v", p, err)
	}
	// Joined: the socket's own MAC address, and the joined device's addresses.
	put("eth2/ifindex", "4\n")
	put("eth2/address", "00:80:a3:01:02:ff\n")
	put("eth2/bonding_slave/perm_hwaddr", "00:80:a3:01:03:00\n")
	put("eth2/master/ifindex", "9\n")
	if p, err := findPort(d, "eth2"); err != nil || p.index != 4 || p.at != 9 || p.mac != [6]byte{0, 0x80, 0xa3, 1, 3, 0} {
		t.Errorf("joined: %+v, %v", p, err)
	}
	for _, n := range []string{"tun0", "eth1"} {
		if _, err := findPort(d, n); err == nil {
			t.Errorf("%s: taken", n)
		}
	}
}

// bpf runs a filter over a frame, as the kernel does (a load past the end lets nothing through).
func bpf(t *testing.T, f []unix.SockFilter, b []byte) uint32 {
	var a uint32
	for pc := 0; ; pc++ {
		if pc >= len(f) {
			t.Fatal("the filter runs off its end")
		}
		i := f[pc]
		skip := func(yes bool) {
			if yes {
				pc += int(i.Jt)
			} else {
				pc += int(i.Jf)
			}
		}
		n := map[uint16]int{unix.BPF_LD | unix.BPF_H | unix.BPF_ABS: 2, unix.BPF_LD | unix.BPF_W | unix.BPF_ABS: 4}[i.Code]
		switch {
		case n > 0:
			if int(i.K)+n > len(b) {
				return 0
			}
			a = 0
			for _, c := range b[i.K : int(i.K)+n] {
				a = a<<8 | uint32(c)
			}
		case i.Code == unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K:
			skip(a == i.K)
		case i.Code == unix.BPF_JMP|unix.BPF_JGT|unix.BPF_K:
			skip(a > i.K)
		case i.Code == unix.BPF_RET|unix.BPF_K:
			return i.K
		default:
			t.Fatalf("instruction %x", i.Code)
		}
	}
}

// The filters take what the parsers may, and nothing else: of a frame that is let through,
// any bit of its address, type or SNAP header changed is stopped.
func TestFilters(t *testing.T) {
	me := neigh.Self{Port: "eth0", Name: "u"}
	lldp, cdp := me.LLDPFrame(false), me.CDPFrame(false)
	if bpf(t, filterLLDP, lldp) == 0 || bpf(t, filterCDP, cdp) == 0 {
		t.Fatal("the protocols' own frames are stopped")
	}
	if bpf(t, filterLLDP, cdp) != 0 || bpf(t, filterCDP, lldp) != 0 || bpf(t, filterNone, lldp) != 0 {
		t.Error("the other protocol's frame is let through")
	}
	for _, last := range []byte{0, 3} {
		f := append([]byte{}, lldp...)
		f[5] = last
		if bpf(t, filterLLDP, f) == 0 {
			t.Errorf("LLDP's group address ending in %d is stopped", last)
		}
	}
	for name, c := range map[string]struct {
		filter []unix.SockFilter
		frame  []byte
		fixed  [][2]int // bytes that count
	}{"LLDP": {filterLLDP, lldp, [][2]int{{0, 6}, {12, 14}}}, "CDP": {filterCDP, cdp, [][2]int{{0, 6}, {14, 22}}}} {
		for _, r := range c.fixed {
			for bit := r[0] * 8; bit < r[1]*8; bit++ {
				f := append([]byte{}, c.frame...)
				f[bit/8] ^= 0x80 >> (bit % 8)
				if name == "LLDP" && (f[5] == 0 || f[5] == 3) {
					continue
				}
				if bpf(t, c.filter, f) != 0 {
					t.Errorf("%s: bit %d changed, let through", name, bit)
				}
			}
		}
		for l := range 22 {
			if name == "LLDP" && l >= 14 {
				continue
			}
			if bpf(t, c.filter, c.frame[:l]) != 0 {
				t.Errorf("%s: %d bytes are let through", name, l)
			}
		}
	}
	typed := append([]byte{}, cdp...)
	typed[12], typed[13] = 0x08, 0
	if bpf(t, filterCDP, typed) != 0 {
		t.Error("CDP's address with a frame type is let through")
	}
}

// addrMsg is one of the kernel's messages about an address: attrs are types and values.
func addrMsg(family byte, index int, attrs map[uint16]string) syscall.NetlinkMessage {
	d := []byte{family, 24, 0, 0}
	d = binary.NativeEndian.AppendUint32(d, uint32(index))
	for _, t := range []uint16{syscall.IFA_ADDRESS, syscall.IFA_LOCAL} {
		v, ok := attrs[t]
		if !ok {
			continue
		}
		raw := netip.MustParseAddr(v).AsSlice()
		d = binary.NativeEndian.AppendUint16(d, uint16(4+len(raw)))
		d = append(binary.NativeEndian.AppendUint16(d, t), raw...)
	}
	return syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: syscall.RTM_NEWADDR, Len: uint32(syscall.SizeofNlMsghdr + len(d))}, Data: d}
}

// A frame says the addresses of the port it leaves by, and never another port's: a port
// without one says none.
func TestOnlyThePortsOwnAddresses(t *testing.T) {
	msgs := []syscall.NetlinkMessage{
		addrMsg(syscall.AF_INET, 1, map[uint16]string{syscall.IFA_ADDRESS: "127.0.0.1", syscall.IFA_LOCAL: "127.0.0.1"}),
		addrMsg(syscall.AF_INET, 2, map[uint16]string{syscall.IFA_ADDRESS: "192.0.2.10", syscall.IFA_LOCAL: "192.0.2.10"}),
		addrMsg(syscall.AF_INET6, 2, map[uint16]string{syscall.IFA_ADDRESS: "2001:db8::2"}),
		addrMsg(syscall.AF_INET6, 3, map[uint16]string{syscall.IFA_ADDRESS: "fe80::3"}),
		addrMsg(syscall.AF_INET, 4, map[uint16]string{syscall.IFA_ADDRESS: "203.0.113.1", syscall.IFA_LOCAL: "198.51.100.4"}),
	}
	for index, want := range map[int]string{1: "[]", 2: "[192.0.2.10 2001:db8::2]", 3: "[]", 4: "[198.51.100.4]", 5: "[]"} {
		got := addressesIn(msgs, index)
		if fmt.Sprint(got) != want {
			t.Errorf("port %d says %v, want %s", index, got, want)
		}
		bare, self := neigh.Self{Port: "eth0", Name: "u"}, neigh.Self{Port: "eth0", Name: "u", Addrs: got}
		if len(got) == 0 && (string(bare.LLDPFrame(false)) != string(self.LLDPFrame(false)) || string(bare.CDPFrame(false)) != string(self.CDPFrame(false))) {
			t.Errorf("port %d has no address, and its frames say something of it", index)
		}
	}
}
