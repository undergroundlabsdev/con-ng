// SPDX-License-Identifier: GPL-2.0-only

package main

// What is done as root: finding the ports, opening the sockets, giving root up.

import (
	"encoding/binary"
	"errors"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// port is an Ethernet port of the unit. A descriptor is 0 where there is no socket.
type port struct {
	name          string
	index         int
	at            int // the index of the device its addresses are on: its own, but for joined sockets
	mac           [6]byte
	fdLLDP, fdCDP int
	lldp, cdp     bool // send
}

// findPort reads a port's index and MAC address from sysfs. A socket joined with another (it has a
// master, bond0) has its addresses there, and both carry one MAC address: here it is the socket's
// own, or a frame from the one not in use would have the switch send the other's traffic to it.
func findPort(sys, name string) (port, error) {
	p := port{name: name}
	b, err := os.ReadFile(sys + "/" + name + "/ifindex")
	if err != nil {
		return p, err
	}
	if p.index, err = strconv.Atoi(strings.TrimSpace(string(b))); err != nil {
		return p, err
	}
	p.at = p.index
	if b, err = os.ReadFile(sys + "/" + name + "/master/ifindex"); err == nil {
		if p.at, err = strconv.Atoi(strings.TrimSpace(string(b))); err != nil {
			return p, err
		}
	}
	if b, err = os.ReadFile(sys + "/" + name + "/bonding_slave/perm_hwaddr"); err != nil {
		if b, err = os.ReadFile(sys + "/" + name + "/address"); err != nil {
			return p, err
		}
	}
	f := strings.Split(strings.TrimSpace(string(b)), ":")
	if len(f) != 6 {
		return p, errors.New("not an Ethernet port")
	}
	for i, h := range f {
		v, err := strconv.ParseUint(h, 16, 8)
		if err != nil {
			return p, err
		}
		p.mac[i] = byte(v)
	}
	return p, nil
}

// jump is a BPF instruction: compare, go on if equal, else skip no instructions.
func jump(k uint32, no uint8) unix.SockFilter {
	return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: no, K: k}
}

func load(size uint16, at uint32) unix.SockFilter {
	return unix.SockFilter{Code: unix.BPF_LD | size | unix.BPF_ABS, K: at}
}

func ret(k uint32) unix.SockFilter {
	return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: k}
}

// The filters, over the whole Ethernet frame: what is none of these never wakes the program.
var (
	// type 88cc, to 01:80:c2:00:00:0e, :03 or :00
	filterLLDP = []unix.SockFilter{
		load(unix.BPF_H, 12), jump(0x88cc, 7),
		load(unix.BPF_W, 0), jump(0x0180c200, 5),
		load(unix.BPF_H, 4),
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 2, K: 0x000e},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, K: 0x0003},
		jump(0x0000, 1),
		ret(readMost),
		ret(0),
	}
	// to 01:00:0c:cc:cc:cc, LLC and SNAP aaaa0300000c, protocol 2000
	filterCDP = []unix.SockFilter{
		load(unix.BPF_W, 0), jump(0x01000ccc, 9),
		load(unix.BPF_H, 4), jump(0xcccc, 7),
		load(unix.BPF_W, 14), jump(0xaaaa0300, 5),
		load(unix.BPF_W, 18), jump(0x000c2000, 3),
		load(unix.BPF_H, 12),
		{Code: unix.BPF_JMP | unix.BPF_JGT | unix.BPF_K, Jt: 1, K: 1500}, // a length, not a type
		ret(readMost),
		ret(0),
	}
	filterNone = []unix.SockFilter{ret(0)}
)

const (
	readMost  = 1600 // bytes of a frame that are taken
	socketBuf = 16 << 10
)

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

// open makes the socket for one protocol (a frame type) on one port. It is made without a
// protocol, and receives nothing until it is bound; by then the filter is on it, and locked:
// not even this program can have it take other frames from then on. A socket that only sends
// lets nothing through.
func open(index int, proto uint16, listens bool) (int, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return 0, err
	}
	filter, groups := filterNone, [][6]byte(nil)
	if listens && proto == unix.ETH_P_LLDP {
		filter, groups = filterLLDP, [][6]byte{{0x01, 0x80, 0xc2, 0, 0, 0x0e}, {0x01, 0x80, 0xc2, 0, 0, 0x03}, {0x01, 0x80, 0xc2, 0, 0, 0}}
	} else if listens {
		filter, groups = filterCDP, [][6]byte{{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}}
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	err = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog)
	runtime.KeepAlive(filter)
	if err == nil {
		err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_LOCK_FILTER, 1)
	}
	if err == nil {
		err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, socketBuf)
	}
	for _, g := range groups {
		if err == nil {
			m := unix.PacketMreq{Ifindex: int32(index), Type: unix.PACKET_MR_MULTICAST, Alen: 6}
			copy(m.Address[:], g[:])
			err = unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &m)
		}
	}
	if err == nil {
		err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(proto), Ifindex: index})
	}
	if err != nil {
		unix.Close(fd)
		return 0, err
	}
	return fd, nil
}

type account struct{ uid, gid int }

// lookup finds an account in a passwd file. Not root's.
func lookup(passwd, name string) (account, error) {
	b, err := os.ReadFile(passwd)
	if err != nil {
		return account{}, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 4 || f[0] != name {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil || uid <= 0 || gid <= 0 {
			break
		}
		return account{uid, gid}, nil
	}
	return account{}, errors.New("no account " + strconv.Quote(name) + " to run as")
}

// confine makes dir the root directory and gives up root for the account, for good: no
// supplementary groups, no way to more rights (no_new_privs), files of 200 KiB at most, no core
// dump, no more descriptors, no further processes than the threads it needs.
func confine(a account, dir string) error {
	if err := unix.Chroot(dir); err != nil {
		return err
	}
	if err := unix.Chdir("/"); err != nil {
		return err
	}
	for _, l := range [...]struct {
		what int
		most uint64
	}{{unix.RLIMIT_FSIZE, 200 << 10}, {unix.RLIMIT_CORE, 0}, {unix.RLIMIT_NOFILE, 32}, {unix.RLIMIT_NPROC, 32}} {
		if err := unix.Setrlimit(l.what, &unix.Rlimit{Cur: l.most, Max: l.most}); err != nil {
			return err
		}
	}
	// syscall's three act on every thread of the program.
	if err := syscall.Setgroups([]int{}); err != nil {
		return err
	}
	if err := syscall.Setresgid(a.gid, a.gid, a.gid); err != nil {
		return err
	}
	if err := syscall.Setresuid(a.uid, a.uid, a.uid); err != nil {
		return err
	}
	if _, _, e := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); e != 0 {
		return e
	}
	if err := syscall.Setuid(0); err == nil || os.Getuid() != a.uid || os.Geteuid() != a.uid {
		return errors.New("root could be had again")
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	if err := unix.Capget(&hdr, (*unix.CapUserData)(unsafe.Pointer(&caps))); err != nil {
		return err
	}
	if caps[0].Effective|caps[0].Permitted|caps[1].Effective|caps[1].Permitted != 0 {
		return errors.New("rights were left")
	}
	return nil
}
