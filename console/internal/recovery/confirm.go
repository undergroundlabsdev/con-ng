// SPDX-License-Identifier: GPL-2.0-only

package recovery

import (
	"errors"
	"net"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// sendConfirm sends p to the peer with MSG_CONFIRM (see sendmsg(2)): the peer has just
// answered us, so the kernel may keep its neighbour entry fresh. UDP gives the kernel no
// such sign, and it would probe with unicast ARP in the middle of a transfer, which some
// old boot loaders (U-Boot 1.1.1 on a KS8695) cannot take.
func sendConfirm(conn net.PacketConn, p []byte, to net.Addr) error {
	sc, ok := conn.(syscall.Conn)
	ua, isUDP := to.(*net.UDPAddr)
	if !ok || !isUDP {
		return errors.ErrUnsupported
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	err = rc.Write(func(fd uintptr) bool {
		var sa unix.Sockaddr
		if sa, serr = sockaddr(int(fd), ua); serr != nil {
			return true
		}
		for {
			serr = unix.Sendto(int(fd), p, unix.MSG_CONFIRM, sa)
			if serr != unix.EINTR {
				return serr != unix.EAGAIN // wait until writable
			}
		}
	})
	if err != nil {
		return err
	}
	return os.NewSyscallError("sendto", serr)
}

// sockaddr is to in the address family of the socket fd: an IPv6 socket takes an IPv4
// address in its mapped form.
func sockaddr(fd int, to *net.UDPAddr) (unix.Sockaddr, error) {
	own, err := unix.Getsockname(fd)
	if err != nil {
		return nil, err
	}
	if _, ok := own.(*unix.SockaddrInet4); ok {
		sa := &unix.SockaddrInet4{Port: to.Port}
		ip := to.IP.To4()
		if ip == nil {
			return nil, unix.EINVAL
		}
		copy(sa.Addr[:], ip)
		return sa, nil
	}
	sa := &unix.SockaddrInet6{Port: to.Port}
	ip := to.IP.To16()
	if ip == nil {
		return nil, unix.EINVAL
	}
	copy(sa.Addr[:], ip)
	if to.Zone != "" { // a link-local peer: the interface's name or number
		if ifi, err := net.InterfaceByName(to.Zone); err == nil {
			sa.ZoneId = uint32(ifi.Index)
		} else if n, err := strconv.ParseUint(to.Zone, 10, 32); err == nil {
			sa.ZoneId = uint32(n)
		}
	}
	return sa, nil
}
