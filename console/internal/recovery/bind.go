// SPDX-License-Identifier: GPL-2.0-only

package recovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// ListenOn is a UDP socket on addr that takes packets by the network interface dev alone ("":
// by any). The address does not see to that: Linux takes a packet for any of the unit's
// addresses on every interface, so a host on the other network would be answered on this
// one's address.
func ListenOn(dev, addr string) (net.PacketConn, error) {
	lc := net.ListenConfig{}
	if dev != "" {
		lc.Control = func(_, _ string, c syscall.RawConn) error {
			var serr error
			err := c.Control(func(fd uintptr) { serr = unix.BindToDevice(int(fd), dev) })
			if err != nil {
				return err
			}
			return os.NewSyscallError("bind to "+dev, serr)
		}
	}
	return lc.ListenPacket(context.Background(), "udp", addr)
}

// deviceOf is the interface conn is tied to; "" if to none. If that cannot be told, a socket opened
// for the same client would take part on every interface: an error, not "none".
func deviceOf(conn net.PacketConn) (string, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return "", errors.New("the network interface of the request cannot be told")
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return "", fmt.Errorf("the network interface of the request cannot be told: %w", err)
	}
	var dev string
	var serr error
	err = rc.Control(func(fd uintptr) { dev, serr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE) })
	if err = errors.Join(err, serr); err != nil {
		return "", fmt.Errorf("the network interface of the request cannot be told: %w", err)
	}
	return dev, nil
}
