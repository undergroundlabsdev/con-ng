// SPDX-License-Identifier: GPL-2.0-only

// con-attach joins the shared session on one of the SLC16's device ports. It is what an
// SSH login to a port is made to run; it can also be run by hand on the unit.
//
//	con-attach [-socket PATH] PORT
//	con-attach [-socket PATH] -ssh
//
// PORT is the device port's number, 1 to 48 (16 on the SLC16). With -ssh (how an SSH login to a port runs
// it) the port is the one the SSH connection came in on: TCP port 3001 is device port 1,
// up to 3016 for device port 16. The program holds no secret and decides
// nothing: the console service sees which user is at the other end of its socket and
// allows or refuses.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/attach"
	"con-ng/console/internal/auth"
)

// FirstSSHPort is the TCP port of device port 1.
const FirstSSHPort = 3001

// sshPort finds the device port from SSH_CONNECTION, which the SSH server sets to
// "client-address client-port server-address server-port".
func sshPort(conn string) (int, error) {
	f := strings.Fields(conn)
	if len(f) != 4 {
		return 0, fmt.Errorf("not an SSH connection to a port (SSH_CONNECTION is %q)", conn)
	}
	p, err := strconv.Atoi(f[3])
	if err != nil || p < FirstSSHPort || p >= FirstSSHPort+auth.MaxPorts {
		return 0, fmt.Errorf("TCP port %s is not one of the device ports' (%d to %d)", f[3], FirstSSHPort, FirstSSHPort+auth.MaxPorts-1)
	}
	return p - FirstSSHPort + 1, nil
}

func main() {
	socket := flag.String("socket", attach.DefaultSocket, "the console service's socket")
	viaSSH := flag.Bool("ssh", false, "take the port from the SSH connection (TCP port 3001 to 3048)")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: con-attach [-socket PATH] PORT")
		fmt.Fprintln(os.Stderr, "       con-attach [-socket PATH] -ssh")
	}
	flag.Parse()
	var n int
	var err error
	switch {
	case *viaSSH && flag.NArg() == 0:
		if n, err = sshPort(os.Getenv("SSH_CONNECTION")); err != nil {
			fmt.Fprintln(os.Stderr, "con-attach:", err)
			os.Exit(1)
		}
	case !*viaSSH && flag.NArg() == 1:
		if n, err = strconv.Atoi(flag.Arg(0)); err != nil {
			flag.Usage()
			os.Exit(2)
		}
	default:
		flag.Usage()
		os.Exit(2)
	}

	conn, name, err := attach.Dial(*socket, n)
	if err != nil {
		fmt.Fprintf(os.Stderr, "con-attach: port %d: %v\n", n, err)
		os.Exit(1)
	}

	// A terminal is put into raw mode, so that every key goes to the device as it is,
	// and put back whatever way this ends.
	restore := func() {}
	if old, err := unix.IoctlGetTermios(0, unix.TCGETS); err == nil {
		raw := *old
		raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
		raw.Oflag &^= unix.OPOST
		raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
		raw.Cflag &^= unix.CSIZE | unix.PARENB
		raw.Cflag |= unix.CS8
		raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
		fmt.Fprintf(os.Stderr, "[port %d: %s. To leave, close the connection (with ssh: Enter, then ~.)]\r\n", n, name)
		if unix.IoctlSetTermios(0, unix.TCSETS, &raw) == nil {
			restore = func() { unix.IoctlSetTermios(0, unix.TCSETS, old) }
		}
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sig
		restore()
		os.Exit(0)
	}()

	done := make(chan error, 2)
	go func() { _, err := io.Copy(os.Stdout, conn); done <- err }() // device to person
	go func() { io.Copy(conn, os.Stdin); done <- nil }()            // person to device
	<-done
	conn.Close()
	restore()
}
