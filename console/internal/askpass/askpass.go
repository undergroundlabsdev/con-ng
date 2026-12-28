// SPDX-License-Identifier: GPL-2.0-only

// Package askpass is the client half of how a defined system's password reaches the
// outbound SSH client: OpenSSH runs con-askpass (SSH_ASKPASS, SSH_ASKPASS_REQUIRE=force),
// which connects to the one-use local socket the console service made for that client and
// named in CON_NG_ASKPASS, and prints what it is given. The service checks who connects
// (package sysport); the password is never in a command line or the environment.
//
// It uses system calls alone (no package net), so that con-askpass stays small.
package askpass

import (
	"errors"
	"syscall"
)

// Env names the socket.
const Env = "CON_NG_ASKPASS"

// Max is the most a password may be (systems.MaxPassword), and so the most read.
const Max = 1024

// Ask connects to the socket at path and returns what the service gives, at most Max
// bytes. Nothing given (the socket is gone, used, or the service refused this process) is
// an error: OpenSSH then takes the prompt as cancelled.
func Ask(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New(Env + " is not set")
	}
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	// Not waited for longer than this: the service answers at once or not at all.
	tv := syscall.Timeval{Sec: 10}
	syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	if err := syscall.Connect(fd, &syscall.SockaddrUnix{Name: path}); err != nil {
		return nil, errors.New("the service's socket: " + err.Error())
	}
	buf := make([]byte, Max+1)
	got := 0
	for got < len(buf) {
		n, err := syscall.Read(fd, buf[got:])
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n == 0 {
			break
		}
		got += n
	}
	switch {
	case got == 0:
		return nil, errors.New("the service gave nothing")
	case got > Max:
		return nil, errors.New("the service gave too much")
	}
	return buf[:got], nil
}
