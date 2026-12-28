// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/auth"
)

// con-ldap gone, from the command to the service's socket; refused where there is no LDAP or it is
// not root who asks, and said so where no service answers.
func TestLDAPGoneCommand(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "pam.sock")
	var out bytes.Buffer
	if err := ldapGone(socket, &out); err == nil || !strings.Contains(err.Error(), "does not answer") {
		t.Errorf("no service: %v", err)
	}
	users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	l, err := aaa.ListenPAM(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go (&aaa.PAMServer{Checker: &aaa.Checker{Users: users, Path: filepath.Join(dir, aaa.File)}, Limiter: auth.NewLimiter()}).Serve(l)
	if err := ldapGone(socket, &out); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("without LDAP: %v", err)
	}
	for answer, want := range map[string]string{"OK ann bob\n": "Really gone: ann bob\n", "OK \n": "Nobody is in doubt: nothing was changed.\n"} {
		path := filepath.Join(dir, "s")
		s, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		asked := make(chan string, 1)
		go func() {
			c, err := s.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			b := make([]byte, 64)
			n, _ := c.Read(b)
			asked <- string(b[:n])
			c.Write([]byte(answer))
		}()
		out.Reset()
		if err := ldapGone(path, &out); err != nil || out.String() != want {
			t.Errorf("%q: %q %v", answer, out.String(), err)
		}
		if q := <-asked; q != "\x00ldap-gone\x00\x00" {
			t.Errorf("asked %q", q)
		}
		s.Close()
	}
}
