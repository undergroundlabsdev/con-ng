// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

// It prints what the socket gives, one line; nothing given, or no socket, is status 1 and
// prints nothing.
func TestRun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for _, give := range []string{"s3cret pw", ""} {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Write([]byte(give))
			c.Close()
		}
		l.Close()
	}()
	var out, msg bytes.Buffer
	if code := run(path, &out, &msg); code != 0 || out.String() != "s3cret pw\n" {
		t.Fatalf("status %d, printed %q (%s)", code, out.String(), msg.String())
	}
	for _, p := range []string{path, filepath.Join(t.TempDir(), "none"), ""} {
		out.Reset()
		msg.Reset()
		if code := run(p, &out, &msg); code != 1 || out.Len() != 0 || !strings.HasPrefix(msg.String(), "con-askpass: ") {
			t.Errorf("%q: status %d, printed %q, said %q", p, code, out.String(), msg.String())
		}
	}
}

// More than a password can be is refused, not cut.
func TestRunTooMuch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			c.Write(bytes.Repeat([]byte("x"), 2000))
			c.Close()
		}
	}()
	var out, msg bytes.Buffer
	if code := run(path, &out, &msg); code != 1 || out.Len() != 0 {
		t.Errorf("status %d, printed %d bytes", code, out.Len())
	}
}
