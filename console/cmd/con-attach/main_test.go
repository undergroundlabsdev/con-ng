// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/attach"
)

func TestSSHPort(t *testing.T) {
	good := map[string]int{
		"192.0.2.7 50122 192.0.2.1 3001":           1,
		"2001:db8::7 50122 2001:db8::1 3016":       16,
		"192.0.2.7 50122 192.0.2.1 3048":           48, // three I/O boards (SLC48)
		"::ffff:192.0.2.7 1 ::ffff:192.0.2.1 3009": 9,
	}
	for env, want := range good {
		if got, err := sshPort(env); err != nil || got != want {
			t.Errorf("%q: %d, %v; want %d", env, got, err, want)
		}
	}
	for _, env := range []string{"", "192.0.2.7 50122 192.0.2.1 22", "192.0.2.7 50122 192.0.2.1 3000",
		"192.0.2.7 50122 192.0.2.1 3049", "192.0.2.7 50122 192.0.2.1", "a b c d", "UNKNOWN 65535 UNKNOWN 65535"} {
		if n, err := sshPort(env); err == nil {
			t.Errorf("%q gives port %d", env, n)
		}
	}
}

// The port given (by ssh-gate, or by hand): a serial port 1 to 48, or a defined system 101 to
// 116, by its number or its label (NET-A to NET-P, in any letter case).
func TestPortArg(t *testing.T) {
	for arg, want := range map[string]int{"1": 1, "3": 3, "48": 48, "101": 101, "116": 116,
		"NET-A": 101, "net-a": 101, "Net-B": 102, "NET-P": 116, "net-p": 116,
		"201": 201, "216": 216, "USB-1": 201, "usb-16": 216} {
		if got, err := portArg(arg); err != nil || got != want {
			t.Errorf("%q: %d, %v; want %d", arg, got, err, want)
		}
	}
	for _, arg := range []string{"0", "49", "100", "117", "-1", "x", "0101", " 3", "", "NET-Q", "NET-", "NET", "NET-AA", "port 3", "net-1", "200", "217", "USB-0", "USB-17", "USB-01", "USB-"} {
		if n, err := portArg(arg); err == nil {
			t.Errorf("%q gives port %d", arg, n)
		}
	}
}

// The line a person sees on attaching: a serial port by its number, a system by its label.
func TestAttachNotice(t *testing.T) {
	for _, c := range []struct {
		n          int
		name, want string
	}{
		{3, "rtr-a", "[port 3: rtr-a. To leave, close the connection (with ssh: Enter, then ~.)]\r\n"},
		{101, "core-sw", "[NET-A: core-sw. To leave, close the connection (with ssh: Enter, then ~.)]\r\n"},
		{116, "edge", "[NET-P: edge. To leave, close the connection (with ssh: Enter, then ~.)]\r\n"},
	} {
		if got := attachNotice(c.n, c.name, false); got != c.want {
			t.Errorf("attachNotice(%d, %q, false) = %q, want %q", c.n, c.name, got, c.want)
		}
	}
}

func TestAttachNoticeByHand(t *testing.T) {
	if got := attachNotice(3, "rtr-a", true); got != "[port 3: rtr-a. Ctrl-] twice: leave]\r\n" {
		t.Errorf("%q", got)
	}
}

// Two leave keys in a row end what is typed, the first having gone to the device; also when each
// comes alone. Nothing after them goes.
func TestLeaving(t *testing.T) {
	for _, c := range []struct {
		typed []string
		want  string
		gone  bool
	}{
		{[]string{"ab\x1dc\x1dd"}, "ab\x1dc\x1dd", false},
		{[]string{"ab\x1d\x1dcd"}, "ab\x1d", true},
		{[]string{"\x1d", "\x1d", "x"}, "\x1d", true},
		{[]string{"\x1d", "a", "\x1d"}, "\x1da\x1d", false},
		{[]string{"\x1d"}, "\x1d", false},
	} {
		var rs []io.Reader
		for _, s := range c.typed {
			rs = append(rs, strings.NewReader(s))
		}
		l := &leaving{r: io.MultiReader(rs...)}
		got, err := io.ReadAll(l)
		if err != nil || string(got) != c.want || l.gone.Load() != c.gone {
			t.Errorf("%q: %q, gone %v, %v", c.typed, got, l.gone.Load(), err)
		}
	}
}

func TestPortLine(t *testing.T) {
	for _, c := range []struct {
		p    attach.Port
		want string
	}{
		{attach.Port{N: 3, Name: "rtr-a"}, "  3       on   rtr-a"},
		{attach.Port{N: 16, Off: true}, "  16      off"},
		{attach.Port{N: 101, Name: "core", WatchOnly: true}, "  NET-A   on, watch only core"},
	} {
		if got := portLine(c.p); got != c.want {
			t.Errorf("%q, want %q", got, c.want)
		}
	}
}

func TestHungUp(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	c := make(chan bool, 1)
	go func() { c <- hungUp(int32(w.Fd())) }()
	select {
	case <-c:
		t.Fatal("hung up while somebody is there")
	case <-time.After(50 * time.Millisecond):
	}
	r.Close()
	if !<-c {
		t.Error("not told")
	}
	if hungUp(9999) {
		t.Error("a descriptor that is not open")
	}
}
