// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/hub"
	"con-ng/console/internal/systems"
)

// says types s, and collects from a clean page until want is there.
func says(t *testing.T, c *hub.Client, s, want string) string {
	t.Helper()
	if _, err := c.Write([]byte(s)); err != nil {
		t.Fatalf("typing %q: %v", s, err)
	}
	var got bytes.Buffer
	collect(t, c, &got, want)
	return got.String()
}

// The shells of a real SSH server, on the terminal that the client asks for: it is one as a person
// at an ordinary terminal has it. "% " is the prompt, which no line typed here has in it.
func TestSSHDShells(t *testing.T) {
	for _, sh := range []struct{ name, cmd string }{
		{"dash", "dash -i"},
		{"busybox", "busybox ash -i"},
		{"bash", "bash --norc --noprofile -i"},
	} {
		t.Run(sh.name, func(t *testing.T) {
			needProgram(t, sh.name)
			dir, port, hostKey := realSSHD(t, "ForceCommand exec env -i PATH=/usr/bin:/bin TERM=dumb PS1='% ' "+sh.cmd+"\n")
			key, err := os.ReadFile(filepath.Join(dir, "login"))
			if err != nil {
				t.Fatal(err)
			}
			client := sshClient(t)
			e := newEnv(t, func(m *Manager) { m.Client = client })
			d := systems.Def{N: 101, Name: "x", Host: "127.0.0.1", TCPPort: port, Username: me(t), SSHOff: true}
			if err := errors.Join(e.store.Set(d, "admin"), e.store.PinKey(101, hostKey)); err != nil {
				t.Fatal(err)
			}
			e.useKey(t, 101, "k", string(key))
			c := e.attach(t, 101, "alice")
			waitFor(t, "the client", func() bool { return e.hasAudit("-: system NET-A opened by alice (web)") })
			// typed before the login is through: it reaches the shell, whole
			got := says(t, c, "echo early-$((40+2))\r", "early-42\r\n")
			if i, j := strings.Index(got, "early-42\r\n"), strings.LastIndex(got[:strings.Index(got, "early-42\r\n")], "echo early"); j < 0 || i < j {
				t.Errorf("typed before the login: %q", got)
			}
			var b bytes.Buffer
			if !strings.Contains(got[strings.LastIndex(got, "early-42"):], "% ") { // (busybox asks for the cursor's place after it)
				collect(t, c, &b, "% ")
			}
			got = says(t, c, "echo one-$((1+1))\r", "one-2\r\n% ")
			if n := strings.Count(got, "echo one-$((1+1))"); n != 1 {
				t.Errorf("what is typed is echoed %d times: %q", n, got)
			}
			if got = says(t, c, "stty size; stty speed\r", "38400\r\n% "); !strings.Contains(got, "24 80\r\n") {
				t.Errorf("the terminal's size: %q", got)
			}
			// a program that reads a line: backspace takes back a whole character, and it is echoed
			says(t, c, "printf 'na'; echo 'me:'; read x; echo \"x=<$x>\"\r", "name:\r\n")
			time.Sleep(300 * time.Millisecond) // (typed sooner it is still the shell's, whose line editor has the terminal raw)
			if got = says(t, c, "ab\u00e9\x7fc\r", "x=<abc>\r\n% "); !strings.HasPrefix(got, "ab") {
				t.Errorf("a line that a program reads is not echoed: %q", got)
			}
			// a password's prompt
			says(t, c, "printf 'word'; echo ':'; stty -echo; read p; stty echo; echo \"p=${#p}\"\r", "word:\r\n")
			time.Sleep(300 * time.Millisecond)
			if got = says(t, c, "geheim\r", "p=6\r\n% "); strings.Contains(got, "geheim") {
				t.Errorf("a password is echoed: %q", got)
			}
			says(t, c, "echo abX\x7fc-$((3+4))\r", "\nabc-7\r\n% ")
			// Ctrl-C ends the command, not the session
			start := time.Now()
			says(t, c, "echo wait-$((5+5)); sleep 60\r", "\nwait-10\r\n")
			time.Sleep(300 * time.Millisecond)
			says(t, c, "\x03", "% ")
			if d := time.Since(start); d > 8*time.Second {
				t.Errorf("Ctrl-C took %v", d)
			}
			says(t, c, "echo rc-$?\r", "\nrc-130\r\n% ")
			// the end: nothing of the terminal's own comes after it
			got = says(t, c, "exit\r", "connection closed: the session ended]\r\n")
			if n := strings.Count(got, "exit"); n > 2 { // (bash says it too)
				t.Errorf("the end: %q", got)
			}
		})
	}
}

// Before the client has taken the terminal nothing typed is echoed by it, changed, taken for the
// unit's own (Ctrl-C) or lost.
func TestTypedBeforeTheSession(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "slow.test", "pw")
	c := e.attach(t, 101, "alice")
	waitFor(t, "the client", func() bool { return len(records(t, e.bin, "slow.test")) == 1 })
	for _, s := range []string{"a\x03", "\x04b", "c\r"} {
		if _, err := c.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if e.hasAudit("-: system NET-A connected") {
		t.Error("an echo was taken for the session's beginning")
	}
	if err := os.WriteFile(filepath.Join(e.bin, "go"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	collect(t, c, &got, "got: a\x03\x04bc\r\n")
	if want := "fake slow.test> got: a\x03\x04bc\r\nfake slow.test> "; !strings.HasPrefix(want, got.String()) {
		t.Errorf("seen: %q", got.String())
	}
	if n := len(records(t, e.bin, "slow.test")); n != 1 {
		t.Errorf("%d clients", n)
	}
}

// The terminal a client starts on is an ordinary one, whatever the kernel's defaults.
func TestLoginTerminal(t *testing.T) {
	m, s, err := openPTY()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	defer s.Close()
	c := exec.Command("stty", "-a")
	c.Stdin = s
	out, err := c.Output()
	if err != nil {
		t.Skip(err)
	}
	var missing []string
	have := " " + strings.NewReplacer("\n", " ", ";", " ;").Replace(string(out)) + " "
	for _, w := range []string{"speed 38400 baud", "rows 24", "columns 80", "intr = ^C", "erase = ^?", "kill = ^U", "eof = ^D", "susp = ^Z",
		"icanon", "isig", "echo", "echoe", "icrnl", "opost", "onlcr", "cs8", "iexten", "iutf8", "-parenb", "-istrip", "ixon"} {
		if !strings.Contains(have, " "+w+" ") {
			missing = append(missing, w)
		}
	}
	if missing != nil {
		t.Errorf("not %q: %s", missing, out)
	}
}
