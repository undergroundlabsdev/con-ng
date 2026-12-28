// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"strings"
	"testing"
)

// con-users password-policy shows and sets the policy, which con-users passwd then follows;
// before one is set, passwd takes what it always took.
func TestPasswordPolicyCommand(t *testing.T) {
	cfg := config{state: stateDir(t, false)}
	run := func(in string, args ...string) (string, error) {
		var msg bytes.Buffer
		err := command(cfg, args, strings.NewReader(in), &msg)
		return msg.String(), err
	}
	if _, err := run("pw\n", "passwd", "alice"); err != nil {
		t.Fatal(err)
	}
	if out, err := run("", "password-policy"); err != nil || out != "password policy: at least 8 characters, 1 of 4 kinds, never expires, no history (none set: the web UI's own rule, and none for con-users)\n" {
		t.Errorf("%q, %v", out, err)
	}
	for _, bad := range [][]string{{"min-length"}, {"min-length", "x"}, {"min-length", "7"}, {"colour", "3"}} {
		if _, err := run("", append([]string{"password-policy"}, bad...)...); err == nil {
			t.Errorf("%v is taken", bad)
		}
	}
	if _, err := run("", "password-policy", "min-length", "10", "history", "2"); err != nil {
		t.Fatal(err)
	}
	if out, _ := run("", "password-policy", "classes", "2"); out != "password policy: at least 10 characters, 2 of 4 kinds, never expires, not one of the last 2\n" {
		t.Errorf("%q", out)
	}
	if _, err := run("pw\n", "passwd", "alice"); err == nil || err.Error() != "the password is too short (at least 10 characters)" {
		t.Errorf("passwd: %v", err)
	}
	if _, err := run("long enough\n", "passwd", "alice"); err != nil {
		t.Error(err)
	}
}
