// SPDX-License-Identifier: GPL-2.0-only

package main

import "testing"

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
