// SPDX-License-Identifier: GPL-2.0-only

package srckey

import "testing"

func TestSrcKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7:4000":            "192.0.2.7",
		"[::ffff:192.0.2.7]:1":      "192.0.2.7",
		"[2001:db8:1:2:aa::1]:7022": "2001:db8:1:2::/64",
		"junk":                      "junk",
		// a bare address, as the web UI gives it
		"192.0.2.7":          "192.0.2.7",
		"::ffff:192.0.2.7":   "192.0.2.7",
		"2001:db8:1:2:aa::1": "2001:db8:1:2::/64",
		"":                   "",
		"host.example":       "host.example",
		// Link-local: every link has the same /64, and each is a source of its own.
		"fe80::1%eth0":            "fe80::/64%eth0",
		"fe80::a:b:c:d%eth0":      "fe80::/64%eth0",
		"[fe80::1%eth1]:443":      "fe80::/64%eth1",
		"fe80::1":                 "fe80::/64",
		"2001:db8:1:2:aa::1%eth0": "2001:db8:1:2::/64",
		"::ffff:192.0.2.7%eth0":   "192.0.2.7",
	} {
		if got := Of(in); got != want {
			t.Errorf("Of(%q) = %q, want %q", in, got, want)
		}
	}
}
