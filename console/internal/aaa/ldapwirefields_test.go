// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"strings"
	"testing"
)

// Nothing that does not fit reaches the wire (its lengths have 16 bits), and nothing is cut short.
func TestLDAPQuestionLimits(t *testing.T) {
	c := Config{Mode: "ldap", Servers: []string{"ldap.example.com"}, LDAP: ldapFor(KindAD)}
	long := strings.Repeat
	for _, x := range []struct {
		user, pw string
		good     bool
	}{
		{long("u", 64), long("p", 256), true}, {"bob", "", false}, {"bob", "é", true},
		{long("u", 65), "p", false}, {"bob", long("p", 257), false}, {"", "p", false},
		{"bob", long("p", 65536+5), false}, {long("u", 65536+3), "p", false},
		{"b\x00b", "p", false}, {"bob", "p\x00", false},
	} {
		if b, err := c.ldapLogin(x.user, x.pw, true, false, nil); (err == nil) != x.good || (err != nil) != (b == nil) {
			t.Errorf("user of %d, password of %d bytes: %v", len(x.user), len(x.pw), err)
		}
	}
	if _, err := c.ldapLogin("bob", "", true, true, nil); err != nil {
		t.Errorf("a test without a password: %v", err)
	}
	no := func(string) bool { return false }
	many := make([]string, 1001)
	for i := range many {
		many[i] = "bob"
	}
	for _, x := range []struct {
		names []string
		good  bool
	}{{nil, true}, {many[:1000], true}, {many, false}, {[]string{"bob", ""}, false}, {[]string{long("u", 65)}, false}, {[]string{"a\x00"}, false}} {
		if b, err := c.ldapRound(x.names, no, false, nil); (err == nil) != x.good || (err != nil) != (b == nil) {
			t.Errorf("%d names: %v", len(x.names), err)
		}
	}
	c.LDAP.Base = long("b", 65536)
	if _, err := c.ldapLogin("bob", "p", true, false, nil); err == nil {
		t.Error("a field of 64 KiB was put on the wire")
	}
}
