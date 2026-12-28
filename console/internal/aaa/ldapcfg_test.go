// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// table reads one of the tables that the C code's tests read too.
func table(t *testing.T, name string, v any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata/ldap", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// ldapFor is a whole setting of a kind.
func ldapFor(kind string) *LDAPConfig {
	c := LDAPPreset(kind)
	c.Account, c.Password = "cn=reader,dc=example,dc=com", "secret"
	c.Base = "dc=example,dc=com"
	return &c
}

// forCA is c with its password entered for this CA.
func forCA(c Config, ca []byte) Config {
	if c.LDAP == nil {
		return c
	}
	l := *c.LDAP
	l.CA, c.LDAP = CASum(ca), &l
	return c
}

func TestLDAPConfigTable(t *testing.T) {
	var rows []struct {
		What, Kind, Error string
		Set               json.RawMessage
		Long              map[string]int
		OK                bool
	}
	table(t, "config.json", &rows)
	if len(rows) < 25 {
		t.Fatalf("%d rows", len(rows))
	}
	for _, r := range rows {
		c := ldapFor(r.Kind)
		if r.Set != nil {
			if err := json.Unmarshal(r.Set, c); err != nil {
				t.Fatalf("%s: %v", r.What, err)
			}
		}
		for f, n := range r.Long {
			m, _ := json.Marshal(map[string]string{f: strings.Repeat("a", n)})
			if err := json.Unmarshal(m, c); err != nil {
				t.Fatal(err)
			}
		}
		err := c.Validate()
		if r.OK != (err == nil) || err != nil && err.Error() != r.Error {
			t.Errorf("%s: %v, want ok %v %q", r.What, err, r.OK, r.Error)
		}
	}
}
