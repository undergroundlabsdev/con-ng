// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"encoding/hex"
	"testing"
)

func TestFilterTable(t *testing.T) {
	var rows []struct {
		What, Filter, Field, BER, Error string
		Names                           []string
	}
	table(t, "filters.json", &rows)
	if len(rows) < 55 {
		t.Fatalf("%d rows", len(rows))
	}
	for _, r := range rows {
		f, err := ParseFilter(r.Filter)
		if err != nil {
			if err.Error() != r.Error {
				t.Errorf("%s: %v, want %q", r.What, err, r.Error)
			}
			continue
		}
		if r.Error != "" {
			t.Errorf("%s: taken, want %q", r.What, r.Error)
			continue
		}
		if f.Field() != r.Field {
			t.Errorf("%s: field %q", r.What, f.Field())
		}
		if got := hex.EncodeToString(f.BER(r.Names)); got != r.BER {
			t.Errorf("%s:\n got %s\nwant %s", r.What, got, r.BER)
		}
	}
}

func FuzzParseFilter(f *testing.F) {
	f.Add("(&(objectClass=user)(sAMAccountName={user}))")
	f.Add("(&(cn:dn:1.2:=a\\2a)(!(a=*))(uid={user}))")
	f.Fuzz(func(t *testing.T, s string) {
		if p, err := ParseFilter(s); err == nil && len(p.BER([]string{"bob", "ann"})) == 0 {
			t.Error("no bytes")
		}
	})
}
