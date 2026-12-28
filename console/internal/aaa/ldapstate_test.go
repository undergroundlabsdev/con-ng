// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAccountStateTable(t *testing.T) {
	var rows []struct {
		What, Kind, Word string
		Now              int64
		Fields           map[string][]string
		Texts            []string
		ADLocked         bool `json:"ad_locked"`
	}
	table(t, "state.json", &rows)
	if len(rows) < 65 {
		t.Fatalf("%d rows", len(rows))
	}
	for _, r := range rows {
		e := Entry{}
		for f, vals := range r.Fields {
			for _, v := range vals {
				e.Add(f, []byte(v))
			}
		}
		word, texts := accountState(r.Kind, e, time.Unix(r.Now, 0), r.ADLocked)
		if word != r.Word || !slices.Equal(texts, r.Texts) {
			t.Errorf("%s:\n got %q %q\nwant %q %q", r.What, word, texts, r.Word, r.Texts)
		}
	}
}

// As built, a lock after wrong passwords is neither looked at nor asked for (point (c) of the
// design): with the row switched on its field is asked for too.
func TestStateFields(t *testing.T) {
	const lock = "msDS-User-Account-Control-Computed"
	if slices.Contains(StateFields(KindAD), lock) || adLocked {
		t.Error("the lock after wrong passwords is asked for")
	}
	if !slices.Contains(stateFields(KindAD, true), lock) {
		t.Error("switched on, its field is not asked for")
	}
	for _, k := range []string{KindAD, KindIPA, KindOpenLDAP} {
		var rows []struct {
			Kind     string
			Fields   map[string][]string
			ADLocked bool `json:"ad_locked"`
		}
		table(t, "state.json", &rows)
		for _, r := range rows {
			for f := range r.Fields {
				if r.Kind == k && !slices.ContainsFunc(stateFields(k, true), func(s string) bool { return strings.EqualFold(s, f) }) {
					t.Errorf("%s: %s is looked at and not asked for", k, f)
				}
			}
		}
	}
}

func TestWhoseEntryTable(t *testing.T) {
	var rows []struct {
		Name   string
		Values []string
		Is     bool
	}
	table(t, "names.json", &rows)
	for _, r := range rows {
		var v [][]byte
		for _, s := range r.Values {
			v = append(v, []byte(s))
		}
		if holdsName(v, r.Name) != r.Is {
			t.Errorf("%q in %q: %v", r.Name, r.Values, !r.Is)
		}
	}
}

// value is a text, or {"hex": "..."}.
type value []byte

func (v *value) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*v = []byte(s)
		return nil
	}
	var h struct{ Hex string }
	if err := json.Unmarshal(b, &h); err != nil {
		return err
	}
	d, err := hex.DecodeString(h.Hex)
	*v = d
	return err
}

func TestDirectoryKeysTable(t *testing.T) {
	var rows []struct {
		What          string
		Values        []value
		Keys, Refused []string
	}
	table(t, "keys.json", &rows)
	if len(rows) < 30 {
		t.Fatalf("%d rows", len(rows))
	}
	for _, r := range rows {
		var vals [][]byte
		for _, v := range r.Values {
			vals = append(vals, v)
		}
		keys, refused := DirectoryKeys(vals)
		if !slices.Equal(keys, r.Keys) || !slices.Equal(refused, r.Refused) {
			t.Errorf("%s:\n got %q %q\nwant %q %q", r.What, keys, refused, r.Keys, r.Refused)
		}
	}
}
