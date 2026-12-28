// SPDX-License-Identifier: GPL-2.0-only

package pushed

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

const (
	testKey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	listFile = "../../../console-c/tests/fixtures/pushed/lists.json"
)

var testHash = "$6$rounds=2500$abcdefghijklmnop$" + strings.Repeat("x", 86)

// listCase is a list as it was opened and what the unit makes of it; both makes read these.
type listCase struct {
	Name         string
	Data         string
	Users, Bytes int
	Error        string   `json:",omitempty"`
	From, Made   string   // as they are shown
	Used         []User   `json:",omitempty"`
	Left         []string `json:",omitempty"`
}

func entry(n int, name, more string) string {
	return fmt.Sprintf(`{"id":"%032x","n":%d,"name":"%s","level":"operator"%s}`, n, n, name, more)
}

func listOf(entries ...string) string {
	return `{"mothership":"m","made":"2026-12-25T20:00:00Z","hash":"` + strings.Repeat("ab", 48) + `","users":[` + strings.Join(entries, ",") + `]}`
}

// Mothership's name and the time are only shown; what is no such thing is not (JSON's escapes).
var (
	longName = strings.Repeat("\u00e4", 64)
	notNames = []string{"", longName + "x", `a\nb`, `a\u0000b`, `a\u007fb`, `a\u009bb`}
	notTimes = []string{"", "<b>today</b>", "2026-12-25T20:00:00+01:00", "2026-12-25T20:00:00Z "}
)

func listInputs() []listCase {
	ok := entry(9, "zoe", "")
	var many []string
	for i := 1; i <= 3; i++ {
		many = append(many, entry(i, fmt.Sprintf("u%d", i), ""))
	}
	in := []listCase{
		{Name: "nobody", Data: listOf()},
		{Name: "one with all", Data: listOf(entry(1, "alice", `,"hash":"`+testHash+`","keys":["`+testKey+` alice@example"]`))},
		{Name: "neither hash nor key", Data: listOf(ok)},
		{Name: "each level", Data: listOf(
			strings.Replace(entry(1, "a", ""), "operator", "viewer", 1), entry(2, "b", ""),
			strings.Replace(entry(3, "c", ""), "operator", "manager", 1), strings.Replace(entry(4, "d", ""), "operator", "admin", 1))},
		{Name: "an unknown level", Data: listOf(strings.Replace(entry(1, "a", ""), "operator", "owner", 1), ok)},
		{Name: "an unknown field", Data: listOf(entry(1, "a", `,"only_ports":[1]`), ok)},
		{Name: "a field of another kind", Data: listOf(strings.Replace(entry(1, "a", ""), `"n":1`, `"n":"1"`, 1), ok)},
		{Name: "an entry that is no object", Data: listOf("7", ok)},
		{Name: "names", Data: listOf(entry(1, "Alice", ""), entry(2, "root", ""), entry(3, "operator", ""), entry(4, "a:b", ""), entry(5, "", ""), entry(6, `a\nb`, ""), entry(7, "con-neigh", ""), ok)},
		{Name: "ids", Data: listOf(`{"id":"","n":1,"name":"a","level":"viewer"}`, `{"id":"ABCDEF00000000000000000000000000","n":2,"name":"b","level":"viewer"}`, ok)},
		{Name: "numbers", Data: listOf(entry(0, "a", ""), entry(50001, "b", ""), entry(50000, "c", ""), strings.Replace(entry(5, "d", ""), `"n":5`, `"n":-5`, 1), ok)},
		{Name: "twice", Data: listOf(ok, strings.Replace(entry(9, "b", ""), `"n":9`, `"n":10`, 1), strings.Replace(entry(11, "c", ""), `"n":11`, `"n":9`, 1), entry(12, "zoe", ""), entry(13, "last", ""))},
		{Name: "one left out does not take a name", Data: listOf(strings.Replace(entry(1, "a", ""), "operator", "owner", 1), entry(1, "a", ""))},
		{Name: "a bad key alone is left out", Data: listOf(entry(1, "a", `,"keys":["ssh-rsa AAAA","command=\"x\" `+testKey+`","`+testKey+`"]`))},
		{Name: "a long key", Data: listOf(entry(1, "a", `,"keys":["`+testKey+" "+strings.Repeat("c", 1024)+`"]`))},
		{Name: "nine keys", Data: listOf(entry(1, "a", `,"keys":["`+strings.Repeat(testKey+`","`, 8)+testKey+`"]`), ok)},
		{Name: "a hash of another form", Data: listOf(entry(1, "a", `,"hash":"$argon2id$v=19$x$y","keys":["`+testKey+`"]`), ok)},
		{Name: "a hash of another kind", Data: listOf(entry(1, "a", `,"hash":{"argon2id":"x"}`), ok)},
		{Name: "too many users", Data: listOf(many...), Users: 2},
		{Name: "as many as go", Data: listOf(many...), Users: 3},
		{Name: "as long as goes", Data: listOf(ok), Bytes: len(listOf(ok))},
		{Name: "one byte too long", Data: listOf(ok), Bytes: len(listOf(ok)) - 1},
		{Name: "an unknown field of the list", Data: strings.Replace(listOf(ok), `"made"`, `"until":1,"made"`, 1)},
		{Name: "a field of the list of another kind", Data: strings.Replace(listOf(ok), `"made":"`, `"made":1,"x":"`, 1)},
		{Name: "no users at all", Data: `{"mothership":"m","made":"","hash":"` + strings.Repeat("ab", 48) + `"}`},
		{Name: "no content hash", Data: `{"mothership":"m","made":"","hash":"","users":[]}`},
		{Name: "not JSON", Data: "{"}, {Name: "nothing", Data: ""}, {Name: "something after it", Data: listOf() + "{}"},
	}
	for _, n := range notNames {
		in = append(in, listCase{Name: "from " + n, Data: strings.Replace(listOf(ok), `"m"`, `"`+n+`"`, 1)})
	}
	in = append(in, listCase{Name: "from 64", Data: strings.Replace(listOf(ok), `"m"`, `"`+longName+`"`, 1)})
	for _, m := range notTimes {
		in = append(in, listCase{Name: "made " + m, Data: strings.Replace(listOf(ok), "2026-12-25T20:00:00Z", m, 1)})
	}
	hash := func(h string) string { return entry(1, "a", `,"hash":"`+h+`"`) }
	for _, h := range []string{"", "*", "!", "$6$salt$" + strings.Repeat("x", 86), strings.Replace(testHash, "2500", "999999999", 1),
		strings.Replace(testHash, "2500", "10001", 1), strings.Replace(testHash, "2500", "999", 1), strings.Replace(testHash, "2500", "02500", 1),
		strings.Replace(testHash, "$6$", "$5$", 1), testHash + "x", testHash[:len(testHash)-1], strings.Replace(testHash, "xx", "x:", 1), testHash + `\n`,
		strings.Replace(testHash, "abcdefghijklmnop", "", 1), strings.Replace(testHash, "ijklmnop", "ijklmnopq", 1)} {
		in = append(in, listCase{Name: "hash " + h, Data: listOf(hash(h), ok)})
	}
	for _, h := range []string{strings.Replace(testHash, "2500", "1000", 1), strings.Replace(testHash, "2500", "10000", 1)} {
		in = append(in, listCase{Name: "hash that goes " + h, Data: listOf(hash(h), ok)})
	}
	return in
}

func (c listCase) read() listCase {
	most := Limits{Users: c.Users, Bytes: c.Bytes}
	if most.Users == 0 {
		most.Users = 200
	}
	if most.Bytes == 0 {
		most.Bytes = 128 << 10
	}
	c.Error, c.From, c.Made, c.Used, c.Left = "", "", "", nil, nil
	l, left, err := Read([]byte(c.Data), most)
	if err != nil {
		c.Error = err.Error()
		return c
	}
	c.From, c.Made = l.Mothership, l.Made
	if len(l.Users) > 0 {
		c.Used = l.Users
	}
	for _, x := range left {
		c.Left = append(c.Left, x.String())
	}
	return c
}

func TestLists(t *testing.T) {
	in := listInputs()
	if *update {
		var out []listCase
		for _, c := range in {
			out = append(out, c.read())
		}
		b, _ := json.MarshalIndent(out, "", " ")
		if err := os.WriteFile(listFile, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(listFile)
	if err != nil {
		t.Fatal(err)
	}
	var want []listCase
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) != len(in) {
		t.Fatalf("%d cases in the file, %d here", len(want), len(in))
	}
	for i, c := range in {
		if got := c.read(); !reflect.DeepEqual(got, want[i]) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.Name, got, want[i])
		}
	}
	// what the file must say, so that a new one is not taken unseen
	by := map[string]listCase{}
	for _, c := range want {
		by[c.Name] = c
		if strings.HasPrefix(c.Name, "hash ") {
			goes := strings.HasPrefix(c.Name, "hash that goes")
			if c.Error != "" || len(c.Used) != 2 || (len(c.Left) == 0) != goes || (c.Used[0].Hash != "") != goes {
				t.Errorf("%s: %+v", c.Name, c)
			}
		}
	}
	names := func(name string) string {
		var s []string
		for _, u := range by[name].Used {
			s = append(s, u.Name)
		}
		return strings.Join(s, " ")
	}
	for name, used := range map[string]string{"nobody": "", "one with all": "alice", "neither hash nor key": "zoe", "each level": "a b c d", "an unknown level": "zoe",
		"an unknown field": "zoe", "a field of another kind": "zoe", "an entry that is no object": "zoe", "names": "zoe", "ids": "zoe", "numbers": "c zoe", "twice": "zoe last",
		"one left out does not take a name": "a", "a bad key alone is left out": "a", "a long key": "a", "nine keys": "zoe", "as many as go": "u1 u2 u3", "as long as goes": "zoe",
		"an unknown field of the list": "zoe", "a hash of another kind": "zoe", "a hash of another form": "a zoe"} {
		if got := names(name); got != used || by[name].Error != "" {
			t.Errorf("%s: used %q, %s", name, got, by[name].Error)
		}
	}
	for _, name := range []string{"too many users", "one byte too long", "a field of the list of another kind", "no users at all", "no content hash", "not JSON", "nothing", "something after it"} {
		if by[name].Error == "" {
			t.Errorf("%s: taken", name)
		}
	}
	if k := by["one with all"].Used[0].Keys; len(k) != 1 || k[0] != testKey {
		t.Errorf("the key with its comment: %q", k)
	}
	if u := by["a hash of another form"]; len(u.Used) != 2 || len(u.Used[0].Keys) != 1 || u.Used[0].Hash != "" || len(u.Left) != 1 {
		t.Errorf("a hash of another form: %+v", u)
	}
	for _, n := range notNames {
		if c := by["from "+n]; c.From != "mothership" {
			t.Errorf("from %q: %q", n, c.From)
		}
	}
	if c := by["from 64"]; c.From != longName {
		t.Errorf("a name of 64 characters: %q", c.From)
	}
	for _, m := range notTimes {
		if c := by["made "+m]; c.Made != "" || c.Error != "" {
			t.Errorf("made %q: %+v", m, c)
		}
	}
	if u := by["a bad key alone is left out"]; len(u.Left) != 2 || len(u.Used[0].Keys) != 1 {
		t.Errorf("%+v", u)
	}
}

// The content hash is of all but the time; Encode's list reads back as it was.
func TestContentHash(t *testing.T) {
	l := List{Mothership: "m <&>", Made: "2026-12-25T20:00:00Z", Users: []User{{ID: fmt.Sprintf("%032x", 1), Number: 1, Name: "a", Level: Viewer}}}
	b, err := l.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, left, err := Read(b, Limits{Users: 1, Bytes: len(b)})
	if err != nil || len(left) != 0 || got.Mothership != l.Mothership || !reflect.DeepEqual(got.Users, l.Users) {
		t.Fatalf("%+v, %v, %v", got, left, err)
	}
	later := l
	later.Made = "2027-01-01T00:00:00Z"
	if a, _ := later.ContentHash(); a != got.Hash {
		t.Error("the time changes the hash")
	}
	l.Users[0].Level = Operator
	if a, _ := l.ContentHash(); a == got.Hash {
		t.Error("a level does not change the hash")
	}
	if b, err := (List{}).Encode(); err != nil || !strings.Contains(string(b), `"users":[]`) {
		t.Errorf("%s, %v", b, err)
	}
}
