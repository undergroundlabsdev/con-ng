// SPDX-License-Identifier: GPL-2.0-only

package link

import (
	"bufio"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func usersMsg(t *testing.T, line string) (UsersKey, error) {
	t.Helper()
	m, err := ReadMsg(bufio.NewReader(strings.NewReader(line + "\n")))
	if err != nil {
		t.Fatalf("%s ends the link: %v", line, err)
	}
	return ReadUsersKey(m)
}

func TestUsersKey(t *testing.T) {
	_, lines := vectors(t, "messages.txt")
	have := &UsersHave{Generation: 1, Run: anID, Position: 4711, Hash: strings.Repeat("ab", 48)}
	for name, want := range map[string]UsersKey{
		"users-key-on":    {On: true, Key: []byte{0, 0, 0}, Have: have, Users: 200, Bytes: 131072},
		"users-key-first": {On: true, Key: []byte{0, 0, 0}, Users: 200, Bytes: 131072},
		"users-key-off":   {},
	} {
		got, err := usersMsg(t, lines[name])
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
		m := want.Msg()
		if b, _ := json.Marshal(m); string(b) != lines[name] {
			t.Errorf("%s is written %s", name, b)
		}
	}
}

// What cannot be read counts for nothing and leaves the link up; another form above all, whatever
// its members are.
func TestUsersKeyNotUnderstood(t *testing.T) {
	_, lines := vectors(t, "messages.txt")
	on := lines["users-key-on"]
	for _, c := range []struct{ from, to string }{
		{`"form":1,`, ""}, {`"form":1,`, `"form":2,`}, {`"form":1,"key":"AAAA"`, `"form":2,"key":{"a":1},"have":[],"users":"x","bytes":{}`},
	} {
		if _, err := usersMsg(t, strings.Replace(on, c.from, c.to, 1)); !errors.Is(err, ErrUsersForm) {
			t.Errorf("%s: %v", c.to, err)
		}
	}
	for _, c := range []struct{ from, to string }{
		{`"on":true,`, ""}, {`"AAAA"`, `""`}, {`"AAAA"`, `"?"`}, {`"AAAA"`, `7`}, {`"key":"AAAA",`, ""},
		{`"users":200`, `"users":0`}, {`"users":200`, `"users":-1`}, {`"users":200`, `"users":1e99`}, {`"users":200,`, ""},
		{`"bytes":131072`, `"bytes":"9"`}, {`"bytes":131072`, `"bytes":0`}, {`"position":4711`, `"position":-1`},
		{`"position":4711`, `"position":99999999999999999999`}, {`"run":"01`, `"run":"0`}, {`"run":"0123456789ab`, `"run":"0123456789AB`},
		{`"hash":"ab`, `"hash":"`}, {`"have":{`, `"have":[{`},
	} {
		line := strings.Replace(on, c.from, c.to, 1)
		if strings.Contains(c.to, "[{") {
			line = strings.Replace(line, `"},"users"`, `"}],"users"`, 1)
		}
		if k, err := usersMsg(t, line); line == on || err == nil || errors.Is(err, ErrUsersForm) || k.On {
			t.Errorf("%s: %+v %v", c.to, k, err)
		}
	}
}
