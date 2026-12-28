// SPDX-License-Identifier: GPL-2.0-only

package pushed

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/sysacct"
)

const unitFile = "../../../console-c/tests/fixtures/pushed/unit.json"

// unitCase is what the unit makes of a list in the end, for the C service's tests: the file it keeps,
// the system accounts, and what each level gives.
type unitCase struct {
	Note          string
	Data          string // the list as opened
	Admins        bool   // the unit's switch
	Kept          string // auth.PushedFile
	Own           string // users.json
	Passwd, Group string // the base files
	Shadow        string
	OutPasswd     string
	OutGroup      string
	OutShadow     string
	OutKeys       map[string]string
	Left          []string
	Rights        []unitRight
	AlsoPushed    string
}

type unitRight struct {
	Level          string
	Admins         bool
	Ports, Systems string // the settings
	Role           string
	Port, System   string // what the person gets
	USB            string
}

func TestUnitVectors(t *testing.T) {
	c := unitCase{Note: "Made by go test ./internal/pushed -run Vectors -update.", Admins: true,
		Data: listOf(entry(300, "zoe", `,"hash":"`+testHash+`","keys":["`+testKey+` a comment","`+testKey+`"]`), entry(2, "alice", `,"hash":"`+testHash+`"`),
			`{"id":"`+string(bytes.Repeat([]byte("a7"), 16))+`","n":50000,"name":"root2","level":"admin","keys":["`+testKey+`"]}`,
			entry(5, "base", ""), entry(4, "nobody-yet", ""), entry(6, "mgr", "")),
		Passwd: "root:x:0:0:root:/root:/bin/sh\nbase:x:99:99:base:/:/bin/false\nother:x:10004:99::/:/bin/false\n",
		Group:  "root:x:0:\nwheel:x:10:root\nconsole:x:1001:\n",
		Shadow: "root:*:::::::\nbase:*:::::::\n"}
	own := filepath.Join(t.TempDir(), "users.json")
	c.Own = `{"next_uid":2002,"users":[{"name":"admin","hash":"` + testHash + `","role":"admin","uid":2000},{"name":"alice","hash":"` + testHash + `","role":"user","uid":2001}]}` + "\n"
	if err := os.WriteFile(own, []byte(c.Own), 0o600); err != nil {
		t.Fatal(err)
	}
	users, err := auth.OpenStore(own)
	if err != nil {
		t.Fatal(err)
	}
	l, left, err := Read([]byte(c.Data), Limits{Users: 200, Bytes: 128 << 10})
	if err != nil || len(left) != 0 {
		t.Fatal(err, left)
	}
	p := &auth.Pushed{From: l.Mothership, Admins: c.Admins, Users: l.Users, List: &auth.PushedList{Key: strings.Repeat("0a", 48), Generation: 3, Epoch: 2,
		Run: strings.Repeat("b7", 16), Position: 1 << 60, Hash: l.Hash, Made: "2026-12-25T20:00:00Z", Stored: true}}
	kept := filepath.Join(t.TempDir(), "kept.json")
	if err := auth.WritePushed(kept, p); err != nil {
		t.Fatal(err)
	}
	read := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	c.Kept = read(kept)
	base, out := t.TempDir(), filepath.Join(t.TempDir(), "accounts")
	for name, text := range map[string]string{"passwd": c.Passwd, "group": c.Group, "shadow": c.Shadow} {
		if err := os.WriteFile(filepath.Join(base, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	back, err := auth.ReadPushed(kept)
	if err != nil {
		t.Fatal(err)
	}
	o := sysacct.Options{SSHPasswords: true, Pushed: back.Accounts(users.AccountUsers()), LeftOutPushed: func(n, why string) { c.Left = append(c.Left, n+": "+why) }}
	if err := sysacct.Write(base, out, "console", users.AccountUsers(), o); err != nil {
		t.Fatal(err)
	}
	c.OutPasswd, c.OutGroup, c.OutShadow = read(filepath.Join(out, "passwd")), read(filepath.Join(out, "group")), read(filepath.Join(out, "shadow"))
	c.OutKeys = map[string]string{}
	e, _ := os.ReadDir(filepath.Join(out, "keys"))
	for _, f := range e {
		c.OutKeys[f.Name()] = read(filepath.Join(out, "keys", f.Name()))
	}
	c.AlsoPushed = auth.AlsoPushedText("m", "alice")
	for _, level := range []string{Viewer, Operator, Manager, Admin} {
		for _, admins := range []bool{false, true} {
			for _, ports := range []auth.Level{auth.None, auth.Watch, auth.Use, auth.Manage} {
				for _, systems := range []auth.Level{auth.None, auth.Watch, auth.Use, auth.Manage} {
					users.SetPushed(&auth.Pushed{Admins: admins, Users: []auth.PushedUser{{ID: "x", Number: 1, Name: "who", Level: level}},
						Most: func() (auth.Level, auth.Level) { return ports, systems }})
					u, _ := users.Lookup("who")
					c.Rights = append(c.Rights, unitRight{level, admins, ports.String(), systems.String(), u.Role, u.Access(1).String(), u.Access(101).String(), u.Access(201).String()})
				}
			}
		}
	}
	b, err := json.MarshalIndent(c, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if *update {
		if err := os.WriteFile(unitFile, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if was, err := os.ReadFile(unitFile); err != nil || !bytes.Equal(was, b) {
		t.Errorf("%s is not what this makes: go test ./internal/pushed -run Vectors -update (%v)", unitFile, err)
	}
}
