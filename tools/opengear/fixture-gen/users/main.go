// Fixture generator for console-c's user store tests: console-c/tests/fixtures/users and
// console-c/src/goprint.h are its output (see README.md beside it). Copy it to
// console/cmd/zzfixtures/ (internal packages), then from console/:
//
//	GOARCH=386 go run ./cmd/zzfixtures ../console-c/tests/fixtures/users && mv ../console-c/tests/fixtures/users/goprint.h ../console-c/src/
//	rm -r cmd/zzfixtures
//
// (386: Go's int is 32 bits there, as on the SLC's ARM).
package main

import (
	"con-ng/console/internal/auth"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func edKey(seed byte) string {
	blob := []byte{0, 0, 0, 11}
	blob = append(blob, "ssh-ed25519"...)
	blob = append(blob, 0, 0, 0, 32)
	for i := 0; i < 32; i++ {
		blob = append(blob, seed+byte(i))
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
}

var loadCases = []string{
	// syntax
	"", "   ", "{", `{"users": 5}`, `[]`, `null`, `5`, `{x`, `{"a" 1}`, `{"a":1 x`, `[1 x`, `"\x"`, `"\u12g"`, "\"a\x01\"",
	`-x`, `1.x`, `1ex`, `tx`, `fax`, `nux`, `1 2`, "\xff", `{"a":}`, `[,]`, `{"a":1,}`, `[1,]`, `{,}`, `"abc`, `{"a"`,
	`tru`, `nul`, `01`, `1.`, `-`, `1e`, `1e+`, `"\ud800"`, "\"\xff\"", `{"a":1}}`, `]`, `}`, `{1:2}`, `{"a":1 "b":2}`,
	`[1 2]`, `"\u"`, `'`, `"\""`, `{"x":'}`, `{"x":"}`, "\x80", "\xc3\xa9", "\t\n\r {\"a\":1}\n", `[}`, `{"a":]`,
	`{"a":1]`, `[1}`, "\ufeff{}", `"\é"`, `"\u12"`, `"\u12`, "\x01", " \x7f", `"\ " `, "\"\\\t\"", "{\"a\":\"b\" x",
	`"\uD800"`, `"\u00e9\ud800"`, `"\`, `"\u`, `"\ud800\`, "\"\x01\"", "{\"a\"\x00", "[1,\x80]", "[\"\xe2\x80\"]",
	"[\xe2\x80]", "[\xe2\x82\xac]", "[\u2028]", "[\u00a0]", "[`]", "\"\\`\"", "\"\\\xe2\x82\xac\"", "[1.5e+3, -0.0e-1, 0E5]",
	`{"a":[{"b":{}},[],[[]],"x",true,false,null,-1]}`, "\"\xe2\x82\"", "\"\xe2\x82", "\"\xf0\x9f\x98\x80\"",
	`[-]`, `[-01]`, `[1.]`, `[1e]`, `[.5]`, `[+1]`, `[truex]`, `[nulL]`, `[True]`, `{"a":1,"b"}`, `{"a"::1}`,
	// types
	`{"users":[5]}`, `{"users":[{"name":5}]}`, `{"users":[{"name":"a","uid":5.5}]}`, `{"users":[{"name":"a","uid":1e3}]}`,
	`{"users":[{"name":"a","ports":[1,"x"]}]}`, `{"users":[{"name":"a","keys":"x"}]}`, `{"users":[{"name":"a","must_change":1}]}`,
	`{"next_uid":"x"}`, `{"no_ssh_passwords":5}`, `{"users":{}}`, `{"USERS":5}`, `{"users":[{"NAME":5}]}`,
	`{"users":[{},{"ports":[1,{}]}]}`, `{"Users":[{"Ports":[1,"x"]}]}`, `{"users":[{"name":"a","hash":"h","role":"user","ports":5}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","ports":{}}]}`, `{"users":[{"name":"a","hash":"h","role":"user","keys":[1]}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","uid":true}]}`, `{"users":[{"name":"a","hash":"h","role":"user","uid":"5"}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","must_change":"true"}]}`, `{"users":"x","next_uid":"y"}`, `{"next_uid":1.0}`,
	`{"users":[[]]}`, `{"users":[{"name":[]}]}`, `{"users":[{"name":{}}]}`, `{"users":[{"name":true}]}`,
	`{"users":[{"name":"x","hash":"h","role":"user","uid":2147483648}]}`, `{"users":[{"name":"x","hash":"h","role":"user","uid":-2147483649}]}`,
	`{"users":[{"name":"x","hash":"h","role":"user","uid":99999999999999999999}]}`, `{"users":[{"name":"a","hash":"h","role":"user","ports":[1,true]}]}`,
	`{"users":[{"name":"x","hash":"h","role":"user","ports":[1,2,3,"a"],"uid":"b"}]}`, `{"users":[{"name":"a","hash":"h","role":"user","watch":"x"}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","manage":[1.0]}]}`, `{"users":[{"name":"a","hash":5,"role":"user"}]}`,
	`{"users":[{"name":"a","hash":"h","role":null,"keys":[null,"k"]}]}`, `{"users":[{"name":"a","hash":"h","role":"user","must_change":null}]}`,
	`{"no_ssh_passwords":"yes"}`, `{"next_uid":true}`, `{"users":[{"name":"x","hash":"h","role":"user"}],"next_uid":[]}`,
	// validation
	`{"users":[{"name":"a\u00e9","hash":"h","role":"admin"}]}`, `{"users":[{"name":"a","hash":"h","role":"admin"},{"name":"a","hash":"h","role":"user"}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","uid":5}]}`, `{"users":[{"name":"a","hash":"h","role":"user","uid":2000},{"name":"b","hash":"h","role":"user","uid":2000}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","ports":[0]}]}`, `{"users":[{"name":"a","hash":"h","role":"user","watch":[3,3]}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","uid":-1}]}`, `{"users":[{"name":"a","hash":"h","role":"user","ports":[1.5]}]}`,
	`{"users":[null]}`, `{"users":[{"name":null,"hash":"h","role":"user"}]}`, `{"users":[{"name":"a","hash":"h","role":"user","ports":[null]}]}`,
	"{\"users\":[{\"name\":\"a\xff\",\"hash\":\"h\",\"role\":\"user\"}]}", `{"users":[{"name":"a\u0000","hash":"h","role":"user"}]}`,
	`{"users":[{"name":"Bad Name","hash":"x","role":"admin"}]}`, `{"users":[{"name":"a","hash":"$6$x$y","role":"king"}]}`,
	`{"users":[{"name":"a","hash":"","role":"user"}]}`, `{"users":[{"name":"a","role":"user"}]}`, `{"users":[{"name":"a","hash":"h"}]}`,
	`{"users":[{"name":"a\ud800b","hash":"h","role":"user"}]}`, `{"users":[{"name":"a\ud83d\ude00","hash":"h","role":"user"}]}`,
	`{"users":[{"name":"x\u0001","hash":"h","role":"user"}]}`, `{"users":[{"name":"x\u00ad","hash":"h","role":"user"}]}`,
	`{"users":[{"name":"x\u00a0","hash":"h","role":"user"}]}`, `{"users":[{"name":"x\u2028","hash":"h","role":"user"}]}`,
	`{"users":[{"name":"x\ud800\u0041","hash":"h","role":"user"}]}`, `{"users":[{"name":"x\ue000","hash":"h","role":"user"}]}`,
	`{"users":[{"name":"x\u0378","hash":"h","role":"user"}]}`, `{"users":[{"name":"x\ud83d\ude00\u1680\u3000","hash":"h","role":"user"}]}`,
	`{"users":[{"name":"x\u007f\u0085","hash":"h","role":"user"}]}`, `{"users":[{"name":"\\","hash":"h","role":"user"}]}`,
	`{"users":[{"name":"\"","hash":"h","role":"user"}]}`, `{"users":[{"name":"\u0007\b\f\n\r\t\u000b'","hash":"h","role":"user"}]}`,
	`{"users":[{"name":"\udbff\udfff\ud800\udc00","hash":"h","role":"user"}]}`, `{"users":[{"name":"x\uffff\ufffe\ufffd","hash":"h","role":"user"}]}`,
	`{"users":[{"name":"x","hash":"h","role":"user","manage":[49]}]}`, `{"users":[{"name":"x","hash":"h","role":"user","ports":[1,2,1]}]}`,
	`{"users":[{"name":"x","hash":"h","role":"user","uid":2001},{"name":"y","hash":"h","role":"user","uid":3000},{"name":"z","hash":"h","role":"user","uid":2001}]}`,
	`{"users":[{"name":"abcdefghijklmnopqrstuvwxyz0123456","hash":"h","role":"user"}]}`, `{"users":[{"name":"-a","hash":"h","role":"user"}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","systems":5}]}`, `{"users":[{"name":"a","hash":"h","role":"user","systems":{"101":5}}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","systems":{"101":["x"]}}]}`, `{"users":[{"name":"a","hash":"h","role":"user","systems":["101"]}]}`,
	`{"users":[{"name":"x","hash":"h","role":"Admin"}]}`, `{"users":[{"name":"x","hash":"h","role":"user","uid":1999}]}`,
	// the password policy
	`{"policy":5}`, `{"policy":[]}`, `{"policy":{"min_length":"8"}}`, `{"policy":{"classes":1.5}}`, `{"policy":{"max_age_days":2147483648}}`,
	`{"policy":{"history":true}}`, `{"policy":{"expiry_since":"x"}}`, `{"policy":{"expiry_since":9223372036854775808}}`,
	`{"users":[{"name":"a","hash":"h","role":"user","password_set":"x"}]}`, `{"users":[{"name":"a","hash":"h","role":"user","password_set":1.5}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","old_hashes":"x"}]}`, `{"users":[{"name":"a","hash":"h","role":"user","old_hashes":["x",5]}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","password_seen_ahead":[]}]}`,
	`{"policy":null}`, `{"policy":{}}`, `{"policy":{"min_length":12},"policy":null}`, `{"policy":{"min_length":12},"policy":{"classes":2}}`,
	`{"policy":{"min_length":1000,"classes":0,"max_age_days":-1,"history":99,"expiry_since":0}}`,
	`{"policy":{"Min_Length":12,"classes":3,"max_age_days":90,"history":5,"expiry_since":1798000000,"more":{}},"no_ssh_passwords":true}`,
	`{"users":[{"name":"a","hash":"h","role":"user","systems":{"101":"use"},"password_set":4000000000,"old_hashes":["g","<f>"],"password_seen_ahead":-3}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","password_set":0,"old_hashes":[],"password_seen_ahead":null}]}`,
	// accepted
	`{}`, `{"users":null}`, `{"users":[]}`, `{"users":[],"no_ssh_passwords":true}`, `{"users":[],"no_ssh_passwords":false,"next_uid":2500}`,
	`{"users":[{"name":"zed","hash":"h","role":"admin"},{"name":"amy","hash":"h","role":"user"}]}`,
	`{"users":[{"name":"x","hash":"h","role":"admin","uid":2001},{"name":"y","hash":"h","role":"user"}],"next_uid":2000}`,
	`{"users":[],"users":[{"name":"a","hash":"h","role":"user"}]}`, `{"users":[{"name":"a","hash":"h","role":"user"}],"users":null}`,
	`{"users":[{"name":"a","hash":"h","role":"user","name":"b"}]}`, `{"users":[{"NAME":"a","Hash":"h","ROLE":"user","Ports":[2],"WATCH":[3],"Manage":[4],"UID":2100,"Must_Change":true,"KEYS":["k"]}],"Next_UID":3000,"NO_SSH_PASSWORDS":true}`,
	`{"users":[{"name":"a","hash":"h","role":"user","uid":-0}]}`, `{"users":[{"name":"a","hash":"h","role":"user","uid":0}]}`,
	`{"next_uid":-5}`, `{"users":[{"name":"x","hash":"h","role":"user","uid":2000,"keys":[]}],"next_uid":0}`,
	`{"users":[{"name":"a","hash":"h","role":"user","ports":[1,2],"ports":[3]}]}`, `{"users":[{"name":"a","hash":"h","role":"user","keys":null,"watch":null,"manage":[]}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","ports":[]}],"unknown":{"deep":[1,{"x":null}]},"more":"x"}`,
	`{"users":[{"name":"a","hash":"h","role":"user","ports":[1,2,3,48],"watch":[4,5],"manage":[6]}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","ports":[],"systems":{"116":"watch","101":"use"}},{"name":"b","hash":"h","role":"admin","systems":{}}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","Systems":{"117":"owner","101":null,"102":"use","102":"manage","x":"<&>\u0000"},"systems":{"103":"use"}}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","systems":{"101":"use"},"systems":null}]}`,
	`{"users":[{"name":"x","hash":"h","role":"user","uid":2147483647}]}`, `{"users":[{"name":"x","hash":"h","role":"user","uid":2147483647},{"name":"y","hash":"h","role":"user"}]}`,
	`{"users":[{"name":"x","hash":"h","role":"user"}],"next_uid":2147483647}`,
	`{"users":[{"name":"a","hash":"h <&> \u2028\u2029 \u0000 \u0001\b\f\t\n\r \" \\ / \u00e9 \ud800 \u007f","role":"user","keys":["x <a>&b \u2028\u2029 \u0001\b\f\t\n\r \" \\ / \u00e9 \ud800 \u007f \ud83d\ude00"]}]}`,
	"{\"users\":[{\"name\":\"a\",\"hash\":\"h\",\"role\":\"user\",\"keys\":[\"raw \xff\xc3( \xe2\x82 bytes\"]}]}",
	`{"users":[{"name":"root","hash":"h","role":"admin"}]}`, `{"users":[{"name":"root","hash":"h","role":"admin","uid":0},{"name":"a","hash":"h","role":"user"}]}`,
	`{"users":[{"name":"root","hash":"h","role":"admin","uid":2000}]}`, `{"users":[{"name":"_a-1","hash":"*","role":"user"}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","must_change":false,"no_ssh_passwords":true}],"no_ssh_passwords":true,"no_ssh_passwords":false}`,
	`{"users":[{"name":"a","hash":"h","role":"user","uid":2100}],"users":[{"name":"b"}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","ports":[1,2]},{"name":"c","hash":"h","role":"user"}],"users":[{"name":"b","ports":[3]}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","keys":["k1","k2"],"keys":["k3"]}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","ports":[5,6],"ports":[null]}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","ports":[5,6],"ports":[]}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user"}],"users":[null]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","uid":2200,"must_change":true}],"users":[{"name":"b","uid":null,"must_change":null}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","name":null}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","keys":["x"],"keys":null}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","\u212Aeys":["k"],"u\u017Fers":5}]}`,
	`{"u\u017Fers":[{"name":"a","hash":"h","role":"user","\u212Aeys":["k"]}]}`,
	`{"users":[{"name":"a","hash":"h","role":"user","must-change":true,"mustchange":true}],"nextuid":3000}`,
	`{"users":[{"name":"a","hash":"h","role":"user","must_change":true,"must_change":false}]}`,
	strings.Repeat("[", 10000) + strings.Repeat("]", 10000), strings.Repeat("[", 10001) + strings.Repeat("]", 10001),
	strings.Repeat(`{"a":`, 10000) + "1" + strings.Repeat("}", 10000), strings.Repeat(`{"a":`, 10001) + "1" + strings.Repeat("}", 10001),
	`{"users":[` + strings.Repeat("[", 9998) + strings.Repeat("]", 9998) + `]}`,
}

func q(s string) string { return strconv.QuoteToASCII(s) }

func main() {
	out := os.Args[1]
	tmp, _ := os.MkdirTemp("", "fixtures")
	defer os.RemoveAll(tmp)

	// load.txt
	var b strings.Builder
	b.WriteString("# console-c user store: what the Go service (console/internal/auth, GOARCH=386: a 32-bit int\n")
	b.WriteString("# as on the SLC) makes of each users.json. Generated; one case per paragraph:\n")
	b.WriteString("#   in  the file (Go-quoted)\n#   err the error (PATH for the file's path), or ok\n#   out what it saves back, when ok (Go-quoted)\n\n")
	for _, c := range loadCases {
		p := filepath.Join(tmp, "users.json")
		must(os.WriteFile(p, []byte(c), 0o600))
		s, err := auth.OpenStore(p)
		fmt.Fprintf(&b, "in %s\n", q(c))
		if err != nil {
			fmt.Fprintf(&b, "err %s\n\n", strings.ReplaceAll(err.Error(), p, "PATH"))
			continue
		}
		must(s.SetSSHPasswords(s.SSHPasswords()))
		data, err := os.ReadFile(p)
		must(err)
		fmt.Fprintf(&b, "ok\nout %s\n\n", q(string(data)))
	}
	// One blank line between the cases, none after the last.
	must(os.WriteFile(filepath.Join(out, "load.txt"), []byte(strings.TrimRight(b.String(), "\n")+"\n"), 0o644))

	// go-written.json: a store the service made through its own calls.
	p := filepath.Join(tmp, "users.json")
	os.Remove(p)
	s, err := auth.OpenStore(p)
	must(err)
	_, err = s.MakeDefault()
	must(err)
	must(s.Create("alice", "alice's password", auth.RoleUser, []int{3, 1, 2}, []string{edKey(1) + " alice@laptop <work> & co"}, false))
	must(s.SetAccess("alice", []int{5, 4}, []int{7}))
	must(s.Create("bob", "bob's password", auth.RoleUser, nil, nil, false))
	must(s.SetKeys("bob", []string{edKey(2), "  " + edKey(3) + "   b\u00f8b\u2019s   key  "}))
	must(s.Create("carol", "carol's password", auth.RoleAdmin, []int{}, nil, true))
	must(s.Create("dave", "dave's password", auth.RoleUser, nil, nil, false))
	must(s.Create("erin", "erin's password", auth.RoleUser, []int{}, nil, false))
	must(s.SetAccess("erin", []int{1, 2, 3}, nil))
	must(s.Delete("dave"))
	must(s.Create("frank", "frank's password", auth.RoleUser, []int{48, 16}, nil, false))
	must(s.ResetPassword("frank", "given by admin"))
	must(s.SetSSHPasswords(false))
	gw, _ := os.ReadFile(p)
	must(os.WriteFile(filepath.Join(out, "go-written.json"), gw, 0o644))

	// access.txt: every user's level on ports 0..49.
	b.Reset()
	b.WriteString("# console-c user store: Access(n) of each user of go-written.json, by the Go code. Generated.\n")
	for _, u := range s.Users() {
		fmt.Fprintf(&b, "%s", u.Name)
		for n := 0; n <= 49; n++ {
			fmt.Fprintf(&b, " %s", u.Access(n))
		}
		b.WriteString("\n")
	}
	must(os.WriteFile(filepath.Join(out, "access.txt"), []byte(b.String()), 0o644))

	// Changes that keep every hash: the file after each, from go-written.json.
	ops := []struct {
		file string
		do   func(*auth.Store) error
	}{
		{"after-role.json", func(s *auth.Store) error { return s.SetRole("bob", auth.RoleAdmin) }},
		{"after-demote.json", func(s *auth.Store) error { return s.SetRole("carol", auth.RoleUser) }},
		{"after-delete.json", func(s *auth.Store) error { return s.Delete("erin") }},
		{"after-keys.json", func(s *auth.Store) error {
			return s.SetKeys("alice", []string{" " + edKey(9) + "  spaced \u00a0 comment\u3000x ", edKey(10)})
		}},
		{"after-nokeys.json", func(s *auth.Store) error { return s.SetKeys("bob", nil) }},
		{"after-keys2.json", func(s *auth.Store) error {
			return s.SetKeys("bob", []string{"ssh-ed25519\u00a0" + edKey(4)[12:] + "\u2003c\u0085d\xff\u2028e"})
		}},
	}
	for _, o := range ops {
		must(os.WriteFile(p, gw, 0o600))
		s, err := auth.OpenStore(p)
		must(err)
		must(o.do(s))
		data, _ := os.ReadFile(p)
		must(os.WriteFile(filepath.Join(out, o.file), data, 0o644))
	}

	// errors.txt: the texts of refused changes, on go-written.json.
	b.Reset()
	b.WriteString("# console-c user store: refused changes on go-written.json and their Go texts. Generated.\n")
	errCase := func(what string, f func(*auth.Store) error) {
		must(os.WriteFile(p, gw, 0o600))
		s, err := auth.OpenStore(p)
		must(err)
		e := f(s)
		if e == nil {
			panic(what + ": no error")
		}
		after, _ := os.ReadFile(p)
		if string(after) != string(gw) {
			panic(what + ": file changed")
		}
		fmt.Fprintf(&b, "%s\t%s\n", what, e)
	}
	errCase("role bob wizard", func(s *auth.Store) error { return s.SetRole("bob", "wizard") })
	errCase("role nobody-here admin", func(s *auth.Store) error { return s.SetRole("nobody-here", "admin") })
	errCase("delete nobody-here", func(s *auth.Store) error { return s.Delete("nobody-here") })
	errCase("keys nobody-here", func(s *auth.Store) error { return s.SetKeys("nobody-here", []string{edKey(1)}) })
	rsaBlob := base64.StdEncoding.EncodeToString(append([]byte{0, 0, 0, 7}, "ssh-rsa"...))
	for _, k := range []string{"ssh-rsa " + rsaBlob, `command="sh" ` + edKey(1), "ssh-ed25519 !!!!", "ssh-ed25519 " + rsaBlob,
		edKey(1) + " a\x1bb", "", "ssh-ed25519", edKey(1) + "\n" + edKey(1), edKey(1) + "\x7f",
		"ssh-ed25519 " + edKey(1)[12:] + "=", "ssh-ed25519 " + edKey(1)[12:len(edKey(1))-4], "\u00e9 x", "ssh-ed25519 " + base64.StdEncoding.EncodeToString(make([]byte, 51))} {
		errCase("keys alice "+q(k), func(s *auth.Store) error { return s.SetKeys("alice", []string{edKey(5), k}) })
	}
	errCase("password nobody-here", func(s *auth.Store) error { return s.SetPassword("nobody-here", "pw", "") })
	errCase("password Bad", func(s *auth.Store) error { return s.SetPassword("Bad", "pw", "") })
	errCase("password \"a\\n\"", func(s *auth.Store) error { return s.SetPassword("a\n", "pw", "") })
	errCase("password \"\\u00f6\"", func(s *auth.Store) error { return s.SetPassword("\u00f6", "pw", "") })
	errCase("password root", func(s *auth.Store) error { return s.SetPassword("root", "pw", "") })
	errCase("password alice empty", func(s *auth.Store) error { return s.SetPassword("alice", "", "") })
	errCase("password alice 129", func(s *auth.Store) error { return s.SetPassword("alice", strings.Repeat("x", 129), "") })
	errCase("reset nobody-here", func(s *auth.Store) error { return s.ResetPassword("nobody-here", "pw") })
	errCase("reset alice empty", func(s *auth.Store) error { return s.ResetPassword("alice", "") })
	errCase("create alice", func(s *auth.Store) error { return s.Create("alice", "pw", auth.RoleUser, nil, nil, false) })
	errCase("create root", func(s *auth.Store) error { return s.Create("root", "pw", auth.RoleUser, nil, nil, false) })
	errCase("create sshd", func(s *auth.Store) error { return s.Create("sshd", "pw", auth.RoleUser, nil, nil, false) })
	errCase("create gus wizard", func(s *auth.Store) error { return s.Create("gus", "pw", "wizard", nil, nil, false) })
	errCase("create gus port 0", func(s *auth.Store) error { return s.Create("gus", "pw", auth.RoleUser, []int{0}, nil, false) })
	errCase("create gus port 49", func(s *auth.Store) error { return s.Create("gus", "pw", auth.RoleUser, []int{49}, nil, false) })
	errCase("create gus port 2 2", func(s *auth.Store) error { return s.Create("gus", "pw", auth.RoleUser, []int{2, 1, 2}, nil, false) })
	errCase("create gus rsa", func(s *auth.Store) error {
		return s.Create("gus", "pw", auth.RoleUser, nil, []string{"ssh-rsa AAAA"}, false)
	})
	errCase("create gus empty", func(s *auth.Store) error { return s.Create("gus", "", auth.RoleUser, nil, nil, false) })
	errCase("create Gus", func(s *auth.Store) error { return s.Create("Gus", "pw", auth.RoleUser, nil, nil, false) })
	errCase("create 33", func(s *auth.Store) error {
		return s.Create(strings.Repeat("a", 33), "pw", auth.RoleUser, nil, nil, false)
	})
	must(os.WriteFile(filepath.Join(out, "errors.txt"), []byte(b.String()), 0o644))

	// The last administrator.
	must(os.WriteFile(p, []byte{}, 0o600))
	os.Remove(p)
	s, _ = auth.OpenStore(p)
	must(s.SetPassword("alice", "pw", auth.RoleAdmin))
	must(s.SetPassword("bob", "pw", auth.RoleUser))
	b.Reset()
	fmt.Fprintf(&b, "delete alice\t%v\n", s.Delete("alice"))
	fmt.Fprintf(&b, "role alice user\t%v\n", s.SetRole("alice", auth.RoleUser))
	must(os.WriteFile(filepath.Join(out, "last-admin.txt"), []byte(b.String()), 0o644))

	// goprint.h: strconv.IsPrint above ASCII, as ranges, for strconv.Quote's texts.
	b.Reset()
	b.WriteString("/* SPDX-License-Identifier: GPL-2.0-only */\n")
	fmt.Fprintf(&b, "/* Generated from Go's strconv.IsPrint (Unicode %s): the printable runes above 0x7f, as\n * ranges [lo, hi]. Go's strconv.Quote writes these as they are and escapes the rest. */\n", unicode.Version)
	b.WriteString("static const unsigned goprint_ranges[][2] = {\n")
	in := false
	var lo rune
	n := 0
	for r := rune(0x80); r <= unicode.MaxRune+1; r++ {
		p := r <= unicode.MaxRune && strconv.IsPrint(r)
		if p && !in {
			lo = r
		}
		if !p && in {
			fmt.Fprintf(&b, "\t{0x%x, 0x%x},\n", lo, r-1)
			n++
		}
		in = p
	}
	b.WriteString("};\n")
	must(os.WriteFile(filepath.Join(out, "goprint.h"), []byte(b.String()), 0o644))
	fmt.Println("ranges", n)
}
