// Fixture generator for console-c's accounts, notice and con-consoled command tests:
// console-c/tests/fixtures/accounts/{write,transcript}.txt and notice/check.txt are its
// output (see README.md beside it). Copy it to console/cmd/zzaccounts/ (internal packages),
// then from console/:
//
//	GOARCH=386 go build -o /tmp/con-consoled-go ./cmd/con-consoled
//	GOARCH=386 go run ./cmd/zzaccounts ../console-c/tests/fixtures /tmp/con-consoled-go
//	rm -r cmd/zzaccounts
//
// (386: Go's int is 32 bits there, as on the SLC's ARM.)
//
// It writes
//
//	accounts/write.txt       sysacct.Write cases: base files, users, options, files there
//	                         before; then the error (or none) and every file of the output
//	accounts/transcript.txt  the Go con-consoled run as a program, step by step: setup
//	                         actions, arguments, stdin; exit status, stderr, files after
//	notice/check.txt         notice.Check cases: the text, then the result or the error
package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/notice"
	"con-ng/console/internal/sysacct"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func q(s string) string { return strconv.QuoteToASCII(s) }

func edKey(seed byte) string {
	blob := []byte{0, 0, 0, 11}
	blob = append(blob, "ssh-ed25519"...)
	blob = append(blob, 0, 0, 0, 32)
	for i := 0; i < 32; i++ {
		blob = append(blob, seed+byte(i))
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
}

const (
	basePasswd = "root:x:0:0:root:/root:/bin/sh\nsshd:x:100:101:SSH privilege separation:/var/empty:/bin/false\nconsoled:x:1000:1001::/:/bin/false\n"
	baseGroup  = "root:x:0:\nwheel:x:10:root\ndialout:x:18:consoled\nsshd:x:101:\nconsole:x:1001:\n"
	baseShadow = "root:*:::::::\nsshd:*:::::::\nconsoled:*:::::::\n"
	hashA      = "$6$rounds=2500$abc$xyz"
	hashB      = "$6$rounds=2500$def$uvw"
	keyA       = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh a@x"
)

// ---- sysacct.Write ----

type wcase struct {
	name                  string
	passwd, group, shadow *string // nil: no such base file
	grp                   string
	users                 []auth.User
	opts                  sysacct.Options
	pre                   [][2]string // files in the output before (path, content); "dir:" prefix makes a directory
	baseSlash             bool        // give the base directory with a trailing "//"
}

func sp(s string) *string { return &s }

func std() wcase {
	return wcase{passwd: sp(basePasswd), group: sp(baseGroup), shadow: sp(baseShadow), grp: "console"}
}

func usersAB() []auth.User {
	return []auth.User{
		{Name: "alice", Hash: hashA, Role: auth.RoleAdmin, UID: 2000, Keys: []string{keyA}},
		{Name: "bob", Hash: hashB, Role: auth.RoleUser, UID: 2001},
	}
}

func writeCases() []wcase {
	var cs []wcase
	add := func(name string, f func(c *wcase)) {
		c := std()
		c.name = name
		c.users = usersAB()
		f(&c)
		cs = append(cs, c)
	}
	add("write", func(c *wcase) {})
	add("alice-removed", func(c *wcase) {
		c.users = usersAB()[1:]
		c.pre = [][2]string{{"keys/alice", keyA + "\n"}, {"passwd", "old\n"}, {"keys/.new-123", "x"}}
	})
	add("shadow-wheel-root", func(c *wcase) {
		c.users[0].MustChange = true
		c.opts = sysacct.Options{RootHash: "$6$rounds=5000$salt$roothash"}
	})
	add("no-root-hash-ssh-passwords", func(c *wcase) { c.opts.SSHPasswords = true })
	add("shells", func(c *wcase) {
		c.users = append(c.users, auth.User{Name: "carol", Hash: hashB, Role: auth.RoleAdmin, UID: 2002, MustChange: true})
	})
	add("two-keys", func(c *wcase) {
		c.users[1].Keys = []string{edKey(1), edKey(2) + " bob@two"}
	})
	// the recovery store's device account and its group
	rec := func(hash string, keys ...string) *sysacct.RecoveryAccount {
		return &sysacct.RecoveryAccount{Hash: hash, Keys: keys}
	}
	add("store-group", func(c *wcase) { c.opts.StoreMember = "consoled" })
	add("recovery", func(c *wcase) { c.opts.StoreMember = "consoled"; c.opts.Recovery = rec(hashB, edKey(3)+" dev", edKey(4)) })
	add("recovery-no-password", func(c *wcase) { c.opts.Recovery = rec("") })
	add("recovery-no-users", func(c *wcase) { c.users = nil; c.opts.Recovery = rec("", edKey(3)) })
	add("recovery-bad-hash", func(c *wcase) { c.opts.Recovery = rec("plain") })
	add("recovery-key-spans", func(c *wcase) { c.opts.Recovery = rec("", "a\nb") })
	add("recovery-user", func(c *wcase) { c.users[1].Name = "recovery"; c.opts.Recovery = rec("") })
	add("recovery-uid", func(c *wcase) { c.users[1].UID = 1990; c.opts.Recovery = rec("") })
	add("recovery-in-base", func(c *wcase) {
		c.passwd = sp(basePasswd + "recovery:x:5:5::/:/bin/false\n")
		c.opts.Recovery = rec("")
	})
	add("recovery-uid-in-base", func(c *wcase) { c.passwd = sp(basePasswd + "x:x:1990:5::/:/bin/false\n"); c.opts.Recovery = rec("") })
	add("no-users", func(c *wcase) { c.users = nil; c.opts.RootHash = "*" })
	// refusals
	pre := [][2]string{{"dir:keys", ""}, {"passwd", "before\n"}}
	add("no-such-group", func(c *wcase) { c.grp = "nogroup"; c.pre = pre })
	add("name-of-a-system-account", func(c *wcase) {
		c.users = []auth.User{{Name: "sshd", Hash: hashA, UID: 2000}}
		c.pre = pre
	})
	// (left out, as are the two after it: everybody else is written)
	add("name-of-a-system-account-among-others", func(c *wcase) {
		c.users = append([]auth.User{{Name: "sshd", Hash: "", Role: auth.RoleAdmin, UID: 0, Keys: []string{"a\nb"}}}, usersAB()...)
		c.pre = [][2]string{{"keys/sshd", keyA + "\n"}}
	})
	add("root-is-not-a-user-here", func(c *wcase) {
		c.users = []auth.User{{Name: "root", Hash: hashA, Role: auth.RoleAdmin, UID: 0}}
		c.pre = pre
	})
	add("uid-of-a-system-account", func(c *wcase) {
		c.users = []auth.User{{Name: "eve", Hash: hashA, UID: 1000}}
		c.pre = pre
	})
	add("uid-below-the-first", func(c *wcase) {
		c.users = []auth.User{{Name: "eve", Hash: hashA, UID: 0}}
		c.pre = pre
	})
	add("uid-1999", func(c *wcase) { c.users = []auth.User{{Name: "eve", Hash: hashA, UID: 1999}} })
	add("two-users-one-uid", func(c *wcase) {
		c.users = []auth.User{{Name: "eve", Hash: hashA, UID: 2000}, {Name: "mal", Hash: hashB, UID: 2000}}
		c.pre = pre
	})
	add("one-name-twice", func(c *wcase) {
		c.users = []auth.User{{Name: "eve", Hash: hashA, UID: 2000}, {Name: "eve", Hash: hashB, UID: 2001}}
	})
	add("not-a-name", func(c *wcase) {
		c.users = []auth.User{{Name: "e:ve", Hash: hashA, UID: 2000}}
		c.pre = pre
	})
	add("upper-case-name", func(c *wcase) { c.users = []auth.User{{Name: "Eve", Hash: hashA, UID: 2000}} })
	add("hash-with-a-colon", func(c *wcase) {
		c.users = []auth.User{{Name: "eve", Hash: "$6$a:b", UID: 2000}}
		c.pre = pre
	})
	add("hash-with-a-newline", func(c *wcase) { c.users = []auth.User{{Name: "eve", Hash: "$6$a\nb", UID: 2000}} })
	add("empty-hash", func(c *wcase) { c.users = []auth.User{{Name: "eve", Hash: "", UID: 2000}} })
	add("star-hash", func(c *wcase) { c.users = []auth.User{{Name: "eve", Hash: "*", UID: 2000}} })
	add("key-with-a-newline", func(c *wcase) {
		c.users = []auth.User{{Name: "eve", Hash: hashA, UID: 2000, Keys: []string{keyA + "\n" + keyA}}}
		c.pre = pre
	})
	add("key-with-a-cr", func(c *wcase) {
		c.users = []auth.User{{Name: "eve", Hash: hashA, UID: 2000, Keys: []string{keyA + "\r"}}}
	})
	// the first user's key is checked before the second user's name
	add("key-before-next-name", func(c *wcase) {
		c.users = []auth.User{{Name: "eve", Hash: hashA, UID: 2000, Keys: []string{"a\nb"}}, {Name: "x:y", Hash: hashA, UID: 2001}}
	})
	add("no-wheel", func(c *wcase) { c.group = sp("root:x:0:\nconsole:x:1001:\n") })
	add("wheel-three-fields", func(c *wcase) { c.group = sp("root:x:0:\nwheel:x:10\nconsole:x:1001:\n") })
	add("wheel-twice", func(c *wcase) { c.group = sp("wheel:x:10:\nwheel:x:11:\nconsole:x:1001:\n") })
	add("wheel-no-members", func(c *wcase) { c.group = sp("wheel:x:10:\nconsole:x:1001:\n") })
	add("wheel-two-members", func(c *wcase) { c.group = sp("wheel:x:10:root,adm\nconsole:x:1001:\n") })
	add("crlf-base", func(c *wcase) {
		c.passwd = sp(strings.ReplaceAll(basePasswd, "\n", "\r\n"))
		c.group = sp(strings.ReplaceAll(baseGroup, "\n", "\r\n"))
		c.shadow = sp(strings.ReplaceAll(baseShadow, "\n", "\r\n"))
		c.opts.RootHash = "$5$s$abc"
	})
	add("no-final-newline", func(c *wcase) {
		c.passwd = sp(strings.TrimSuffix(basePasswd, "\n"))
		c.group = sp("console:x:1001:\nwheel:x:10:root")
		c.shadow = sp(strings.TrimSuffix(baseShadow, "\n"))
		c.opts.RootHash = "$5$s$abc"
	})
	add("empty-lines", func(c *wcase) {
		c.passwd = sp("\n\n" + basePasswd + "\n")
		c.group = sp("\nwheel:x:10:\n\nconsole:x:1001:\n\n")
	})
	add("empty-base-files", func(c *wcase) {
		c.passwd = sp("")
		c.shadow = sp("")
		c.users = []auth.User{{Name: "eve", Hash: hashA, UID: 2000}}
	})
	add("gid-not-a-number", func(c *wcase) { c.group = sp("wheel:x:10:\nconsole:x:abc:\n") })
	add("gid-empty", func(c *wcase) { c.group = sp("wheel:x:10:\nconsole:x::\n") })
	add("gid-too-big", func(c *wcase) { c.group = sp("wheel:x:10:\nconsole:x:99999999999:\n") })
	add("gid-too-big-then-x", func(c *wcase) { c.group = sp("wheel:x:10:\nconsole:x:99999999999x:\n") })
	add("gid-x-in-ten", func(c *wcase) { c.group = sp("wheel:x:10:\nconsole:x:12345678x9:\n") })
	add("gid-2147483648", func(c *wcase) { c.group = sp("wheel:x:10:\nconsole:x:2147483648:\n") })
	add("gid-minus-2147483648", func(c *wcase) { c.group = sp("wheel:x:10:\nconsole:x:-2147483648:\n") })
	add("gid-plus", func(c *wcase) { c.group = sp("wheel:x:10:\nconsole:x:+77:\n") })
	add("gid-zeros", func(c *wcase) { c.group = sp("wheel:x:10:\nconsole:x:0000000000077:\n") })
	add("gid-sign-only", func(c *wcase) { c.group = sp("wheel:x:10:\nconsole:x:-:\n") })
	add("group-two-fields", func(c *wcase) { c.group = sp("wheel:x:10:\nconsole:x\n") })
	add("group-first-wins", func(c *wcase) { c.group = sp("wheel:x:10:\nconsole:x:5:\nconsole:x:6:\n") })
	add("uid-plus-taken", func(c *wcase) { c.passwd = sp("root:x:0:0::/:/bin/sh\nodd:x:+2000:0::/:/bin/false\n") })
	add("uid-zeros-taken", func(c *wcase) { c.passwd = sp("root:x:0:0::/:/bin/sh\nodd:x:02001:0::/:/bin/false\n") })
	add("uid-space-not-taken", func(c *wcase) { c.passwd = sp("root:x:0:0::/:/bin/sh\nodd:x: 2000:0::/:/bin/false\n") })
	add("name-only-line", func(c *wcase) { c.passwd = sp("root:x:0:0::/:/bin/sh\nalice\n") })
	add("root-line-two-fields", func(c *wcase) {
		c.shadow = sp("root:x\nrootx:*:::\nroot:*::\n")
		c.opts.RootHash = "$6$r$h"
	})
	add("no-passwd", func(c *wcase) { c.passwd = nil })
	add("no-group", func(c *wcase) { c.group = nil })
	add("no-shadow", func(c *wcase) { c.shadow = nil })
	add("no-passwd-slash", func(c *wcase) { c.passwd = nil; c.baseSlash = true })
	add("stale-dir-in-keys", func(c *wcase) {
		c.pre = [][2]string{{"dir:keys/sub", ""}, {"keys/sub/x", "x"}}
	})
	add("empty-dir-in-keys", func(c *wcase) { c.pre = [][2]string{{"dir:keys/sub", ""}} })
	for _, h := range []string{"$5$s$abc", "$y$j9T$a$b", "*", "plain", "$6$a:b", "$6$a b", "$$x", "$A$x", "$6$",
		"$6$x\ty", "$6$x\vy", "$6$x\fy", "$6$x\ry", "$6$x\ny", "$6$\xff", "$6$x$", "$6x$y", "$6$ x", "$61z$x"} {
		h := h
		add("root-hash-"+fmt.Sprintf("%x", h), func(c *wcase) { c.opts.RootHash = h })
	}
	return cs
}

func writeFile(path, text string, mode os.FileMode) {
	must(os.MkdirAll(filepath.Dir(path), 0o755))
	must(os.WriteFile(path, []byte(text), mode))
}

// dump lists every directory and file under root (not root itself), by path.
func dump(b *strings.Builder, root string) {
	var lines []string
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		must(err)
		if p == root {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		fi, err := os.Lstat(p)
		must(err)
		if d.IsDir() {
			lines = append(lines, fmt.Sprintf("dir\t%s\t%04o", rel, fi.Mode().Perm()))
			return nil
		}
		data, err := os.ReadFile(p)
		must(err)
		lines = append(lines, fmt.Sprintf("file\t%s\t%04o\t%s", rel, fi.Mode().Perm(), q(string(data))))
		return nil
	})
	sort.Strings(lines)
	for _, l := range lines {
		b.WriteString(l + "\n")
	}
}

func genWrite(outDir string) {
	var b strings.Builder
	b.WriteString("# sysacct.Write (console/internal/sysacct), made by the Go code (GOARCH=386), umask 022.\n")
	b.WriteString("# $B is the base directory, $O the output directory (which Write makes if need be).\n")
	b.WriteString("# case NAME / base FILE Q / group Q / roothash Q / sshpw 0|1 / basearg Q\n")
	b.WriteString("# member NAME / recovery HASH KEY... (when given)\n")
	b.WriteString("# user NAME HASH ROLE UID MUSTCHANGE KEY... / pre dir PATH | pre file PATH Q\n")
	b.WriteString("# error Q (\"\" when none) / dir PATH MODE / file PATH MODE Q / end\n")
	for _, c := range writeCases() {
		tmp, err := os.MkdirTemp("", "zzacc")
		must(err)
		base, out := filepath.Join(tmp, "base"), filepath.Join(tmp, "out")
		must(os.Mkdir(base, 0o755))
		fmt.Fprintf(&b, "case\t%s\n", c.name)
		for _, f := range []struct {
			name string
			text *string
		}{{"passwd", c.passwd}, {"group", c.group}, {"shadow", c.shadow}} {
			if f.text != nil {
				writeFile(filepath.Join(base, f.name), *f.text, 0o600)
				fmt.Fprintf(&b, "base\t%s\t%s\n", f.name, q(*f.text))
			}
		}
		fmt.Fprintf(&b, "group\t%s\n", q(c.grp))
		fmt.Fprintf(&b, "roothash\t%s\n", q(c.opts.RootHash))
		sshpw := 0
		if c.opts.SSHPasswords {
			sshpw = 1
		}
		fmt.Fprintf(&b, "sshpw\t%d\n", sshpw)
		if c.opts.StoreMember != "" {
			fmt.Fprintf(&b, "member\t%s\n", c.opts.StoreMember)
		}
		if r := c.opts.Recovery; r != nil {
			fmt.Fprintf(&b, "recovery\t%s", q(r.Hash))
			for _, k := range r.Keys {
				fmt.Fprintf(&b, "\t%s", q(k))
			}
			b.WriteString("\n")
		}
		for _, u := range c.users {
			mc := 0
			if u.MustChange {
				mc = 1
			}
			fmt.Fprintf(&b, "user\t%s\t%s\t%s\t%d\t%d", q(u.Name), q(u.Hash), u.Role, u.UID, mc)
			for _, k := range u.Keys {
				fmt.Fprintf(&b, "\t%s", q(k))
			}
			b.WriteString("\n")
		}
		for _, p := range c.pre {
			if strings.HasPrefix(p[0], "dir:") {
				must(os.MkdirAll(filepath.Join(out, p[0][4:]), 0o755))
				fmt.Fprintf(&b, "pre\tdir\t%s\n", p[0][4:])
			} else {
				writeFile(filepath.Join(out, p[0]), p[1], 0o644)
				fmt.Fprintf(&b, "pre\tfile\t%s\t%s\n", p[0], q(p[1]))
			}
		}
		baseArg := base
		if c.baseSlash {
			baseArg = base + "//"
			fmt.Fprintf(&b, "basearg\t%s\n", q("$B//"))
		}
		err = sysacct.Write(baseArg, out, c.grp, c.users, c.opts)
		msg := ""
		if err != nil {
			msg = strings.ReplaceAll(strings.ReplaceAll(err.Error(), out, "$O"), base, "$B")
		}
		fmt.Fprintf(&b, "error\t%s\n", q(msg))
		if _, err := os.Stat(out); err == nil {
			dump(&b, out)
		}
		b.WriteString("end\n")
		os.RemoveAll(tmp)
	}
	writeFile(filepath.Join(outDir, "accounts", "write.txt"), b.String(), 0o644)
}

// ---- notice.Check ----

func genNotice(outDir string) {
	cases := []string{
		"  Authorized use only.\r\nAll activity is recorded.   \r\n\r\n\n",
		" \n\t\n", "", "\n", "\r\n", "x", "x\n", "x\r\n", "a\r\rb", "a\rb", "\r", "a \t \nb\t\n",
		"Hello \x1b[2J world", "a\bb", "café", "a\x00b", "\x7f", "~", " ", "\t",
		strings.Repeat("a", notice.MaxLen), strings.Repeat("a", notice.MaxLen+1),
		strings.Repeat("a", notice.MaxLen) + "\r\n", strings.Repeat("a\r\n", 1024) + "b",
		strings.Repeat("ab\r\n", 683),
		strings.Repeat("a\n", notice.MaxLines), strings.Repeat("a\n", notice.MaxLines+1),
		strings.Repeat("a\n", notice.MaxLines) + "\n\n\n   \n\t\n",
		strings.Repeat("\n", notice.MaxLines+5) + "x",
		strings.Repeat(" \n", 30), "\n\nx\n\n", "x\n\n\ny", "a\x1fb", strings.Repeat("é", 1025),
		notice.Default, strings.Repeat("a", 2047) + "\x1b",
	}
	for n := notice.MaxLen - 1; n <= notice.MaxLen+1; n++ {
		cases = append(cases, strings.Repeat("a", n)+"\n", strings.Repeat("a", n)+"\n\n",
			strings.Repeat("a", n%2)+strings.Repeat("é", n/2), strings.Repeat("a", n%2)+strings.Repeat("é", n/2)+"\n")
	}
	var b strings.Builder
	b.WriteString("# notice.Check (console/internal/notice), made by the Go code: text Q, then ok Q or error Q.\n")
	for _, c := range cases {
		out, err := notice.Check(c)
		if err != nil {
			fmt.Fprintf(&b, "%s\terror\t%s\n", q(c), q(err.Error()))
		} else {
			fmt.Fprintf(&b, "%s\tok\t%s\n", q(c), q(out))
		}
	}
	fmt.Fprintf(&b, "%s\tdefault\t%s\n", q(""), q(notice.Default))
	writeFile(filepath.Join(outDir, "notice", "check.txt"), b.String(), 0o644)
}

// ---- the program ----

// A step: actions on the files, then the program with args and stdin; then the files to
// show. Paths are under $T.
type step struct {
	acts  []string // "put PATH MODE Q", "rm PATH", "symlink TARGET PATH", "link OLD NEW", "mkdir PATH MODE", "chmod PATH MODE"
	args  []string
	stdin string
	show  []string // files to show after: plain, or "masked:PATH" (shadow: crypt hashes masked)
}

const goUsage = "usage: con-consoled -state DIR (-ports PATTERN | -sim) [-listen ADDR:PORT] [-attach-socket PATH] [-mothership-socket PATH] [-uplink-socket PATH] [-user NAME]\n" +
	"       con-consoled -state DIR [-accounts-out DIR] (passwd USER | keys USER | role USER admin|user | deluser USER | accounts)\n" +
	"       con-consoled [-panel-dev PATH] [-reset PATH] [-panel-console PATH] [-panel-status PATH] panel\n" +
	"       con-consoled -state DIR (tftp status|on|off|... | recovery-env | recovery-record)\n" +
	"       con-consoled [-state DIR] -user NAME tftp-serve -dir DIR -iface eth0,eth1 [-upload] [-slow]\n" +
	"       con-consoled supply\n"

func doAct(T, a string) {
	f := strings.Split(a, " ")
	p := func(s string) string { return strings.ReplaceAll(s, "$T", T) }
	mode := func(s string) os.FileMode { m, err := strconv.ParseUint(s, 8, 32); must(err); return os.FileMode(m) }
	switch f[0] {
	case "put":
		text, err := strconv.Unquote(strings.Join(f[3:], " "))
		must(err)
		os.Remove(p(f[1]))
		writeFile(p(f[1]), text, mode(f[2]))
		must(os.Chmod(p(f[1]), mode(f[2])))
	case "rm":
		must(os.RemoveAll(p(f[1])))
	case "symlink":
		must(os.Symlink(p(f[1]), p(f[2])))
	case "link":
		must(os.Link(p(f[1]), p(f[2])))
	case "mkdir":
		must(os.MkdirAll(p(f[1]), mode(f[2])))
		must(os.Chmod(p(f[1]), mode(f[2])))
	case "chmod":
		must(os.Chmod(p(f[1]), mode(f[2])))
	default:
		panic(a)
	}
}

// mask puts HASH for each line's second field that starts with "$".
func mask(s string) string {
	lines := strings.SplitAfter(s, "\n")
	for i, l := range lines {
		f := strings.Split(l, ":")
		if len(f) > 1 && strings.HasPrefix(f[1], "$") {
			f[1] = "HASH"
			lines[i] = strings.Join(f, ":")
		}
	}
	return strings.Join(lines, "")
}

func put(path, mode, text string) string { return "put " + path + " " + mode + " " + q(text) }

func steps() []step {
	S, O, B, R := "$T/state", "$T/out", "$T/base", "$T/root.hash"
	acc := []string{"-state", S, "-accounts-out", O, "-accounts-base", B, "-root-hash", R}
	cmd := func(a ...string) []string { return append(append([]string{}, acc...), a...) }
	files := []string{"out/passwd", "out/group", "masked:out/shadow", "out/ssh-passwords", "out/keys/alice", "out/keys/bob", "out/keys/carol"}
	st := []step{
		{acts: []string{"mkdir $T/state 0700", "mkdir $T/base 0755", put("$T/base/passwd", "0644", basePasswd),
			put("$T/base/group", "0644", baseGroup), put("$T/base/shadow", "0600", baseShadow)},
			args: cmd("passwd", "alice"), stdin: "secret one\n", show: append(files, "masked:root.hash")},
		{args: cmd("passwd", "bob"), stdin: "pw two\r\n", show: files},
		{args: cmd("passwd", "bob"), stdin: "", show: files},
		{args: cmd("passwd", "carol"), stdin: "\n"},
		{args: cmd("passwd", "carol"), stdin: "no newline"},
		{args: cmd("passwd", "carol"), stdin: "first\nsecond\n", show: files},
		{args: cmd("passwd", "sshd"), stdin: "x\n"},
		{args: cmd("passwd", "root"), stdin: "x\n"},
		{args: cmd("passwd", "sshd"), stdin: "\n"},
		{args: cmd("passwd", "Bad"), stdin: "x\n"},
		{args: cmd("passwd", "Bad"), stdin: ""},
		{args: cmd("passwd", "dave"), stdin: strings.Repeat("p", 129) + "\n"},
		{args: cmd("passwd", "dave"), stdin: strings.Repeat("p", 128) + "\n"},
		{args: cmd("keys", "alice"), stdin: "# a comment\n\n   " + keyA + "  \r\n  # another\n" + edKey(7) + "\t \n", show: files},
		{args: cmd("keys", "alice"), stdin: "ssh-rsa AAAA x\n", show: files},
		{args: cmd("keys", "alice"), stdin: keyA + "\nnot a key\n"},
		{args: cmd("keys", "alice"), stdin: "ssh-ed25519\tAAAA\n"},
		{args: cmd("keys", "alice"), stdin: "\u00a0" + keyA + "\u00a0\n", show: files},
		{args: cmd("keys", "alice"), stdin: strings.Repeat("x", 65535) + "\n"},
		{args: cmd("keys", "alice"), stdin: strings.Repeat("x", 65536) + "\n"},
		{args: cmd("keys", "alice"), stdin: strings.Repeat("x", 65535) + "\r\n"},
		{args: cmd("keys", "alice"), stdin: strings.Repeat("x", 65535)},
		{args: cmd("keys", "alice"), stdin: strings.Repeat("x", 65536)},
		{args: cmd("keys", "nobody"), stdin: ""},
		{args: cmd("keys", "nobody"), stdin: "bad\n"},
		{args: cmd("keys", "bob"), stdin: "", show: files},
		{args: cmd("role", "bob", "admin"), show: files},
		{args: cmd("role", "bob", "user"), show: files},
		{args: cmd("role", "bob", "boss")},
		{args: cmd("role", "nobody", "boss")},
		{args: cmd("role", "nobody", "user")},
		{args: cmd("role", "alice", "user")},
		{args: cmd("role", "alice", "admin"), show: files},
		{args: cmd("deluser", "nobody")},
		{args: cmd("deluser", "alice")},
		{args: cmd("deluser", "carol"), show: files},
		{args: cmd("deluser", "bob"), show: files},
		{args: cmd("passwd", "bob"), stdin: "back\n", show: files},
		{args: cmd("role", "bob", "admin")},
		{args: cmd("deluser", "alice"), show: files},
		{args: cmd("deluser", "bob")},
		{args: cmd("passwd", "alice"), stdin: "again\n", show: files},
		{args: cmd("role", "alice", "admin")},
		// the root hash file
		{acts: []string{put(R, "0600", "junk\n")}, args: cmd("accounts"), show: append(files, "masked:root.hash")},
		{acts: []string{put(R, "0600", "")}, args: cmd("accounts"), show: []string{"masked:root.hash"}},
		{acts: []string{put(R, "0600", "  $5$s$abc  \n")}, args: cmd("accounts"), show: append(files, "root.hash")},
		{acts: []string{"rm " + R, put("$T/other", "0600", "$6$a$b\n"), "symlink $T/other " + R}, args: cmd("accounts"), show: files},
		{acts: []string{"rm " + R, "mkdir " + R + " 0700"}, args: cmd("accounts"), show: files},
		{acts: []string{"rm " + R}, args: []string{"-state", S, "-accounts-out", O, "-accounts-base", B, "-root-hash", "", "accounts"}, show: files},
		{args: []string{"-state", S, "accounts"}},
		{args: []string{"-state", S, "-accounts-out", "", "accounts"}},
		{args: []string{"-state", S, "role", "alice", "admin"}},
		{args: cmd("accounts", "x")},
		{args: cmd("passwd")},
		{args: cmd("passwd", "a", "b")},
		{args: cmd("frobnicate", "a b", "c")},
		// the accounts fail
		{acts: []string{put(B+"/group", "0644", "wheel:x:10:\n")}, args: cmd("passwd", "alice"), stdin: "x\n", show: files},
		{acts: []string{put(B+"/group", "0644", baseGroup), "rm " + B + "/shadow"}, args: cmd("accounts"), show: files},
		{acts: []string{put(B+"/shadow", "0600", baseShadow), "chmod " + S + "/users.json 0644"}, args: cmd("accounts"), show: files},
		{args: cmd("passwd", "alice"), stdin: "x\n"},
		{acts: []string{"chmod " + S + "/users.json 0600", put(S+"/users.json", "0600", "{")}, args: cmd("accounts"), show: files},
		{acts: []string{put(S+"/users.json", "0600", "{\"users\":[],\"no_ssh_passwords\":true}\n")}, args: cmd("accounts"), show: files},
		{args: cmd("passwd", "zed"), stdin: "z\n", show: append(files, "out/keys/zed")},
		{args: cmd("passwd", "yan"), stdin: "y\n", show: files},
		// the state directory
		{args: []string{"-state", "$T/nope", "role", "a", "user"}},
		{acts: []string{"mkdir $T/open 0755"}, args: []string{"-state", "$T/open", "role", "a", "user"}},
		{acts: []string{"mkdir $T/g 0710"}, args: []string{"-state", "$T/g", "passwd", "a"}, stdin: "x\n"},
		{acts: []string{put("$T/plain", "0600", "")}, args: []string{"-state", "$T/plain", "accounts"}},
		{acts: []string{"symlink $T/state $T/link"}, args: []string{"-state", "$T/link", "role", "zed", "user"}},
		// the login notice's copy
		{args: []string{"-state", S, "notice-copy", "$T/run/notice"}},
		{acts: []string{"mkdir $T/run 0755"}, args: []string{"-state", S, "notice-copy", "$T/run/notice"}, show: []string{"run/notice"}},
		{acts: []string{put(S+"/notice.txt", "0600", "Private.  \r\n\r\n")}, args: []string{"-state", S, "notice-copy", "$T/run/notice"}, show: []string{"run/notice"}},
		{acts: []string{put(S+"/notice.txt", "0600", "bad \x1b[2J")}, args: []string{"-state", S, "notice-copy", "$T/run/notice"}, show: []string{"run/notice"}},
		{acts: []string{put(S+"/notice.txt", "0600", notice.Default)}, args: []string{"-state", S, "notice-copy", "$T/run/notice"}, show: []string{"run/notice"}},
		{acts: []string{"link " + S + "/notice.txt $T/hard"}, args: []string{"-state", S, "notice-copy", "$T/run/notice"}, show: []string{"run/notice"}},
		{acts: []string{"rm $T/hard", "rm " + S + "/notice.txt", put("$T/secret", "0600", "secret\n"), "symlink $T/secret " + S + "/notice.txt"},
			args: []string{"-state", S, "notice-copy", "$T/run/notice"}, show: []string{"run/notice"}},
		{acts: []string{"rm " + S + "/notice.txt", "mkdir " + S + "/notice.txt 0700"}, args: []string{"-state", S, "notice-copy", "$T/run/notice"}, show: []string{"run/notice"}},
		{acts: []string{"rm " + S + "/notice.txt", put(S+"/notice.txt", "0600", strings.Repeat("a\n", 21))}, args: []string{"-state", S, "notice-copy", "$T/run/notice"}, show: []string{"run/notice"}},
		{acts: []string{"rm $T/run/notice", "mkdir $T/run/notice 0755"}, args: []string{"-state", S, "notice-copy", "$T/run/notice"}},
		{args: []string{"-state", S, "notice-copy"}},
		// the SSH listeners
		{args: []string{"-state", S, "listeners", "$T/run/inetd.conf", "$T/run/ssh-ports"}},
		{args: []string{"-state", S, "-ports", "$T/tty", "listeners", "$T/run/inetd.conf", "$T/run/ssh-ports"}},
		{args: []string{"-state", S, "-ports", "$T/tty%d%d", "listeners", "$T/run/inetd.conf", "$T/run/ssh-ports"}},
		{args: []string{"-state", S, "-ports", "$T/tty%d", "listeners", "$T/run/inetd.conf", "$T/run/ssh-ports"},
			show: []string{"run/inetd.conf", "run/ssh-ports"}},
		{acts: []string{put("$T/tty0", "0600", ""), put("$T/tty1", "0600", ""), put("$T/tty2", "0600", ""), put("$T/tty4", "0600", "")},
			args: []string{"-state", S, "-ports", "$T/tty%d", "listeners", "$T/run/inetd.conf", "$T/run/ssh-ports"},
			show: []string{"run/inetd.conf", "run/ssh-ports"}},
		{acts: []string{put(S+"/ports.json", "0600", "{\"ports\":[{\"n\":1,\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1},\"ssh_port\":2222},{\"n\":2,\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1},\"ssh_off\":true},{\"n\":5,\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1},\"ssh_port\":4000}]}\n")},
			args: []string{"-state", S, "-ports", "$T/tty%d", "listeners", "$T/run/inetd.conf", "$T/run/ssh-ports"},
			show: []string{"run/inetd.conf", "run/ssh-ports"}},
		{acts: []string{put(S+"/ports.json", "0600", "{\"ports\":[{\"n\":1,\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1},\"ssh_port\":22}]}\n")},
			args: []string{"-state", S, "-ports", "$T/tty%d", "listeners", "$T/run/inetd.conf", "$T/run/ssh-ports"},
			show: []string{"run/inetd.conf", "run/ssh-ports"}},
		{acts: []string{put(S+"/ports.json", "0644", "{}\n")},
			args: []string{"-state", S, "-ports", "$T/tty%d", "listeners", "$T/run/inetd.conf", "$T/run/ssh-ports"}},
		{acts: []string{"rm " + S + "/ports.json"},
			args: []string{"-state", S, "-ports", "$T/tty%d", "listeners", "$T/run/inetd.conf", "$T/nodir/ssh-ports"},
			show: []string{"run/inetd.conf"}},
		{args: []string{"-state", S, "-ports", "$T/tty%d", "listeners", "$T/run/inetd.conf"}},
		// flags
		{args: []string{}},
		{args: []string{"accounts"}},
		{args: []string{"-state", "", "accounts"}},
		{args: []string{"-x"}},
		{args: []string{"-state", S, "-nope=1", "accounts"}},
		{args: []string{"-h"}},
		{args: []string{"-help"}},
		{args: []string{"--help"}},
		{args: []string{"-h=1"}},
		{args: []string{"-state"}},
		{args: []string{"--state"}},
		{args: []string{"-state", S, "-logs-max", "abc", "accounts"}},
		{args: []string{"-state", S, "-logs-max=", "accounts"}},
		{args: []string{"-state", S, "-logs-max", "3000000000", "accounts"}},
		{args: []string{"-state", S, "-logs-max", "-2147483649", "accounts"}},
		{args: []string{"-state", S, "-logs-max", "0x1_0", "role", "zed", "user"}},
		{args: []string{"-state", S, "-logs-max", "0x_10", "role", "zed", "user"}},
		{args: []string{"-state", S, "-logs-max", "1__0", "role", "zed", "user"}},
		{args: []string{"-state", S, "-logs-max", "08", "role", "zed", "user"}},
		{args: []string{"-state", S, "-logs-max", "0o17", "role", "zed", "user"}},
		{args: []string{"-state", S, "-logs-max", "0b102", "role", "zed", "user"}},
		{args: []string{"-state", S, "-logs-max", "0x", "role", "zed", "user"}},
		{args: []string{"-state", S, "-logs-max", "+5", "role", "zed", "user"}},
		{args: []string{"-state", S, "-logs-max", "-0x80000000", "role", "zed", "user"}},
		{args: []string{"-state", S, "-logs-max", "0xffffffffff", "role", "zed", "user"}},
		{args: []string{"-state", S, "-logs-max", "99999999999999999999x", "role", "zed", "user"}},
		{args: []string{"---state", S}},
		{args: []string{"-=x"}},
		{args: []string{"--=x"}},
		{args: []string{"-", "accounts"}},
		{args: []string{"--state=" + S, "--", "-x", "y"}},
		{args: []string{"-state=" + S, "role", "-x", "user"}},
		{args: []string{"-state", S, "--", "role", "zed", "user"}},
		{args: []string{"-state", S, "-group", "nogroup", "-accounts-out", O, "-accounts-base", B, "-root-hash", R, "accounts"}, show: files},
		{args: []string{"-state", S, "-user", "u", "-logs", "/x", "-attach-socket", "a", "-pam-socket", "p", "role", "zed", "user"}},
	}
	// the recovery file server's setting (con-tftp)
	J := S + "/recovery.json"
	tftp := func(stdin string, a ...string) step {
		return step{args: append([]string{"-state", S, "tftp"}, a...), stdin: stdin, show: []string{"state/recovery.json"}}
	}
	st = append(st, tftp(""), tftp("", "status"), tftp("", "nonsense"), tftp("", "on", "x"), tftp("", "listen", "eth0", "eth1"),
		tftp("", "status"), tftp("", "listen", "eth2"), tftp("", "listen", "eth0", "eth0"), tftp("", "listen"), tftp("", "listen", "eth1"),
		tftp("", "cap", "64"), tftp("", "cap", "x"), tftp("", "cap", "0"), tftp("", "cap", "5000"), tftp("", "cap"),
		tftp("", "on"), tftp("", "slow", "off"), tftp("", "upload", "on"), tftp("", "upload", "maybe"), tftp("", "sftp", "on"),
		tftp("# none\n\n  "+edKey(5)+" dev \r\n", "sftp-keys"), tftp("nonsense\n", "sftp-keys"),
		tftp("short\nshort\n", "sftp-password"), tftp("long enough\nlong enougj\n", "sftp-password"), tftp("only one line\n", "sftp-password"),
		tftp("", "sftp-password"), tftp("", "list"), tftp("", "rm", "x"), tftp("x", "add", "x"),
		step{args: []string{"-state", S, "recovery-env"}}, step{args: []string{"-state", S, "recovery-env", "x"}},
		// the account: with the users, and without a setting that can be read
		step{args: cmd("accounts"), show: append(files, "out/keys/recovery")},
		tftp("", "sftp", "off"), step{args: cmd("accounts"), show: append(files, "out/keys/recovery")},
		step{acts: []string{put(J, "0600", "{}")}, args: []string{"-state", S, "recovery-env"}},
		step{args: cmd("accounts"), show: files}, tftp("", "on"),
		step{acts: []string{"rm " + J}, args: []string{"-state", S, "recovery-env"}},
		step{args: cmd("passwd", "recovery"), stdin: "x\n"},
		step{acts: []string{"put " + S + "/recovery.json 0600 " + q(`{"size_cap_mib":16,"sftp_enabled":true,"sftp_hash":"`+hashB+`"}`)},
			args: cmd("accounts"), show: files},
		tftp("", "status"),
		// users with the names of the unit's own accounts, one an administrator: left out
		step{acts: []string{"put " + S + "/users.json 0600 " + q(`{"users":[{"name":"amy","hash":"`+hashA+`","role":"admin","uid":2000},`+
			`{"name":"consoled","hash":"`+hashB+`","role":"user","uid":2001},{"name":"sshd","hash":"`+hashB+`","role":"admin","uid":2002}],"next_uid":2003}`)},
			args: cmd("accounts"), show: files},
		step{args: cmd("deluser", "amy")}, step{args: cmd("role", "amy", "user")},
		step{args: cmd("deluser", "sshd"), show: files}, step{args: cmd("deluser", "consoled"), show: files},
		step{args: cmd("deluser", "amy")})
	// what shows and sets the users' ports, the login servers and the passwords for SSH
	A := S + "/aaa.json"
	aaa := func(text string, a ...string) step {
		return step{acts: []string{put(A, "0600", text)}, args: append([]string{"-state", S}, a...), show: []string{"state/aaa.json"}}
	}
	one := func(a ...string) step { return step{args: append([]string{"-state", S}, a...)} }
	st = append(st,
		step{acts: []string{"rm " + S + "/users.json"}, args: []string{"-state", S, "list"}},
		step{acts: []string{put(S+"/users.json", "0600", `{"users":[{"name":"amy","hash":"`+hashA+`","role":"admin","uid":2000},`+
			`{"name":"bartholomew","hash":"`+hashB+`","role":"user","uid":2001,"ports":[1,2,3,7],"watch":[5],"manage":[9,10],"systems":{"101":"use","116":"watch"},"must_change":true},`+
			`{"name":"cy","hash":"`+hashB+`","role":"user","uid":2002,"ports":[],"keys":["`+keyA+`"]}],"next_uid":2003}`)}, args: []string{"-state", S, "list"}},
		one("list", "x"), one("ports"), one("ports", "cy"), one("ports", "amy"), one("ports", "nobody"), one("ports", "nobody", "all"),
		one("ports", "cy", "1-4,9"), one("ports", "cy", "9,1-4,2"), one("ports", "cy", "all"), one("ports", "cy", "none"), one("ports", "amy", "3"),
		one("ports", "cy", "0"), one("ports", "cy", "4-2"), one("ports", "cy", "01"), one("ports", "cy", "49"), one("ports", "cy", "1,"), one("ports", "cy", ""),
		one("ports", "cy", "1, 2"), one("ports", "cy", "1-2-3"), one("ports", "cy", "1", "2"), one("ports", "cy", "48"), one("ports", "cy", "1-48"), one("list"),
		step{args: cmd("keys", "cy", "off"), show: append(files, "out/keys/cy")}, one("keys", "nobody", "off"), one("keys", "cy", "on"),
		step{args: cmd("passwd", "cy"), stdin: "x\n"}, step{args: cmd("passwd", "new"), stdin: "x\n"},
		one("ssh-passwords"), step{args: cmd("ssh-passwords", "off"), show: []string{"out/ssh-passwords"}}, one("ssh-passwords"),
		step{args: cmd("ssh-passwords", "on"), show: []string{"out/ssh-passwords"}}, one("ssh-passwords", "maybe"),
		one("login-servers"), one("login-servers", "off"), one("login-servers", "on"),
		aaa(`{"mode":"radius","servers":["192.0.2.1:1812","192.0.2.2:1812"],"secret":"abc","timeout_s":3}`, "login-servers"), one("login-servers"),
		step{args: []string{"-state", S, "login-servers", "off"}, show: []string{"state/aaa.json"}}, one("login-servers"),
		aaa(`{"mode":"tacacs","servers":["192.0.2.1:300"],"timeout_s":3,"transport":"tls"}`, "login-servers"),
		aaa(`{"mode":"ta`, "login-servers"), aaa(`{"mode":"ta`, "login-servers", "off"),
		one("cert"), one("crypto"), one("crypto", "x"), one("policy", "restart"), one("policy", "restart", "maybe"))
	return st
}

func genTranscript(outDir, bin string) {
	T, err := os.MkdirTemp("", "zztr")
	must(err)
	defer os.RemoveAll(T)
	var b strings.Builder
	b.WriteString("# The Go con-consoled (GOARCH=386) run step by step, umask 022, from a fresh $T.\n")
	b.WriteString("# act ... (put PATH MODE Q, rm PATH, symlink TARGET PATH, link OLD NEW, mkdir PATH MODE,\n")
	b.WriteString("# chmod PATH MODE) / run Q... (the arguments) / stdin Q (or stdinrep Q N Q: Q N times, then Q) / exit N / stderr Q (Go's usage\n")
	b.WriteString("# text is <USAGE>) / file PATH MODE Q | masked PATH MODE Q (crypt hashes as HASH) | nofile PATH / end\n")
	for _, s := range steps() {
		for _, a := range s.acts {
			doAct(T, a)
			fmt.Fprintf(&b, "act\t%s\n", a)
		}
		args := make([]string, len(s.args))
		b.WriteString("run")
		for i, a := range s.args {
			args[i] = strings.ReplaceAll(a, "$T", T)
			fmt.Fprintf(&b, "\t%s", q(a))
		}
		b.WriteString("\n")
		// A long run of one byte at the start: "stdinrep UNIT COUNT REST".
		if n := len(s.stdin) - len(strings.TrimLeft(s.stdin, s.stdin[:min(1, len(s.stdin))])); n >= 1000 {
			fmt.Fprintf(&b, "stdinrep\t%s\t%d\t%s\n", q(s.stdin[:1]), n, q(s.stdin[n:]))
		} else {
			fmt.Fprintf(&b, "stdin\t%s\n", q(s.stdin))
		}
		c := exec.Command(bin, args...)
		c.Stdin = strings.NewReader(s.stdin)
		var e bytes.Buffer
		c.Stderr = &e
		c.Stdout = &e
		err := c.Run()
		code := 0
		if x, ok := err.(*exec.ExitError); ok {
			code = x.ExitCode()
		} else {
			must(err)
		}
		out := strings.ReplaceAll(strings.ReplaceAll(e.String(), goUsage, "<USAGE>"), T, "$T")
		fmt.Fprintf(&b, "exit\t%d\nstderr\t%s\n", code, q(out))
		for _, f := range s.show {
			masked := strings.HasPrefix(f, "masked:")
			f = strings.TrimPrefix(f, "masked:")
			p := filepath.Join(T, f)
			fi, err := os.Lstat(p)
			if err != nil {
				fmt.Fprintf(&b, "nofile\t$T/%s\n", f)
				continue
			}
			data, err := os.ReadFile(p)
			must(err)
			kind, text := "file", string(data)
			if masked {
				kind, text = "masked", mask(text)
			}
			fmt.Fprintf(&b, "%s\t$T/%s\t%04o\t%s\n", kind, f, fi.Mode().Perm(), q(text))
		}
		b.WriteString("end\n")
	}
	writeFile(filepath.Join(outDir, "accounts", "transcript.txt"), b.String(), 0o644)
}

func main() {
	syscall.Umask(0o022)
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: zzaccounts FIXTURES CON-CONSOLED")
		os.Exit(2)
	}
	genWrite(os.Args[1])
	genNotice(os.Args[1])
	genTranscript(os.Args[1], os.Args[2])
}
