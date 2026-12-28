// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The program's talk with a directory, against a small directory of the tests' own whose answers
// can be spoilt at every step. CON_AAA_TLS names the program (console-c: make BUILD/con-aaa-tls);
// the tests open sockets, so they run on the build VM only.

func program(t *testing.T) string {
	t.Helper()
	p := os.Getenv("CON_AAA_TLS")
	if p == "" {
		t.Skip("CON_AAA_TLS names no program")
	}
	return p
}

type person struct {
	dn, pw string
	f      map[string][]string
	groups []string
	hidden bool // the search account may not read the name
}

// What a request is for.
const (
	atTLS      = "starttls"
	atAccount  = "account"
	atSearch   = "search"
	atGroup    = "group"
	atPassword = "password"
)

// directory is an LDAP server. spoil may take a request over: it returns what is sent in place of
// the answer; nil for the real one; cut set: the connection ends after it.
type directory struct {
	t        *testing.T
	addr     string
	cfg      *tls.Config
	starttls bool
	people   []person
	group    *person // OpenLDAP's: the group's own entry
	limit    int     // entries at most, whatever is asked; 0: none

	mu      sync.Mutex
	said    []string // each request: its step, and the name bound or how many names
	conns   int
	spoil   func(step string, id []byte) (send []byte, cut, stall bool)
	accents bool // jose finds josé, as some directories do
	pause   func(step string)
}

const readerDN, readerPW = "cn=reader,dc=example,dc=com", "reader's own"

func (d *directory) seen() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.said)
}

func (d *directory) forget() {
	d.mu.Lock()
	d.said, d.conns = nil, 0
	d.mu.Unlock()
}

func newDirectory(t *testing.T, p pki, starttls bool) *directory {
	t.Helper()
	cert, err := tls.X509KeyPair(p.serverCert, p.serverKey)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	d := &directory{t: t, addr: l.Addr().String(), starttls: starttls,
		cfg: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			d.mu.Lock()
			d.conns++
			d.mu.Unlock()
			go d.serve(c)
		}
	}()
	return d
}

func seq(tag byte, parts ...[]byte) []byte { return berTLV(tag, bytes.Join(parts, nil)) }
func str(s string) []byte                  { return berTLV(4, []byte(s)) }

func message(id []byte, op []byte) []byte { return seq(0x30, berTLV(2, id), op) }

func result(id []byte, tag byte, code int, text string) []byte {
	return message(id, seq(tag, berTLV(10, []byte{byte(code)}), str(""), str(text)))
}

func entry(id []byte, dn string, f map[string][]string) []byte {
	var attrs [][]byte
	for k, vs := range f {
		var vals [][]byte
		for _, v := range vs {
			vals = append(vals, str(v))
		}
		attrs = append(attrs, seq(0x30, str(k), seq(0x31, vals...)))
	}
	return message(id, seq(0x64, str(dn), seq(0x30, attrs...)))
}

func (d *directory) serve(raw net.Conn) {
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(30 * time.Second))
	var c net.Conn = raw
	if !d.starttls {
		c = tls.Server(raw, d.cfg)
	}
	for {
		b, err := readMessage(c)
		if err != nil {
			return
		}
		top, _ := split(b)
		parts, _ := split(top[0].body)
		id, op := parts[0].body, parts[1]
		step, note := d.what(op)
		if step == "" {
			return // unbind
		}
		d.mu.Lock()
		d.said = append(d.said, strings.TrimSpace(step+" "+note))
		spoil, pause := d.spoil, d.pause
		d.mu.Unlock()
		if pause != nil {
			pause(step)
		}
		var send []byte
		cut, stall := false, false
		if spoil != nil {
			send, cut, stall = spoil(step, id)
		}
		if send == nil && !cut && !stall {
			send = d.answer(step, id, op)
		}
		c.Write(send)
		if stall {
			io.Copy(io.Discard, c)
			return
		}
		if cut {
			return
		}
		if step == atTLS {
			c = tls.Server(raw, d.cfg)
		}
	}
}

func readMessage(c io.Reader) ([]byte, error) {
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil {
		return nil, err
	}
	n := int(b[1])
	if n > 127 {
		more := make([]byte, n-128)
		if _, err := io.ReadFull(c, more); err != nil {
			return nil, err
		}
		b, n = append(b, more...), 0
		for _, x := range more {
			n = n<<8 | int(x)
		}
	}
	rest := make([]byte, n)
	_, err := io.ReadFull(c, rest)
	return append(b, rest...), err
}

func (d *directory) what(op tree) (step, note string) {
	p, _ := split(op.body)
	switch op.tag {
	case 0x77:
		return atTLS, ""
	case 0x60:
		if string(p[1].body) == readerDN {
			return atAccount, ""
		}
		return atPassword, string(p[1].body)
	case 0x63:
		if len(p[0].body) > 0 && p[6].tag == 0xa1 && d.group != nil && string(p[0].body) == d.group.dn ||
			bytes.Contains(op.body, []byte("memberOf")) {
			return atGroup, ""
		}
		return atSearch, ""
	}
	return "", ""
}

func (d *directory) answer(step string, id []byte, op tree) []byte {
	p, _ := split(op.body)
	switch step {
	case atTLS:
		return result(id, 0x78, 0, "")
	case atAccount:
		if string(p[2].body) != readerPW {
			return result(id, 0x61, 49, "80090308: LdapErr: DSID-0C090447, comment: AcceptSecurityContext error, data 52e, v3839\x00")
		}
		return result(id, 0x61, 0, "")
	case atPassword:
		for _, e := range d.people {
			if e.dn == string(p[1].body) && e.pw != "" && e.pw == string(p[2].body) {
				return result(id, 0x61, 0, "")
			}
		}
		return result(id, 0x61, 49, "data 52e")
	}
	most := 0
	for _, b := range p[3].body {
		most = most<<8 | int(b)
	}
	if d.limit != 0 && (most == 0 || d.limit < most) {
		most = d.limit
	}
	all := d.people
	if step == atGroup && d.group != nil {
		all = []person{*d.group}
	}
	base := string(p[0].body)
	want, _ := split(p[7].body)
	var out []byte
	n := 0
	for _, e := range all {
		if p[1].body[0] == 0 && e.dn != base || !d.fits(e, p[6]) {
			continue
		}
		if n++; most != 0 && n > most {
			return append(out, result(id, 0x65, 4, "")...)
		}
		f := map[string][]string{}
		for _, w := range want {
			for k, v := range e.f {
				if strings.EqualFold(k, string(w.body)) {
					f[k] = v
				}
			}
		}
		if e.hidden {
			delete(f, "uid")
			delete(f, "sAMAccountName")
		}
		out = append(out, entry(id, e.dn, f)...)
	}
	if p[1].body[0] == 0 && n == 0 && d.group == nil {
		return result(id, 0x65, 0, "") // the base itself
	}
	return append(out, result(id, 0x65, 0, "")...)
}

var plainLetters = strings.NewReplacer("é", "e", "É", "e", "ö", "o")

func (d *directory) same(a, b string) bool {
	if d.accents {
		a, b = plainLetters.Replace(a), plainLetters.Replace(b)
	}
	return strings.EqualFold(a, b)
}

func (d *directory) fits(e person, f tree) bool {
	p, _ := split(f.body)
	switch f.tag {
	case 0xa0:
		return !slices.ContainsFunc(p, func(x tree) bool { return !d.fits(e, x) })
	case 0xa1:
		return slices.ContainsFunc(p, func(x tree) bool { return d.fits(e, x) })
	case 0xa2:
		return !d.fits(e, p[0])
	case 0x87:
		return true
	case 0xa9, 0xa3:
		name, value := string(p[len(p)-2].body), string(p[len(p)-1].body)
		if strings.EqualFold(name, "memberOf") {
			return slices.Contains(e.groups, value)
		}
		if strings.EqualFold(name, "objectClass") || strings.EqualFold(name, "objectCategory") {
			return true
		}
		for k, vs := range e.f {
			if strings.EqualFold(k, name) && slices.ContainsFunc(vs, func(v string) bool { return d.same(v, value) }) {
				return true
			}
		}
	}
	return false
}

// ---- the people ----

const testGroup = "cn=console,dc=example,dc=com"

// nameField is the field beside {user} in the ready-made filter.
func nameField(kind string) string {
	if kind == KindAD {
		return "sAMAccountName"
	}
	return "uid"
}

func keyOf(n int) string {
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), bytes.Repeat([]byte{byte(n), byte(n >> 8)}, 16)...))
}

func somebody(kind, name, pw string, n int) person {
	p := person{dn: "cn=" + name + ",dc=example,dc=com", pw: pw, groups: []string{testGroup},
		f: map[string][]string{nameField(kind): {name}, LDAPPreset(kind).KeyField: {keyOf(n)}}}
	switch kind {
	case KindAD:
		p.f["userAccountControl"], p.f["accountExpires"] = []string{"512"}, []string{"0"}
	case KindIPA:
		p.f["krbPrincipalName"] = []string{name + "@EXAMPLE.COM"}
	}
	return p
}

func (p *person) disable(kind string) {
	if kind == KindAD {
		p.f["userAccountControl"] = []string{"514"}
	} else {
		p.f["nsAccountLock"] = []string{"TRUE"}
	}
}

func talkConfig(kind string, ds ...*directory) Config {
	l := LDAPPreset(kind)
	l.Account, l.Password, l.Base, l.Keys = readerDN, readerPW, "dc=example,dc=com", true
	if l.KeyField == "" {
		l.KeyField = "sshPublicKey"
	}
	l.Encryption = "ldaps"
	if ds[0].starttls {
		l.Encryption = "starttls"
	}
	c := Config{Mode: "ldap", TimeoutS: 2, LDAP: &l}
	for _, d := range ds {
		c.Servers = append(c.Servers, d.addr)
	}
	return c
}

func askLDAP(t *testing.T, question []byte, round bool, names ...string) ldapAnswer {
	t.Helper()
	out, code := askRaw(t, question, round, program(t))
	if code != 0 {
		t.Fatalf("the program ended with %d", code)
	}
	a, err := readLDAPAnswer(out, round, names)
	if err != nil {
		t.Fatalf("%v: %q", err, out)
	}
	return a
}

func askRaw(t *testing.T, question []byte, round bool, argv ...string) ([]byte, int) {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), 60*time.Second)
	defer stop()
	arg := "ldap-login"
	if round {
		arg = "ldap-round"
	}
	cmd := exec.CommandContext(ctx, argv[0], append(argv[1:], arg)...)
	cmd.Stdin = bytes.NewReader(question)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err := cmd.Run()
	if stderr.Len() != 0 {
		t.Errorf("on stderr: %s", stderr.String())
	}
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		t.Fatal(err)
	}
	return out.Bytes(), cmd.ProcessState.ExitCode()
}

// alone is a login's or a round's one person, or nobody.
func (a ldapAnswer) alone() (p ldapPerson) {
	if len(a.People) == 1 {
		p = a.People[0]
	}
	return p
}

func login(t *testing.T, c Config, p pki, user, pw string) ldapAnswer {
	t.Helper()
	return askLDAP(t, must(forCA(c, p.caPEM).ldapLogin(user, pw, true, false, p.caPEM)), false, user)
}

func round(t *testing.T, c Config, p pki, seen bool, names ...string) ldapAnswer {
	t.Helper()
	return askLDAP(t, must(forCA(c, p.caPEM).ldapRound(names, func(string) bool { return seen }, false, p.caPEM)), true, names...)
}

func (a ldapAnswer) short() string {
	w := ""
	if len(a.People) == 1 {
		w = " " + a.People[0].Word
	}
	for _, s := range a.Servers {
		w += " " + s.Word
	}
	return string(a.Kind) + w
}

func want(t *testing.T, what string, a ldapAnswer, short string) {
	t.Helper()
	if got := a.short(); got != short {
		t.Errorf("%s: %q, want %q (%s; %+v)", what, got, short, a.Text, a.Servers)
	}
}

// ---- tests ----

func TestLDAPTalkLogin(t *testing.T) {
	program(t)
	p := newPKI(t)
	for _, kind := range []string{KindAD, KindIPA, KindOpenLDAP} {
		for _, start := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s starttls=%v", kind, start), func(t *testing.T) {
				d := newDirectory(t, p, start)
				bob, eve, out := somebody(kind, "bob", "right", 1), somebody(kind, "eve", "right", 2), somebody(kind, "out", "right", 3)
				eve.disable(kind)
				out.groups = nil
				d.people = []person{bob, eve, out, somebody(kind, "two", "right", 4), somebody(kind, "Two", "right", 5)}
				d.people[4].dn = "cn=other,dc=example,dc=com"
				c := talkConfig(kind, d)
				c.LDAP.Group = testGroup
				if kind == KindOpenLDAP {
					d.group = &person{dn: testGroup, f: map[string][]string{"member": {bob.dn, d.people[3].dn}}}
				}
				if err := c.Validate(); err != nil {
					t.Fatal(err)
				}
				a := login(t, c, p, "bob", "right")
				want(t, "right", a, "Y ok ok")
				if a.DN != bob.dn || a.Server != d.addr || !slices.Equal(a.alone().Keys, []string{keyOf(1)}) {
					t.Errorf("%+v", a)
				}
				wantSaid := []string{atAccount, atSearch, atGroup, atPassword + " " + bob.dn}
				if start {
					wantSaid = append([]string{atTLS}, wantSaid...)
				}
				if got := d.seen(); !slices.Equal(got, wantSaid) {
					t.Errorf("asked %q, want %q", got, wantSaid)
				}
				want(t, "capitals", login(t, c, p, "bob", "Right"), "N password ok")
				want(t, "disabled", login(t, c, p, "eve", "right"), "N disabled ok")
				want(t, "group", login(t, c, p, "out", "right"), "N group ok")
				want(t, "several", login(t, c, p, "two", "right"), "N several ok")
				want(t, "nobody", login(t, c, p, "nobody", "right"), "N notfound ok")

				// a test says of each line whether it is in order, the log only what is wrong
				a = askLDAP(t, must(forCA(c, p.caPEM).ldapLogin("eve", "right", true, true, p.caPEM)), false, "eve")
				if a.Text != "the account is disabled" || !slices.Contains(a.Steps, ldapStep{"-", a.Text}) {
					t.Errorf("disabled: %q, steps %q", a.Text, a.Steps)
				}

				// a disabled person's keys do not work, a wrong password does not touch them
				if a := login(t, c, p, "eve", "right"); len(a.alone().Keys) != 0 {
					t.Error("keys of a disabled person")
				}
				if a := login(t, c, p, "bob", "wrong"); len(a.alone().Keys) != 1 {
					t.Error("no keys with a wrong password")
				}

				// nobody's password is tried for a user the unit has not
				d.forget()
				want(t, "unknown", askLDAP(t, must(forCA(c, p.caPEM).ldapLogin("bob", "right", false, false, p.caPEM)), false, "bob"), "N unknown ok")
				if s := strings.Join(d.seen(), " "); strings.Contains(s, atPassword) {
					t.Errorf("a password was tried: %s", s)
				}

				// a test, with and without a password
				a = askLDAP(t, must(forCA(c, p.caPEM).ldapLogin("bob", "right", true, true, p.caPEM)), false, "bob")
				want(t, "test", a, "Y ok ok")
				if len(a.Steps) < 4 || a.Steps[0] != (ldapStep{"+", "bob: found once"}) || a.Steps[len(a.Steps)-1] != (ldapStep{"+", "the password is right"}) {
					t.Errorf("steps %q", a.Steps)
				}
				a = askLDAP(t, must(forCA(c, p.caPEM).ldapLogin("bob", "", true, true, p.caPEM)), false, "bob")
				want(t, "test without a password", a, "N untested ok")
			})
		}
	}
}

// A name without a password proves nothing (RFC 4513, 5.1.2): not sent, not answered.
func TestLDAPTalkEmptyPassword(t *testing.T) {
	prog := program(t)
	p := newPKI(t)
	d := newDirectory(t, p, false)
	d.people = []person{somebody(KindIPA, "bob", "right", 1)}
	c := talkConfig(KindIPA, d)
	f := c.ldapSetting(loginServers) // Go's own end refuses it
	f.put("bob", "", "1", "")
	out, code := askRaw(t, must(f.end(p.caPEM)), false, prog)
	if len(out) != 0 || code == 0 || d.conns != 0 {
		t.Errorf("answer %q, code %d, %d connections", out, code, d.conns)
	}
	// and an entry without a full name is one that cannot be used
	d.people[0].dn = ""
	want(t, "no full name", login(t, c, p, "bob", "right"), "N entry ok")
	for _, s := range d.seen() {
		if strings.HasPrefix(s, atPassword) {
			t.Error("a bind without a name was sent")
		}
	}
}

// Each code from 0 to 80 (and an unknown one) at each step: the table of the design, section 3.
func TestLDAPTalkCodes(t *testing.T) {
	program(t)
	p := newPKI(t)
	d := newDirectory(t, p, true)
	bob := somebody(KindOpenLDAP, "bob", "right", 1)
	d.people = []person{bob}
	d.group = &person{dn: testGroup, f: map[string][]string{"member": {bob.dn}}}
	c := talkConfig(KindOpenLDAP, d)
	c.LDAP.Group = testGroup
	refused := []int{7, 8, 13, 19, 32, 34, 48, 49, 50, 53}
	for _, step := range []string{atTLS, atAccount, atSearch, atGroup, atPassword} {
		tag := map[string]byte{atTLS: 0x78, atAccount: 0x61, atSearch: 0x65, atGroup: 0x65, atPassword: 0x61}[step]
		for code := range 82 {
			if code == 81 {
				code = 118
			}
			d.mu.Lock()
			d.spoil = func(at string, id []byte) ([]byte, bool, bool) {
				if at != step {
					return nil, false, false
				}
				return result(id, tag, code, "said"), false, false
			}
			d.mu.Unlock()
			w := ""
			switch busy := code == 51 || code == 52; {
			case step == atTLS && code != 0:
				w = "U error"
			case step == atAccount && slices.Contains(refused, code):
				w = "U refused"
			case step == atSearch && code == 0:
				w = "N notfound ok"
			case step == atPassword && code == 0 || code == 0 && step != atGroup:
				w = "Y ok ok"
			case step == atGroup && code == 0:
				w = "N group ok"
			case step == atGroup || step == atPassword && busy:
				w = "N late ok"
			case step == atPassword:
				w = "N password ok"
			case busy:
				w = "U silent"
			default:
				w = "U error"
			}
			want(t, fmt.Sprintf("%s, code %d", step, code), login(t, c, p, "bob", "right"), w)
		}
	}
	// the end of the search after the entry has come: the line is crossed
	for code := range 82 {
		d.mu.Lock()
		d.spoil = func(at string, id []byte) ([]byte, bool, bool) {
			if at != atSearch {
				return nil, false, false
			}
			return append(entry(id, bob.dn, bob.f), result(id, 0x65, code, "said")...), false, false
		}
		d.mu.Unlock()
		w := "N late ok"
		if code == 0 {
			w = "Y ok ok"
		}
		want(t, fmt.Sprintf("after the entry, code %d", code), login(t, c, p, "bob", "right"), w)
	}
}

// The connection cut, silent, or full of nonsense at each step.
func TestLDAPTalkCuts(t *testing.T) {
	program(t)
	p := newPKI(t)
	d := newDirectory(t, p, true)
	bob := somebody(KindOpenLDAP, "bob", "right", 1)
	d.people = []person{bob}
	d.group = &person{dn: testGroup, f: map[string][]string{"member": {bob.dn}}}
	c := talkConfig(KindOpenLDAP, d)
	c.LDAP.Group = testGroup
	c.TimeoutS = 1
	bobs := func(id []byte) []byte { return entry(id, bob.dn, bob.f) }
	type spoilt struct {
		what       string
		send       func(id []byte) []byte
		cut, stall bool
	}
	rows := []spoilt{
		{"cut", func([]byte) []byte { return nil }, true, false},
		{"silent", func([]byte) []byte { return nil }, false, true},
		{"nonsense", func([]byte) []byte { return []byte("HTTP/1.1 400 Bad Request\r\n\r\n") }, true, false},
		{"another's number", func([]byte) []byte { return result([]byte{99}, 0x65, 0, "") }, true, false},
		{"notice of disconnection", func([]byte) []byte { return result([]byte{0}, 0x78, 52, "going down") }, true, false},
		{"half a message", func(id []byte) []byte { return result(id, 0x65, 0, "")[:6] }, true, false},
		{"a length of 4 GB", func([]byte) []byte { return []byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 2, 1} }, true, false},
		{"no definite length", func([]byte) []byte { return []byte{0x30, 0x80, 2, 1, 1, 0, 0} }, true, false},
	}
	run := func(step, w string, s spoilt) {
		t.Helper()
		d.mu.Lock()
		d.spoil = func(at string, id []byte) ([]byte, bool, bool) {
			if at != step {
				return nil, false, false
			}
			return s.send(id), s.cut, s.stall
		}
		d.mu.Unlock()
		want(t, step+": "+s.what, login(t, c, p, "bob", "right"), w)
	}
	for _, s := range rows {
		run(atTLS, "U silent", s)
		run(atAccount, "U silent", s)
		run(atSearch, "U silent", s)
		run(atGroup, "N late ok", s)
		run(atPassword, "N late ok", s)
	}
	// bytes in clear behind the answer to StartTLS
	run(atTLS, "U silent", spoilt{"clear bytes", func(id []byte) []byte {
		return append(result(id, 0x78, 0, ""), result([]byte{2}, 0x61, 0, "")...)
	}, false, false})
	// the entry has begun
	run(atSearch, "N late ok", spoilt{"cut after the entry", bobs, true, false})
	run(atSearch, "N late ok", spoilt{"cut in the entry", func(id []byte) []byte { b := bobs(id); return b[:len(b)-9] }, true, false})
	odd := func(id []byte) []byte { // its number with a length of two bytes
		m, _ := split(bobs(id))
		parts, _ := split(m[0].body)
		return seq(0x30, []byte{2, 0x81, byte(len(id))}, id, berTLV(parts[1].tag, parts[1].body))
	}
	run(atSearch, "N late ok", spoilt{"cut after an entry with an odd number", odd, true, false})
	run(atSearch, "N late ok", spoilt{"cut in an entry with an odd number", func(id []byte) []byte { return odd(id)[:40] }, true, false})
	run(atSearch, "N late ok", spoilt{"silent in the entry", func(id []byte) []byte { return bobs(id)[:40] }, false, true})
	run(atSearch, "N several ok", spoilt{"entries without end", func(id []byte) []byte { return bytes.Repeat(bobs(id), 200) }, false, true})
	run(atSearch, "U silent", spoilt{"references without end", func(id []byte) []byte {
		return bytes.Repeat(message(id, seq(0x73, str("ldap://127.0.0.1/"))), 200)
	}, false, true})
}

// The servers in order; a refused search account ends it; none of the unit's own wants is silence.
func TestLDAPTalkServers(t *testing.T) {
	program(t)
	p := newPKI(t)
	one, two := newDirectory(t, p, false), newDirectory(t, p, false)
	two.people = []person{somebody(KindAD, "bob", "right", 1)}
	c := talkConfig(KindAD, one, two)
	drop := func(string, []byte) ([]byte, bool, bool) { return nil, true, false }
	one.spoil = drop
	a := login(t, c, p, "bob", "right")
	want(t, "the second", a, "Y ok silent ok")
	if a.Server != two.addr {
		t.Errorf("answered by %s", a.Server)
	}
	a = round(t, c, p, true, "bob")
	want(t, "a round at the second", a, "D ok silent ok")
	two.spoil = drop
	want(t, "none", login(t, c, p, "bob", "right"), "U silent silent")

	one.spoil, two.spoil = nil, nil
	two.forget()
	c.LDAP.Password = "old"
	a = login(t, c, p, "bob", "right")
	want(t, "a wrong search password", a, "U refused-wrong")
	if len(two.seen()) != 0 {
		t.Error("the refused password was tried at the second server")
	}
	want(t, "a round with it", round(t, c, p, true, "bob"), "U refused-wrong")
	want(t, "TLS alone", askLDAP(t, must(forCA(c, p.caPEM).ldapRound(nil, nil, true, p.caPEM)), true), "D ok")
	if s := two.seen(); len(s) != 0 {
		t.Errorf("asked: %q", s)
	}
	one.spoil = func(at string, id []byte) ([]byte, bool, bool) {
		return result(id, 0x61, 49, "AcceptSecurityContext error, data 775, v3839"), false, false
	}
	want(t, "locked", login(t, c, p, "bob", "right"), "U refused-locked")
	one.spoil = nil
	c.LDAP.Password = readerPW

	// the certificate
	c.ServerName = "other.test"
	want(t, "another name", login(t, c, p, "bob", "right"), "U silent silent")
	c.ServerName = "aaa.test"
	want(t, "its name", login(t, c, p, "bob", "right"), "N notfound ok")
	want(t, "another CA", login(t, c, newPKI(t), "bob", "right"), "U silent silent")
	want(t, "no CA", askLDAP(t, must(forCA(c, []byte("none")).ldapLogin("bob", "right", true, false, []byte("none"))), false, "bob"), "E")
	want(t, "the background's look", askLDAP(t, must(forCA(c, p.caPEM).ldapRound(nil, nil, false, p.caPEM)), true), "D ok")
}

// Whose entry: the field beside {user} says it, and nothing else.
func TestLDAPTalkWhose(t *testing.T) {
	program(t)
	p := newPKI(t)
	d := newDirectory(t, p, false)
	jose := somebody(KindOpenLDAP, "jose", "right", 1)
	jose.f["uid"] = []string{"josé"}
	d.people, d.accents = []person{jose}, true
	c := talkConfig(KindOpenLDAP, d)
	want(t, "an accent", login(t, c, p, "jose", "right"), "N notfound ok")
	d.people = append(d.people, somebody(KindOpenLDAP, "other", "right", 2))
	d.people[1].f["uid"] = []string{"else", "JOSE"}
	d.spoil = func(at string, id []byte) ([]byte, bool, bool) {
		if at != atSearch {
			return nil, false, false
		}
		f := map[string][]string{"userid": {"jose"}}
		return append(entry(id, jose.dn, f), result(id, 0x65, 0, "")...), false, false
	}
	want(t, "the field under another name", login(t, c, p, "jose", "right"), "N field ok")

	// Two entries fit, and one does not show its name: the directory said two.
	for _, kind := range []string{KindAD, KindIPA, KindOpenLDAP} {
		for _, first := range []bool{false, true} {
			d := newDirectory(t, p, false)
			d.people = []person{somebody(kind, "bob", "right", 1), somebody(kind, "bob", "his", 2), somebody(kind, "eve", "right", 3)}
			d.people[1].dn, d.people[1].hidden = "cn=bob,ou=narrow,dc=example,dc=com", true
			if first {
				d.people[0], d.people[1] = d.people[1], d.people[0]
			}
			c := talkConfig(kind, d)
			for _, pw := range []string{"right", "his"} {
				a := login(t, c, p, "bob", pw)
				want(t, "one of two without its name", a, "N several ok")
				if len(a.alone().Keys) != 0 {
					t.Error("keys of one of two")
				}
			}
			want(t, "alone in a round", round(t, c, p, true, "bob"), "D several ok")
			a := round(t, c, p, true, "bob", "eve")
			want(t, "in a batch", a.only("bob"), "D several ok")
			want(t, "beside it", a.only("eve"), "D ok ok")
		}
	}
}

// One person's huge entry is his own trouble, at a login and in a batch.
func TestLDAPTalkHuge(t *testing.T) {
	program(t)
	p := newPKI(t)
	for _, size := range []int{200 << 10, 1100 << 10} {
		d := newDirectory(t, p, false)
		var names []string
		for i := range 45 {
			n := "user" + strconv.Itoa(i)
			names = append(names, n)
			d.people = append(d.people, somebody(KindIPA, n, "right", i))
		}
		d.people[23].f["ipaSshPubKey"] = []string{strings.Repeat("k", size)}
		c := talkConfig(KindIPA, d)
		a := login(t, c, p, "user23", "right")
		want(t, "his login", a, "N entry ok")
		want(t, "another's", login(t, c, p, "user22", "right"), "Y ok ok")
		a = round(t, c, p, true, names...)
		if a.Kind != 'D' {
			t.Fatalf("%d: %c %s %+v", size, a.Kind, a.Text, a.Servers)
		}
		for _, x := range a.People {
			w := "ok"
			if x.Name == "user23" {
				w = "entry"
			}
			if x.Word != w || (w == "ok") != (len(x.Keys) == 1) {
				t.Errorf("%d: %s is %s with %d keys", size, x.Name, x.Word, len(x.Keys))
			}
		}
	}
}

// Many huge entries: what is read past them has an end, too, and the round goes on.
func TestLDAPTalkManyHuge(t *testing.T) {
	program(t)
	p := newPKI(t)
	d := newDirectory(t, p, false)
	var names []string
	for i := range 8 {
		n := "user" + strconv.Itoa(i)
		names = append(names, n)
		d.people = append(d.people, somebody(KindIPA, n, "right", i))
		if i < 6 {
			d.people[i].f["ipaSshPubKey"] = []string{strings.Repeat("k", 900<<10)}
		}
	}
	a := round(t, talkConfig(KindIPA, d), p, true, names...)
	want(t, "round", ldapAnswer{Kind: a.Kind}, "D")
	for i, n := range names {
		w := map[bool]string{true: "entry", false: "ok"}[i < 6]
		if x := a.only(n).alone(); x.Word != w {
			t.Errorf("%s: %q, want %s", n, x.Word, w)
		}
	}
	if d.conns < 2 {
		t.Error("over 4 MiB were read past on one connection")
	}
}

// The child does not outlive the program.
func TestLDAPTalkKilled(t *testing.T) {
	prog := program(t)
	p := newPKI(t)
	d := newDirectory(t, p, true)
	there := make(chan struct{})
	d.pause = func(string) { close(there); time.Sleep(5 * time.Second) }
	c := talkConfig(KindAD, d)
	c.TimeoutS = 10
	cmd := exec.Command(prog, "ldap-round")
	cmd.Stdin = bytes.NewReader(must(forCA(c, p.caPEM).ldapRound([]string{"bob"}, func(string) bool { return true }, false, p.caPEM)))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-there:
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
		t.Fatal("the program asked nothing")
	}
	child := ""
	all, _ := filepath.Glob("/proc/[0-9]*/status")
	for _, f := range all {
		if st, _ := os.ReadFile(f); strings.Contains(string(st), fmt.Sprintf("\nPPid:\t%d\n", cmd.Process.Pid)) {
			child = f
		}
	}
	if child == "" {
		t.Error("no child was there")
	}
	cmd.Process.Kill()
	cmd.Wait()
	time.Sleep(500 * time.Millisecond)
	if st, err := os.ReadFile(child); err == nil && strings.Contains(string(st), filepath.Base(prog)) && !strings.Contains(string(st), "State:\tZ") {
		t.Error("the child lives on")
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// What is too long, or has a NUL in it, is refused on both ends: the lengths on the wire have
// 16 bits, and what lies behind a length that wrapped would be read as the next fields.
func TestLDAPTalkLimits(t *testing.T) {
	prog := program(t)
	p := newPKI(t)
	d := newDirectory(t, p, false)
	c := talkConfig(KindIPA, d)
	for _, x := range [][2]string{{strings.Repeat("u", 65), "right"}, {"bob", strings.Repeat("p", 257)}, {"b\x00b", "right"}, {"bob", "a\x00b"}, {"", "right"}} {
		f := c.ldapSetting(loginServers)
		f.put(x[0], x[1], "1", "")
		out, code := askRaw(t, must(f.end(p.caPEM)), false, prog)
		if len(out) != 0 || code == 0 {
			t.Errorf("user of %d, password of %d bytes: answer %q, code %d", len(x[0]), len(x[1]), out, code)
		}
	}
	if d.conns != 0 {
		t.Error("the directory was asked")
	}
	d.people = []person{somebody(KindIPA, strings.Repeat("u", 64), strings.Repeat("p", 256), 1)}
	want(t, "the longest", login(t, c, p, strings.Repeat("u", 64), strings.Repeat("p", 256)), "Y ok ok")
}

// A batch says of each what a question for him alone says.
func TestLDAPTalkBatches(t *testing.T) {
	program(t)
	p := newPKI(t)
	for _, kind := range []string{KindAD, KindIPA, KindOpenLDAP} {
		for _, group := range []bool{false, true} {
			for _, limit := range []int{0, 7} {
				d := newDirectory(t, p, false)
				d.accents, d.limit = true, limit
				var names []string
				members := []string{}
				for i := range 200 {
					n := fmt.Sprintf("u%03d", i)
					names = append(names, n)
					x := somebody(kind, n, "right", i)
					field := nameField(kind)
					switch i % 25 {
					case 3:
						x.f[field] = []string{strings.ToUpper(n)}
					case 5:
						continue // not there
					case 7: // twice
						y := somebody(kind, n, "right", i)
						y.dn = "cn=again" + n + ",dc=example,dc=com"
						d.people = append(d.people, y)
					case 9: // and has the name of the one after the next, too
						x.f[field] = []string{n, fmt.Sprintf("u%03d", i+2)}
					case 11:
						continue // his name is in the entry of the case above
					case 13:
						x.disable(kind)
					case 15:
						x.groups = nil
					case 17:
						delete(x.f, field) // the server finds it and does not say why
						x.f["other"] = []string{n}
					case 19:
						x.f[LDAPPreset(kind).KeyField] = nil
					case 21:
						x.f[LDAPPreset(kind).KeyField] = []string{strings.Repeat("k", 5000), keyOf(i), "from=\"10.0.0.1\" " + keyOf(1)}
					}
					if x.groups != nil {
						members = append(members, x.dn)
					}
					d.people = append(d.people, x)
				}
				// an accent: found for u001, but not his
				accent := somebody(kind, "é", "right", 1)
				accent.f[nameField(kind)] = []string{"éve"}
				d.people = append(d.people, accent)
				names = append(names, "eve")
				c := talkConfig(kind, d)
				if group {
					c.LDAP.Group = testGroup
					if kind == KindOpenLDAP {
						d.group = &person{dn: testGroup, f: map[string][]string{"member": members}}
					}
				}
				batch := round(t, c, p, false, names...)
				if batch.Kind != 'D' {
					t.Fatalf("%s: %c %s", kind, batch.Kind, batch.Text)
				}
				searches := 0
				for _, s := range d.seen() {
					if s == atSearch {
						searches++
					}
				}
				t.Logf("%s, group %v, limit %d: %d searches", kind, group, limit, searches)
				words := map[string]int{}
				got := map[string]ldapPerson{}
				for _, x := range batch.People {
					got[x.Name] = x
					words[x.Word]++
				}
				t.Log(words)
				for _, n := range names {
					one := round(t, c, p, false, n).alone()
					if fmt.Sprintf("%+v", one) != fmt.Sprintf("%+v", got[n]) {
						t.Errorf("%s, group %v, limit %d, %s: alone %+v, in a batch %+v", kind, group, limit, n, one, got[n])
					}
					if limit != 0 {
						continue
					}
					if l := login(t, c, p, n, "right"); l.alone().Word != one.Word {
						t.Errorf("%s: a login says %s, a round %s", n, l.alone().Word, one.Word)
					}
				}
			}
		}
	}
}

// With Active Directory and FreeIPA the group's batch compares the full name, not only the name.
func TestLDAPTalkGroupOther(t *testing.T) {
	program(t)
	p := newPKI(t)
	d := newDirectory(t, p, false)
	bob := somebody(KindAD, "bob", "right", 1)
	d.people = []person{bob}
	d.spoil = func(at string, id []byte) ([]byte, bool, bool) {
		if at != atGroup {
			return nil, false, false
		}
		return append(entry(id, "cn=bob,ou=other,dc=example,dc=com", bob.f), result(id, 0x65, 0, "")...), false, false
	}
	c := talkConfig(KindAD, d)
	c.LDAP.Group = testGroup
	want(t, "login", login(t, c, p, "bob", "right"), "N group ok")
	want(t, "round", round(t, c, p, true, "bob", "eve").only("bob"), "D group ok")

	// What is wrong with the group's answer is no "not in the group".
	for _, x := range []struct {
		word string
		send func(id []byte) []byte
	}{
		{"entry", func(id []byte) []byte {
			f := map[string][]string{"sAMAccountName": {strings.Repeat("k", 100<<10)}}
			return append(entry(id, bob.dn, f), result(id, 0x65, 0, "")...)
		}},
		{"field", func(id []byte) []byte { return append(entry(id, bob.dn, nil), result(id, 0x65, 0, "")...) }},
		{"several", func(id []byte) []byte {
			e := entry(id, "cn=x", bob.f)
			return slices.Concat(e, e, result(id, 0x65, 4, ""))
		}},
	} {
		d.spoil = func(at string, id []byte) ([]byte, bool, bool) {
			if at != atGroup {
				return nil, false, false
			}
			return x.send(id), false, false
		}
		want(t, "login, group: "+x.word, login(t, c, p, "bob", "right"), "N "+x.word+" ok")
		want(t, "round, group: "+x.word, round(t, c, p, true, "bob"), "D "+x.word+" ok")
		want(t, "batch, group: "+x.word, round(t, c, p, true, "bob", "eve").only("bob"), "D "+x.word+" ok")
	}
}

func (a ldapAnswer) only(name string) ldapAnswer {
	a.People = slices.DeleteFunc(slices.Clone(a.People), func(p ldapPerson) bool { return p.Name != name })
	return a
}

// A server cannot send the unit elsewhere.
func TestLDAPTalkReferrals(t *testing.T) {
	program(t)
	p := newPKI(t)
	d, trap := newDirectory(t, p, false), newDirectory(t, p, false)
	bob := somebody(KindAD, "bob", "right", 1)
	d.people = []person{bob}
	ref := "ldaps://" + trap.addr + "/dc=example,dc=com"
	c := talkConfig(KindAD, d)
	d.spoil = func(at string, id []byte) ([]byte, bool, bool) {
		if at != atSearch {
			return nil, false, false
		}
		r := message(id, seq(0x73, str(ref)))
		return slices.Concat(r, entry(id, bob.dn, bob.f), r, result(id, 0x65, 0, "")), false, false
	}
	want(t, "references", login(t, c, p, "bob", "right"), "Y ok ok")
	for _, step := range []string{atAccount, atSearch, atPassword} {
		d.spoil = func(at string, id []byte) ([]byte, bool, bool) {
			if at != step {
				return nil, false, false
			}
			tag := map[string]byte{atAccount: 0x61, atSearch: 0x65, atPassword: 0x61}[step]
			return message(id, seq(tag, berTLV(10, []byte{10}), str(""), str(""), seq(0xa3, str(ref)))), false, false
		}
		w := map[string]string{atAccount: "U error", atSearch: "U error", atPassword: "N password ok"}[step]
		want(t, "a referral at "+step, login(t, c, p, "bob", "right"), w)
	}
	trap.mu.Lock()
	defer trap.mu.Unlock()
	if trap.conns != 0 {
		t.Errorf("%d connections to the server it was referred to", trap.conns)
	}
}

// Without the fence nothing is asked. CON_NOFENCE names console-c/aaa/tests/nofence.
func TestLDAPTalkNoFence(t *testing.T) {
	prog, no := program(t), os.Getenv("CON_NOFENCE")
	if no == "" {
		t.Skip("CON_NOFENCE names no program")
	}
	p := newPKI(t)
	for _, start := range []bool{false, true} {
		d := newDirectory(t, p, start)
		d.people = []person{somebody(KindAD, "bob", "right", 1)}
		c := talkConfig(KindAD, d)
		out, code := askRaw(t, must(forCA(c, p.caPEM).ldapLogin("bob", "right", true, false, p.caPEM)), false, no, prog)
		a, err := readLDAPAnswer(out, false, []string{"bob"})
		if err != nil || code != 0 || a.short() != "B error" || len(d.seen()) != 0 {
			t.Errorf("%q, %v, code %d; asked %q", a.short(), err, code, d.seen())
		}
	}
}

// The process that reads the directory's bytes is fenced, and has open what it needs and no more;
// what both take in RAM is logged. The program lets nobody but root look at it: with sudo.
func TestLDAPTalkFenced(t *testing.T) {
	prog := program(t)
	p := newPKI(t)
	d := newDirectory(t, p, true)
	d.people = []person{somebody(KindAD, "bob", "right", 1)}
	c := talkConfig(KindAD, d)
	c.TimeoutS = 10
	looked := map[string]bool{}
	d.pause = func(step string) {
		all, _ := filepath.Glob("/proc/[0-9]*/status")
		private := 0
		for _, f := range all {
			st, _ := os.ReadFile(f)
			line := func(k string) string {
				_, rest, _ := strings.Cut("\n"+string(st), "\n"+k+":")
				return strings.TrimSpace(strings.SplitN(rest, "\n", 2)[0])
			}
			dir := filepath.Dir(f)
			if line("Name") != filepath.Base(prog) || line("Uid") != strings.Repeat(strconv.Itoa(os.Getuid())+"\t", 3)+strconv.Itoa(os.Getuid()) {
				continue
			}
			roll, err := exec.Command("sudo", "-n", "cat", dir+"/smaps_rollup").Output()
			if err != nil {
				t.Log("no sudo: memory and open files not looked at")
			}
			for _, l := range strings.Split(string(roll), "\n") {
				if f := strings.Fields(l); len(f) > 1 && strings.HasPrefix(f[0], "Private_") {
					n, _ := strconv.Atoi(f[1])
					private += n
				}
			}
			if line("Seccomp") != "2" {
				continue // the parent
			}
			looked[step] = true
			if line("NoNewPrivs") != "1" {
				t.Errorf("%s: it could gain rights", step)
			}
			if err != nil {
				continue
			}
			ls, _ := exec.Command("sudo", "-n", "find", dir+"/fd", "-type", "l", "-printf", "%l\n").Output()
			var to []string
			for _, l := range strings.Fields(string(ls)) {
				kind, _, _ := strings.Cut(l, ":")
				to = append(to, kind)
			}
			slices.Sort(to)
			if got := strings.Join(to, " "); got != "/dev/null /dev/null /dev/null pipe socket" {
				t.Errorf("%s: open: %s", step, got)
			}
		}
		t.Logf("%s: private memory of both %d KB", step, private)
	}
	want(t, "login", login(t, c, p, "bob", "right"), "Y ok ok")
	for _, s := range []string{atTLS, atAccount, atSearch, atPassword} {
		if !looked[s] {
			t.Errorf("no fenced process was there at %s", s)
		}
	}
}

// The service's end with the program itself: a round, logins, one server down, both, both back.
func TestLDAPTalkUnit(t *testing.T) {
	p := newPKI(t)
	one, two := newDirectory(t, p, false), newDirectory(t, p, false)
	all := []person{somebody(KindAD, "bob", "right", 1), somebody(KindAD, "eve", "right", 2)}
	all[1].disable(KindAD)
	one.people, two.people = all, all
	u := newUnit(t, "bob", "eve")
	u.cfg = talkConfig(KindAD, one, two)
	u.cfg.LDAP.KeepHours = 24
	u.Config = func() (Config, []byte, error) { return forCA(u.cfg, p.caPEM), p.caPEM, nil }
	u.Ask = LDAPProgram{Path: program(t)}.Ask
	u.pass(3 * time.Minute)
	is(t, "keys", u.published(), "bob")
	kind := func(what string, v LDAPVerdict, k LDAPKind, word, out string) {
		t.Helper()
		if v.Kind != k || v.Word != word || v.Out != out {
			t.Errorf("%s: %+v", what, v)
		}
	}
	kind("right", u.log("bob", "right"), LDAPYes, wordOK, "")
	kind("wrong", u.log("bob", "x"), LDAPNo, wordPassword, "")
	kind("disabled", u.log("eve", "right"), LDAPNo, stateDisabled, "")
	kind("a stranger", u.log("joe", "right"), LDAPNo, wordNotFound, "")

	drop := func(string, []byte) ([]byte, bool, bool) { return nil, true, false }
	one.spoil = drop
	kind("the first is down", u.log("bob", "right"), LDAPYes, wordOK, "")
	one.forget()
	kind("not asked again", u.log("bob", "right"), LDAPYes, wordOK, "")
	if s := one.seen(); len(s) != 0 {
		t.Errorf("asked %q", s)
	}
	two.spoil = drop
	kind("both down", u.log("bob", "right"), LDAPSilent, "", "")
	kind("eve, both down", u.log("eve", "right"), LDAPSilent, "", stateDisabled)
	u.pass(2 * time.Minute)
	is(t, "keys go on", u.published(), "bob")
	one.spoil, two.spoil = nil, nil
	u.pass(3 * time.Minute)
	kind("back", u.log("bob", "right"), LDAPYes, wordOK, "")
	if len(u.alerts) != 0 {
		t.Errorf("alerts %q", u.alerts)
	}
}
