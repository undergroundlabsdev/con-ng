// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The program's talk with a real OpenLDAP: CON_SLAPD names a folder with the unpacked packages
// slapd, libodbc2, libltdl7 and libargon2-1 (nothing is installed). On the build VM only.
func TestLDAPTalkOpenLDAP(t *testing.T) {
	program(t)
	root := os.Getenv("CON_SLAPD")
	if root == "" {
		t.Skip("CON_SLAPD names no folder")
	}
	p := newPKI(t)
	dir := t.TempDir()
	file := func(name string, b []byte) string {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	os.Mkdir(filepath.Join(dir, "db"), 0o700)
	var ports [2]string
	for i := range ports {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ports[i] = l.Addr().String()
		l.Close()
	}
	schema := ""
	for _, s := range []string{"core", "cosine", "nis", "inetorgperson"} {
		schema += "include " + root + "/etc/ldap/schema/" + s + ".schema\n"
	}
	conf := file("slapd.conf", []byte(schema+`
attributetype ( 1.3.6.1.4.1.24552.500.1.1.1.13 NAME 'sshPublicKey' EQUALITY octetStringMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.40 )
objectclass ( 1.3.6.1.4.1.24552.500.1.1.2.0 NAME 'ldapPublicKey' SUP top AUXILIARY MAY ( sshPublicKey $ uid ) )
modulepath `+root+`/usr/lib/ldap
moduleload back_mdb
moduleload ppolicy
TLSCACertificateFile `+file("ca", p.caPEM)+`
TLSCertificateFile `+file("cert", p.serverCert)+`
TLSCertificateKeyFile `+file("key", p.serverKey)+`
database mdb
suffix "dc=example,dc=com"
rootdn "cn=root,dc=example,dc=com"
directory `+dir+`/db
index uid eq
access to attrs=userPassword by anonymous auth by * none
access to * by dn.exact="`+readerDN+`" read by * none
overlay ppolicy
ppolicy_default "cn=policy,dc=example,dc=com"
ppolicy_use_lockout
`))
	people := ""
	add := func(name, more string) {
		people += fmt.Sprintf("\ndn: cn=%s,dc=example,dc=com\nobjectClass: inetOrgPerson\nobjectClass: shadowAccount\nobjectClass: ldapPublicKey\ncn: %s\nsn: x\nuid: %s\nuserPassword: right\n%s", name, name, name, more)
	}
	add("bob", "sshPublicKey: "+keyOf(1)+"\nsshPublicKey: from=\"10.0.0.1\" "+keyOf(2)+"\n")
	add("late", "shadowExpire: 1\nsshPublicKey: "+keyOf(3)+"\n")
	add("held", "pwdAccountLockedTime: 000001010000Z\n")
	add("wrong", "sshPublicKey: "+keyOf(4)+"\n")
	add("out", "")
	add("huge", "sshPublicKey: "+strings.Repeat("k", 200<<10)+"\n")
	add("nopw", "")
	people = strings.Replace(people, "uid: nopw\nuserPassword: right\n", "uid: nopw\n", 1)
	people += "\ndn: cn=second,dc=example,dc=com\nobjectClass: inetOrgPerson\ncn: second\nsn: x\nuid: twice\nuserPassword: right\n" +
		"\ndn: cn=third,dc=example,dc=com\nobjectClass: inetOrgPerson\ncn: third\nsn: x\nuid: twice\nuserPassword: right\n"
	members := ""
	for _, n := range []string{"bob", "late", "held", "wrong", "huge", "nopw", "second"} {
		members += "member: cn=" + n + ",dc=example,dc=com\n"
	}
	ldif := file("people.ldif", []byte(`dn: dc=example,dc=com
objectClass: domain
dc: example

dn: `+readerDN+`
objectClass: person
cn: reader
sn: x
userPassword: `+readerPW+`

dn: cn=policy,dc=example,dc=com
objectClass: person
objectClass: pwdPolicy
cn: policy
sn: x
pwdAttribute: userPassword
pwdLockout: TRUE
pwdMaxFailure: 3
pwdLockoutDuration: 600

dn: `+testGroup+`
objectClass: groupOfNames
cn: console
`+members+people))
	env := append(os.Environ(), "LD_LIBRARY_PATH="+root+"/usr/lib/x86_64-linux-gnu:"+root+"/usr/lib/ldap")
	slapd := filepath.Join(root, "usr/sbin/slapd")
	load := &exec.Cmd{Path: slapd, Args: []string{"slapadd", "-q", "-f", conf, "-l", ldif}, Env: env}
	if out, err := load.CombinedOutput(); err != nil {
		t.Fatalf("slapadd: %v\n%s", err, out)
	}
	srv := &exec.Cmd{Path: slapd, Args: []string{"slapd", "-d", "0", "-f", conf, "-h", "ldaps://" + ports[0] + " ldap://" + ports[1]}, Env: env}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Process.Kill(); srv.Wait() })
	for i := 0; ; i++ {
		if c, err := net.Dial("tcp", ports[1]); err == nil {
			c.Close()
			break
		}
		if i == 100 {
			t.Fatal("slapd does not start")
		}
		time.Sleep(100 * time.Millisecond)
	}

	for i, enc := range []string{"ldaps", "starttls"} {
		c := talkConfig(KindOpenLDAP, &directory{addr: ports[i], starttls: i == 1})
		c.LDAP.Group = testGroup
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		a := login(t, c, p, "bob", "right")
		want(t, enc+" right", a, "Y ok ok")
		if len(a.People) == 1 && (!slices.Equal(a.People[0].Keys, []string{keyOf(1)}) || len(a.People[0].Refused) != 1) {
			t.Errorf("keys %q, refused %q", a.People[0].Keys, a.People[0].Refused)
		}
		want(t, "wrong", login(t, c, p, "bob", "Right"), "N password ok")
		want(t, "nobody", login(t, c, p, "nobody", "right"), "N notfound ok")
		want(t, "expired", login(t, c, p, "late", "right"), "N expired ok")
		want(t, "locked for good", login(t, c, p, "held", "right"), "N locked ok")
		want(t, "not in the group", login(t, c, p, "out", "right"), "N group ok")
		want(t, "several", login(t, c, p, "twice", "right"), "N several ok")
		want(t, "a huge entry", login(t, c, p, "huge", "right"), "N entry ok")
		want(t, "an entry without a password", login(t, c, p, "nopw", "right"), "N password ok")
		// locked after wrong passwords: the password is refused, the key works on
		for range 4 {
			login(t, c, p, "wrong", "no")
		}
		want(t, "locked by wrong passwords", login(t, c, p, "wrong", "right"), "N password ok")
		names := []string{"bob", "late", "held", "wrong", "out", "huge", "twice", "nobody", "nopw"}
		a = round(t, c, p, true, names...)
		if a.Kind != 'D' {
			t.Fatalf("round: %c %s", a.Kind, a.Text)
		}
		for i, w := range []string{"ok", "expired", "locked", "ok", "group", "entry", "several", "notfound", "ok"} {
			if x := a.only(names[i]).People; len(x) != 1 || x[0].Word != w {
				t.Errorf("round: %s: %+v, want %s", names[i], x, w)
			}
		}
		if x := a.only("wrong").People; len(x) == 1 && len(x[0].Keys) != 1 {
			t.Error("a lock after wrong passwords took the key away")
		}
		want(t, "the background's look", askLDAP(t, must(forCA(c, p.caPEM).ldapRound(nil, nil, false, p.caPEM)), true), "D ok")
		c.LDAP.Password = "old"
		want(t, "search password", login(t, c, p, "bob", "right"), "U refused")
	}
}

// The program's talk with a directory that is there already: CON_LDAP_REAL names a JSON file with
// the service's setting ("server" is ldaps, "starttls" its other port), the CA's file and what is
// expected of whom.
func TestLDAPTalkThere(t *testing.T) {
	program(t)
	f := os.Getenv("CON_LDAP_REAL")
	if f == "" {
		t.Skip("CON_LDAP_REAL names no file")
	}
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Kind, Server, StartTLS, Account, Password, Base, Group, KeyField, CA string
		Logins                                                               []struct {
			User, Password, Want string
			Keys                 int
		}
		Round map[string]string
	}
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(r.CA)
	if err != nil {
		t.Fatal(err)
	}
	for _, server := range []string{r.Server, r.StartTLS} {
		l := LDAPPreset(r.Kind)
		l.Account, l.Password, l.Base, l.Group, l.Keys, l.Encryption = r.Account, r.Password, r.Base, r.Group, true, "ldaps"
		if r.KeyField != "" {
			l.KeyField = r.KeyField
		}
		if server == r.StartTLS {
			l.Encryption = "starttls"
		}
		c := Config{Mode: "ldap", TimeoutS: 5, Servers: []string{server}, LDAP: &l}
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		for _, x := range r.Logins {
			a := askLDAP(t, must(forCA(c, ca).ldapLogin(x.User, x.Password, true, true, ca)), false, x.User)
			want(t, l.Encryption+" "+x.User, a, x.Want)
			if len(a.alone().Keys) != x.Keys {
				t.Errorf("%s: %d keys, want %d", x.User, len(a.alone().Keys), x.Keys)
			}
			t.Logf("%s: %q", x.User, a.Steps)
		}
		var names []string
		for n := range r.Round {
			names = append(names, n)
		}
		all := askLDAP(t, must(forCA(c, ca).ldapRound(names, func(string) bool { return true }, false, ca)), true, names...)
		want(t, "round", ldapAnswer{Kind: all.Kind}, "D")
		for _, p := range all.People {
			if p.Word != r.Round[p.Name] {
				t.Errorf("round: %s is %s, want %s", p.Name, p.Word, r.Round[p.Name])
			}
		}
		want(t, "the background's look", askLDAP(t, must(forCA(c, ca).ldapRound(nil, nil, false, ca)), true), "D ok")
		l.Password = "old"
		want(t, "a wrong search password", askLDAP(t, must(forCA(c, ca).ldapLogin("nobody", "x", true, false, ca)), false, "nobody"), "U refused-wrong")
	}
}
