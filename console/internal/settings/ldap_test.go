// SPDX-License-Identifier: GPL-2.0-only

package settings

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/masterkey/masterkeytest"
)

// TestLDAPInABackup: the setting with its CA comes back, the search account's password on the unit that
// sealed it only; another one says that it must be entered. The keys kept from the directory are in no
// backup.
func TestLDAPInABackup(t *testing.T) {
	was := aaa.LDAPOn
	defer func() { aaa.LDAPOn = was }()
	aaa.LDAPOn = true
	const secret, kept = "the search account's own", "ssh-ed25519 kept for an outage"
	masterkeytest.New(t, 1, "sealed")
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "aaa-ca.pem"), aaaTLS("192.0.2.1:636")["aaa-ca.pem"], 0o600)
	l := aaa.LDAPPreset(aaa.KindOpenLDAP)
	l.Account, l.Password, l.Base = "cn=search,dc=example,dc=org", secret, "dc=example,dc=org"
	if err := aaa.Save(filepath.Join(dir, aaa.File), aaa.Config{Mode: "ldap", Servers: []string{"ldap.example.org:636"}, TimeoutS: 3, LDAP: &l}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, aaa.KeptFile), []byte(kept), 0o600)
	var buf bytes.Buffer
	if err := Backup(dir, "unit", time.Now(), &buf); err != nil {
		t.Fatal(err)
	}
	files, err := Read(&buf)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range files {
		if bytes.Contains(data, []byte(secret)) || bytes.Contains(data, []byte(kept)) || name == aaa.KeptFile {
			t.Errorf("in the backup, %s: %s", name, data)
		}
	}
	for _, b := range []byte{1, 2, 0} { // the unit itself, another, one without a key
		if b != 1 {
			masterkeytest.New(t, b, "clear")
		}
		to := t.TempDir()
		p, err := Make(files, to, 16, "", Choices{}, false)
		if err != nil {
			t.Fatal(b, err)
		}
		if err := p.Write(func(name string, data []byte) error {
			return os.WriteFile(filepath.Join(to, name), data, 0o600)
		}, func() error { return nil }); err != nil {
			t.Fatal(b, err)
		}
		c, err := aaa.Load(filepath.Join(to, aaa.File))
		if err != nil || c.Mode != "ldap" || c.LDAP.Base != l.Base || (c.LDAP.Password == secret) != (b == 1) || (c.Lost() == nil) != (b == 1) {
			t.Errorf("%d: %+v %v", b, c.LDAP, err)
		}
		if n := strings.Join(p.Notes, "\n"); strings.Contains(n, "password of the search account") != (b != 1) || strings.Contains(n, "Enter it again") != (b != 1) {
			t.Errorf("%d: said %q", b, n)
		}
	}
	// An image without LDAP does not take it for something else.
	aaa.LDAPOn = false
	if _, err := Make(files, t.TempDir(), 16, "", Choices{}, false); err == nil {
		t.Error("an image without LDAP restored its setting")
	}
}

// TestChosenOneNeedsTheUsers: a backup without its users does not make this unit's own admin, who has the
// same name and number, the one whom no server is asked about.
func TestChosenOneNeedsTheUsers(t *testing.T) {
	was := aaa.LDAPOn
	defer func() { aaa.LDAPOn = was }()
	aaa.LDAPOn = true
	masterkeytest.New(t, 0, "clear")
	unit := func() (string, *auth.Store) {
		dir := t.TempDir()
		users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
		if err == nil {
			err = users.Create("admin", "a password of ours", auth.RoleAdmin, nil, nil, false)
		}
		if err != nil {
			t.Fatal(err)
		}
		return dir, users
	}
	dir, users := unit()
	u, _ := users.Stored("admin")
	if err := aaa.Save(filepath.Join(dir, aaa.File), aaa.Config{Mode: "radius", Servers: []string{"192.0.2.1:1812"}, Secret: "s", Own: &aaa.Own{Name: "admin", UID: u.UID}}); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := Backup(dir, "unit", time.Now(), &buf); err != nil {
		t.Fatal(err)
	}
	files, err := Read(&buf)
	if err != nil {
		t.Fatal(err)
	}
	for _, with := range []bool{true, false} {
		if !with {
			delete(files, "users.json")
		}
		to, _ := unit()
		p, err := Make(files, to, 16, "", Choices{}, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Write(func(name string, data []byte) error {
			return os.WriteFile(filepath.Join(to, name), data, 0o600)
		}, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		c, err := aaa.Load(filepath.Join(to, aaa.File))
		if err != nil || (c.Own != nil) != with || c.Secret != "s" {
			t.Errorf("with its users %v: %+v %v", with, c, err)
		}
		if strings.Contains(strings.Join(p.Notes, " "), "nobody always logs in") == with {
			t.Errorf("with its users %v: said %q", with, p.Notes)
		}
	}
}

// TestAnotherCAForLDAP: a backup that brings another CA to the unit's own setting, or its own sealed setting
// beside another CA, does not take the search account's password along, and says so.
func TestAnotherCAForLDAP(t *testing.T) {
	was := aaa.LDAPOn
	defer func() { aaa.LDAPOn = was }()
	aaa.LDAPOn = true
	masterkeytest.New(t, 1, "sealed")
	dir := t.TempDir()
	mine := aaaTLS("192.0.2.1:636")["aaa-ca.pem"]
	other := append([]byte("another\n"), mine...)
	path := filepath.Join(dir, aaa.File)
	if err := os.WriteFile(filepath.Join(dir, aaa.CAFile), mine, 0o600); err != nil {
		t.Fatal(err)
	}
	l := aaa.LDAPPreset(aaa.KindOpenLDAP)
	l.Account, l.Password, l.Base = "cn=s", "the search password", "dc=x"
	if err := aaa.Save(path, aaa.Config{Mode: "ldap", Servers: []string{"l.example.org:636"}, LDAP: &l}); err != nil {
		t.Fatal(err)
	}
	set, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for what, c := range map[string]struct {
		files map[string][]byte
		lost  bool
	}{
		"the CA alone":         {map[string][]byte{aaa.CAFile: other}, true},
		"another CA beside it": {map[string][]byte{aaa.CAFile: other, aaa.File: set}, true},
		"its own":              {map[string][]byte{aaa.CAFile: mine, aaa.File: set}, false},
	} {
		os.WriteFile(filepath.Join(dir, aaa.CAFile), mine, 0o600)
		os.WriteFile(path, set, 0o600)
		p, err := Make(c.files, dir, 16, "", Choices{}, false)
		if err != nil {
			t.Errorf("%s: %v", what, err)
			continue
		}
		if err := p.Write(func(name string, data []byte) error {
			return os.WriteFile(filepath.Join(dir, name), data, 0o600)
		}, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		got, err := aaa.LoadKept(path)
		if err != nil || (got.LDAP.Password == "") != c.lost || strings.Contains(strings.Join(p.Notes, " "), "another CA") != c.lost {
			t.Errorf("%s: password %q, %v; said %q", what, got.LDAP.Password, err, p.Notes)
		}
	}
}
