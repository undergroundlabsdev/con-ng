// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/auth"
)

func TestLDAPModeValidate(t *testing.T) {
	good := func() Config {
		return Config{Mode: "ldap", Servers: []string{"ldap.example.com:636"}, LDAP: ldapFor("ad")}
	}
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	for what, ch := range map[string]func(*Config){
		"no servers":      func(c *Config) { c.Servers = nil },
		"four servers":    func(c *Config) { c.Servers = []string{"a:1", "b:1", "c:1", "d:1"} },
		"no port":         func(c *Config) { c.Servers = []string{"ldap.example.com"} },
		"a bad setting":   func(c *Config) { c.LDAP.Base = "" },
		"a secret":        func(c *Config) { c.Secret = "x" },
		"a transport":     func(c *Config) { c.Transport = "tls" },
		"RADIUS's":        func(c *Config) { c.MAOptional = true },
		"too long a wait": func(c *Config) { c.TimeoutS = 11 },
		"a bad name":      func(c *Config) { c.ServerName = "a b" },
		"rights": func(c *Config) {
			c.Rights = &auth.Rule{On: true, Level: "use", Ports: "all", Except: []string{"admin"}}
		},
	} {
		c := good()
		ch(&c)
		if c.Validate() == nil {
			t.Errorf("%s: taken", what)
		}
	}
}

// LDAP is built but not switched on: neither the file nor a request can set it, and a file of
// a later image that has it is a damaged setting, as for every image before.
func TestLDAPNotSwitchedOn(t *testing.T) {
	ldapOn(t, false)
	path := filepath.Join(t.TempDir(), File)
	data := `{"mode":"ldap","servers":["ldap.example.com:636"],"secret":"","timeout_s":3,"ldap":{"kind":"ad","encryption":"ldaps",
		"account":"cn=a","password":"p","base":"dc=a","filter":"(uid={user})"}}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPlain(path); err == nil || !strings.Contains(err.Error(), `unknown mode "ldap" (off, tacacs, radius)`) {
		t.Errorf("read: %v", err)
	}
	c := Config{Mode: "off", LDAP: ldapFor("ad")}
	if out, err := Encode(c); err != nil || strings.Contains(string(out), "ldap") {
		t.Errorf("written: %s %v", out, err)
	}
}

// Should a caller ask all the same, the login is refused: never "no server answered", which
// would bring the unit's own password.
func TestLDAPNotAskedAsRADIUS(t *testing.T) {
	r := Check(context.Background(), Config{Mode: "ldap", Servers: []string{"127.0.0.1:1"}, LDAP: ldapFor("ad")}, "bob", "x", "")
	if r.OK || r.Reached || !r.Cut {
		t.Errorf("%+v", r)
	}
}
