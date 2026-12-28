// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestLDAPServe is no test: with LDAP_SERVE naming a folder it is the directory for
// tests/ldap_sshd.py. It leaves ca.pem and addr there, reads people.json (name: password, number of
// the key file, disabled) again and again, and ends when the file stop is there.
func TestLDAPServe(t *testing.T) {
	dir := os.Getenv("LDAP_SERVE")
	if dir == "" {
		t.Skip("LDAP_SERVE names no folder")
	}
	p := newPKI(t)
	d := newDirectory(t, p, false)
	put := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("ca.pem", p.caPEM)
	put("addr", []byte(d.addr))
	for absent(filepath.Join(dir, "stop")) {
		var list map[string]struct {
			Password string
			Keys     []string
			Disabled bool
		}
		if b, err := os.ReadFile(filepath.Join(dir, "people.json")); err == nil && json.Unmarshal(b, &list) == nil {
			var all []person
			for n, x := range list {
				one := somebody(KindAD, n, x.Password, 1)
				one.f[LDAPPreset(KindAD).KeyField] = x.Keys
				if x.Disabled {
					one.disable(KindAD)
				}
				all = append(all, one)
			}
			d.mu.Lock()
			d.people = all
			d.mu.Unlock()
		}
		time.Sleep(100 * time.Millisecond)
	}
}
