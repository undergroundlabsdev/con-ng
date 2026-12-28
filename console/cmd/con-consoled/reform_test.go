// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/masterkey/masterkeytest"
)

// TestReform: the stored logins go from one form to the other and back, whole; what this unit
// cannot open is named and left alone.
func TestReform(t *testing.T) {
	const secret, password = "a shared secret of ours", "system password of ours"
	u := masterkeytest.New(t, 1, "clear")
	dir := t.TempDir()
	p := filepath.Join(dir, aaa.File)
	if err := aaa.Save(p, aaa.Config{Mode: "radius", Servers: []string{"192.0.2.1:1812"}, Secret: secret, TimeoutS: 3}); err != nil {
		t.Fatal(err)
	}
	for f, text := range map[string]string{
		"offbox-backup-secret.json": `{"password":"` + password + `","password_for":"backup@192.0.2.9:22"}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	do := func(form string) (string, error) {
		u.Form(form)
		var out bytes.Buffer
		err := reform(dir, &out)
		return out.String(), err
	}
	for range 2 {
		if out, err := do("sealed"); err != nil || out != "" {
			t.Fatal(out, err)
		}
		masterkeytest.Nowhere(t, dir, secret)
		masterkeytest.Nowhere(t, dir, password)
		if l := masterkey.Look(dir); len(l.Files) != 2 {
			t.Fatalf("%+v", l)
		}
		if out, err := do("clear"); err != nil || out != "" {
			t.Fatal(out, err)
		}
		if l := masterkey.Look(dir); l.Any() {
			t.Fatalf("still sealed: %+v", l)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, "offbox-backup-secret.json")); !bytes.Contains(b, []byte(password)) {
			t.Fatalf("lost: %s", b)
		}
	}
	do("sealed")
	u = masterkeytest.New(t, 2, "clear")
	out, err := do("clear")
	if !errors.Is(err, errUnread) || !strings.Contains(out, "off-box backup") || strings.Count(out, "\n") != 2 {
		t.Fatalf("%q %v", out, err)
	}
	if strings.Contains(out, secret) || strings.Contains(out, password) {
		t.Fatal(out)
	}
	if l := masterkey.Look(dir); len(l.Files) != 2 {
		t.Fatalf("what cannot be read was changed: %+v", l)
	}
}
