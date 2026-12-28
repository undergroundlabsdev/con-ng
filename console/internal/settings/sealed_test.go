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
	"con-ng/console/internal/masterkey/masterkeytest"
)

// TestSealedInABackup: the login servers' secret is in a backup in the form it is stored in. The
// unit that made it reads it again, in the form wanted when it is restored; another unit restores
// the rest and says what must be entered again.
func TestSealedInABackup(t *testing.T) {
	const secret = "a shared secret of ours"
	u := masterkeytest.New(t, 1, "sealed")
	dir := t.TempDir()
	if err := aaa.Save(filepath.Join(dir, aaa.File), aaa.Config{Mode: "radius", Servers: []string{"192.0.2.1:1812"}, Secret: secret, TimeoutS: 3}); err != nil {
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
	if bytes.Contains(files[aaa.File], []byte(secret)) || !bytes.Contains(files[aaa.File], []byte("con-ng:1:")) {
		t.Fatalf("in the backup: %s", files[aaa.File])
	}
	restore := func(want string) (string, *Plan) {
		t.Helper()
		to := t.TempDir()
		p, err := Make(files, to, 16, "", Choices{}, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Write(func(name string, data []byte) error {
			return os.WriteFile(filepath.Join(to, name), data, 0o600)
		}, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(filepath.Join(to, aaa.File)); !bytes.Contains(b, []byte(want)) {
			t.Fatalf("lacks %q: %s", want, b)
		}
		return filepath.Join(to, aaa.File), p
	}
	for form, want := range map[string]string{"sealed": "con-ng:1:", "clear": secret} {
		u.Form(form)
		p, plan := restore(want)
		if c, err := aaa.Load(p); err != nil || c.Secret != secret {
			t.Fatal(form, err)
		}
		if n := strings.Join(plan.Notes, "\n"); strings.Contains(n, "Enter it again") {
			t.Fatal(n)
		}
	}
	for _, b := range []byte{0, 2} {
		masterkeytest.New(t, b, "clear")
		p, plan := restore("con-ng:1:")
		if _, err := aaa.Load(p); !aaa.IsLost(err) {
			t.Fatal(err)
		}
		if n := strings.Join(plan.Notes, "\n"); !strings.Contains(n, "Enter it again") {
			t.Fatalf("not said: %q", n)
		}
	}
}
