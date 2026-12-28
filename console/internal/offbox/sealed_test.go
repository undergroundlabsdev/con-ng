// SPDX-License-Identifier: GPL-2.0-only

package offbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/masterkey/masterkeytest"
	"con-ng/console/internal/offboxcfg"
)

// sealedUnit is a unit with a server set, a password and a key.
func sealedUnit(t *testing.T) (*Runner, string) {
	r := &Runner{State: t.TempDir(), Host: func() string { return "u" }, Alert: func(string, string) {}}
	c := offboxcfg.Default()
	c.Host, c.Port, c.User = "192.0.2.9", 22, "backup"
	c.HostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if err := r.Set(c); err != nil {
		t.Fatal(err)
	}
	if err := r.SetPassword("pass-WORD-1"); err != nil {
		t.Fatal(err)
	}
	pub, err := r.MakeKey()
	if err != nil {
		t.Fatal(err)
	}
	return r, pub
}

func there(r *Runner, name string) bool { _, err := os.Lstat(r.path(name)); return err == nil }

func (r *Runner) secretNow(t *testing.T) secret {
	t.Helper()
	_, sec, _, err := r.load()
	if err != nil {
		t.Fatal(err)
	}
	return sec
}

// TestSealed: written in the form wanted, moved from one to the other, and read in both.
func TestSealed(t *testing.T) {
	u := masterkeytest.New(t, 1, "clear")
	r, pub := sealedUnit(t)
	was := r.secretNow(t)
	if there(r, SealedFile) || !there(r, SecretFile) {
		t.Fatal("clear is wanted, and something is sealed")
	}
	for range 2 {
		u.Form("sealed")
		if r.secretNow(t) != was {
			t.Fatal("not read before it is moved")
		}
		if err := Reform(r.State); err != nil {
			t.Fatal(err)
		}
		masterkeytest.Nowhere(t, r.State, "pass-WORD-1")
		masterkeytest.Nowhere(t, r.State, "PRIVATE KEY")
		if there(r, SecretFile) || r.secretNow(t) != was {
			t.Fatal("not the same once sealed")
		}
		if v, err := r.View(); err != nil || !v.PasswordSet || v.PublicKey != pub || v.LoginLost != "" {
			t.Fatalf("%+v %v", v, err)
		}
		u.Form("clear")
		if err := Reform(r.State); err != nil {
			t.Fatal(err)
		}
		if there(r, SealedFile) || r.secretNow(t) != was {
			t.Fatal("not the same in clear again")
		}
	}
	// Sealed at once when it is entered; and one that an older image wrote in clear wins.
	u.Form("sealed")
	if err := r.SetPassword("second-PW"); err != nil {
		t.Fatal(err)
	}
	masterkeytest.Nowhere(t, r.State, "second-PW")
	if err := r.writeJSON(SecretFile, secret{Password: "third-PW", For: was.For}); err != nil {
		t.Fatal(err)
	}
	if s := r.secretNow(t); s.Password != "third-PW" || s.Key != was.Key {
		t.Fatal("the later value does not count, or the key is gone")
	}
	if err := Reform(r.State); err != nil {
		t.Fatal(err)
	}
	masterkeytest.Nowhere(t, r.State, "third-PW")
	if s := r.secretNow(t); s.Password != "third-PW" || s.Key != was.Key {
		t.Fatal("not kept")
	}
}

// TestSealedElsewhere: on a unit with another key nothing opens, nothing is sent, it is said,
// and it is kept until it is entered again; back on the first unit it is there.
func TestSealedElsewhere(t *testing.T) {
	for _, other := range []byte{2, 0} {
		masterkeytest.New(t, 1, "sealed")
		r, _ := sealedUnit(t)
		was := r.secretNow(t)
		masterkeytest.New(t, other, "clear")
		if err := Reform(r.State); err != nil {
			t.Fatal(err)
		}
		v, err := r.View()
		if err != nil || v.PasswordSet || v.PublicKey != "" || v.LoginLost == "" {
			t.Fatalf("%+v %v", v, err)
		}
		if _, _, err := r.send(context.Background()); err == nil || !strings.Contains(err.Error(), "cannot be read") {
			t.Fatalf("sent, or not said: %v", err)
		}
		c, _, _, _ := r.load()
		c.Keep = 3
		if err := r.Set(c); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(r.path(SealedFile))
		masterkeytest.New(t, 1, "sealed")
		if r.secretNow(t) != was {
			t.Fatal("lost by a unit that could not read it")
		}
		masterkeytest.New(t, other, "clear")
		if err := r.SetPassword("new-PW"); err != nil {
			t.Fatal(err)
		}
		if s := r.secretNow(t); s.Password != "new-PW" || s.lostPassword != "" || s.lostKey == "" {
			t.Fatal("not entered again")
		}
		if err := r.RemoveKey(); err != nil {
			t.Fatal(err)
		}
		if there(r, SealedFile) {
			t.Fatal("still there")
		}
		// Changed, it opens nowhere.
		masterkeytest.New(t, 1, "sealed")
		os.Remove(r.path(SecretFile))
		b[len(b)/3] ^= 1
		os.WriteFile(filepath.Join(r.State, SealedFile), b, 0o600)
		if _, s, _, err := r.load(); err == nil && s.Password != "" && s.Key != "" {
			t.Fatal("a changed file is taken")
		}
	}
	if masterkey.Wanted() != true {
		t.Fatal("test")
	}
}
