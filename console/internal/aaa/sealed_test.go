// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/masterkey/masterkeytest"
)

const theSecret = "shared-SECRET-1"

func classic() Config {
	return Config{Mode: "radius", Servers: []string{"192.0.2.1:1812"}, Secret: theSecret}
}

func contents(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSealedSecret: the shared secret in the form wanted, both ways, and bound to its server.
func TestSealedSecret(t *testing.T) {
	u := masterkeytest.New(t, 1, "clear")
	dir := t.TempDir()
	p := filepath.Join(dir, File)
	if err := Save(p, classic()); err != nil {
		t.Fatal(err)
	}
	clear := contents(t, p)
	for range 2 {
		u.Form("sealed")
		if err := Reform(dir); err != nil {
			t.Fatal(err)
		}
		masterkeytest.Nowhere(t, dir, theSecret)
		if c, err := Load(p); err != nil || c.Secret != theSecret || c.SecretSealed != "" {
			t.Fatalf("%+v %v", c, err)
		}
		u.Form("clear")
		if err := Reform(dir); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(contents(t, p), clear) {
			t.Fatal("not as it was")
		}
	}
	u.Form("sealed")
	if err := Save(p, classic()); err != nil {
		t.Fatal(err)
	}
	masterkeytest.Nowhere(t, dir, theSecret)
	os.WriteFile(p, bytes.Replace(contents(t, p), []byte("192.0.2.1"), []byte("192.0.2.2"), 1), 0o600)
	if _, err := Load(p); !IsLost(err) {
		t.Fatalf("the secret would go to another server: %v", err)
	}
}

// TestSealedElsewhere: on a unit that cannot open it the unit's own passwords count, as with
// silent servers; the file stays, and nothing saved takes "cannot be read" for "none".
func TestSealedElsewhere(t *testing.T) {
	masterkeytest.New(t, 1, "sealed")
	dir := t.TempDir()
	p := filepath.Join(dir, File)
	if err := Save(p, classic()); err != nil {
		t.Fatal(err)
	}
	was := contents(t, p)
	masterkeytest.New(t, 2, "clear")
	if err := Reform(dir); err != nil {
		t.Fatal(err)
	}
	users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	users.Create("ann", "own-password-1", auth.RoleAdmin, nil, nil, false)
	ch := &Checker{Users: users, Path: p, ask: func(context.Context, Config, string, string, string) Result {
		t.Fatal("a server was asked")
		return Result{}
	}}
	if _, ok, how := ch.Login(context.Background(), "ann", "own-password-1", ""); !ok {
		t.Fatal(how)
	}
	kept, err := LoadKept(p)
	if err != nil || kept.Lost() == nil || kept.Mode != "radius" {
		t.Fatalf("%+v %v", kept, err)
	}
	next := classic()
	next.TimeoutS = 5
	next.KeepSecret(kept)
	if err := Save(p, next); !IsLost(err) {
		t.Fatalf("saved without its secret: %v", err)
	}
	if !bytes.Equal(contents(t, p), was) {
		t.Fatal("changed")
	}
	if l := LostIn(was, nil, nil); len(l) != 1 {
		t.Fatal(l)
	}
	if err := Save(p, classic()); err != nil {
		t.Fatal(err)
	}
	if c, err := Load(p); err != nil || c.Secret != theSecret {
		t.Fatal("not entered again", err)
	}
}

// TestSealedKey: the private keys, of the certificate and of a request.
func TestSealedKey(t *testing.T) {
	u := masterkeytest.New(t, 1, "sealed")
	dir := t.TempDir()
	p := newPKI(t)
	csr, err := MakeRequest(dir, "u", nil)
	if err != nil {
		t.Fatal(err)
	}
	masterkeytest.Nowhere(t, dir, "PRIVATE KEY")
	if _, err := SetCert(dir, p.sign(t, csr), nil); err != nil {
		t.Fatal(err)
	}
	if err := SetCA(dir, p.caPEM); err != nil {
		t.Fatal(err)
	}
	masterkeytest.Nowhere(t, dir, "PRIVATE KEY")
	if _, err := loadTLS(dir); err != nil {
		t.Fatal(err)
	}
	sealed := contents(t, filepath.Join(dir, ClientFile))
	if _, err := CheckClient(sealed); err != nil {
		t.Fatal(err)
	}
	u.Form("clear")
	if err := Reform(dir); err != nil {
		t.Fatal(err)
	}
	if b := contents(t, filepath.Join(dir, ClientFile)); !bytes.Contains(b, []byte("PRIVATE KEY")) || bytes.Contains(b, []byte("con-ng:1:")) {
		t.Fatal("not put back in clear")
	}
	if _, err := loadTLS(dir); err != nil {
		t.Fatal(err)
	}
	u.Form("sealed")
	if err := Reform(dir); err != nil {
		t.Fatal(err)
	}
	masterkeytest.New(t, 2, "clear")
	if _, err := loadTLS(dir); !IsLost(err) {
		t.Fatal(err)
	}
	if in := Info(dir); in.KeyLost == "" || in.Cert == "" {
		t.Fatalf("%+v", in)
	}
	if b, err := CheckClient(sealed); err != nil || !bytes.Equal(b, sealed) || len(LostIn(nil, nil, sealed)) != 1 {
		t.Fatal(err)
	}
	if _, err := SetCert(dir, p.sign(t, csr), nil); !IsLost(err) {
		t.Fatal(err)
	}
}

// TestKeyUnreadForNow: a key that is there and cannot be read just now is no lost secret: no
// password of the unit's own is taken for it, before the setting was ever read and after.
func TestKeyUnreadForNow(t *testing.T) {
	u := masterkeytest.New(t, 1, "sealed")
	p := newPKI(t)
	for _, c := range []Config{classic(), {Mode: "radius", Transport: "tls", Servers: []string{"192.0.2.1:2083"}}} {
		dir := t.TempDir()
		path := filepath.Join(dir, File)
		if c.Transport == "tls" {
			csr, err := MakeRequest(dir, "u", nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := SetCert(dir, p.sign(t, csr), nil); err != nil {
				t.Fatal(err)
			}
			if err := SetCA(dir, p.caPEM); err != nil {
				t.Fatal(err)
			}
		}
		if err := Save(path, c); err != nil {
			t.Fatal(err)
		}
		users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
		if err != nil {
			t.Fatal(err)
		}
		users.Create("ann", "own-password-1", auth.RoleAdmin, nil, nil, false)
		asked := 0
		ch := &Checker{Users: users, Path: path, ask: func(_ context.Context, got Config, _, _, _ string) Result {
			asked++
			if got.Secret != c.Secret {
				t.Error("asked with another secret")
			}
			return Result{Reached: true}
		}}
		login := func(why string) {
			t.Helper()
			if _, ok, how := ch.Login(context.Background(), "ann", "own-password-1", ""); ok {
				t.Fatalf("%s: the unit's own password was taken: %s", why, how)
			}
		}
		u.Unreadable(true)
		login("never read")
		if asked != 0 {
			t.Fatal("a server was asked")
		}
		u.Form("clear")
		if err := Reform(dir); err == nil {
			t.Fatal("a form that could not be made is reported as made")
		}
		u.Form("sealed")
		u.Unreadable(false)
		login("read")
		u.Unreadable(true)
		login("read before")
		if asked != 2 {
			t.Fatalf("asked %d times", asked)
		}
		u.Unreadable(false)
	}
}

// TestKeyChipSilent: when the chip with the unit's key cannot be read, nobody knows whether the key
// is there: a login whose secret or TLS key needs it is refused. With the key lost, the unit's own
// passwords count.
func TestKeyChipSilent(t *testing.T) {
	p := newPKI(t)
	for _, c := range []Config{classic(), {Mode: "radius", Transport: "tls", Servers: []string{"192.0.2.1:2083"}}} {
		u := masterkeytest.New(t, 1, "sealed")
		dir := t.TempDir()
		path := filepath.Join(dir, File)
		if c.Transport == "tls" {
			csr, err := MakeRequest(dir, "u", nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := SetCert(dir, p.sign(t, csr), nil); err != nil {
				t.Fatal(err)
			}
			if err := SetCA(dir, p.caPEM); err != nil {
				t.Fatal(err)
			}
		}
		if err := Save(path, c); err != nil {
			t.Fatal(err)
		}
		users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
		if err != nil {
			t.Fatal(err)
		}
		users.Create("ann", "own-password-1", auth.RoleAdmin, nil, nil, false)
		for word, own := range map[string]bool{masterkey.Unusable: false, masterkey.Lost: true} {
			u.NoKey(word)
			ch := &Checker{Users: users, Path: path, ask: func(context.Context, Config, string, string, string) Result {
				t.Error("a server was asked")
				return Result{}
			}}
			if _, ok, how := ch.Login(context.Background(), "ann", "own-password-1", ""); ok != own {
				t.Errorf("transport %q, key %s: %v: %s", c.Transport, word, ok, how)
			}
		}
	}
}

// TestReformLeavesAlone: what is in the form wanted is not written again (each sealing has
// another nonce, and the flash wears).
func TestReformLeavesAlone(t *testing.T) {
	masterkeytest.New(t, 1, "sealed")
	dir := t.TempDir()
	if _, err := MakeRequest(dir, "u", nil); err != nil {
		t.Fatal(err)
	}
	if err := Save(filepath.Join(dir, File), classic()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{File, PendingKeyFile} {
		was := contents(t, filepath.Join(dir, name))
		if err := Reform(dir); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(contents(t, filepath.Join(dir, name)), was) {
			t.Errorf("%s was written again", name)
		}
	}
}

// TestSaveAsksWithTheLock: the form is asked for when the lock is held, not before: a change of
// the form that has the lock meanwhile holds for the value too.
func TestSaveAsksWithTheLock(t *testing.T) {
	u := masterkeytest.New(t, 1, "clear")
	dir := t.TempDir()
	p := filepath.Join(dir, File)
	done := make(chan error)
	err := masterkey.Locked(dir, true, func() error {
		go func() { done <- Save(p, classic()) }()
		time.Sleep(200 * time.Millisecond)
		u.Form("sealed")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	masterkeytest.Nowhere(t, dir, theSecret)
}

// TestOffWithKeyUnread: a check that is off needs no secret: that nobody can read the one kept now
// locks nobody out; it is not lost by a change either.
func TestOffWithKeyUnread(t *testing.T) {
	u := masterkeytest.New(t, 1, "sealed")
	p := filepath.Join(t.TempDir(), File)
	c := classic()
	c.Mode = "off"
	if err := Save(p, c); err != nil {
		t.Fatal(err)
	}
	was := contents(t, p)
	u.Unreadable(true)
	got, err := Load(p)
	if err != nil || got.Mode != "off" || !IsUnread(got.Unread()) || got.Secret != "" {
		t.Fatal(got, err)
	}
	if err := Save(p, got); err == nil || !bytes.Equal(contents(t, p), was) {
		t.Fatal("written without its secret", err)
	}
}
