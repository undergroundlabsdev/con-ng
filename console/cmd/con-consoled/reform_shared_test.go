// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/masterkey/masterkeytest"
	"con-ng/console/internal/offboxcfg"
	"con-ng/console/internal/systems"
)

// The two makes' services keep the same files: shared has one state folder in either form,
// sealed with the key of masterkeytest's unit 1, and console-c/tests/test_sealing.c does with it
// what is done here. CON_NG_SEALED_FIXTURE=write makes it anew.
const shared = "../../../console-c/tests/fixtures/sealed/state"

func files(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, e := range es {
		if e.Name() == "sealing.lock" {
			continue
		}
		if out[e.Name()], err = os.ReadFile(filepath.Join(dir, e.Name())); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func copied(t *testing.T, from string) string {
	t.Helper()
	to := t.TempDir()
	for name, b := range files(t, from) {
		if err := os.WriteFile(filepath.Join(to, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return to
}

func makeShared(t *testing.T, dir string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join("../../../console-c/tests/fixtures", p))
		must(err)
		return string(b)
	}
	s, err := systems.Load(dir)
	must(err)
	_, err = s.ImportKey("LAB", read("systems/keys/throwaway-test-key-ecdsa-p384-pkcs8.pem"), "root1")
	must(err)
	d := systems.Def{N: 101, Name: "core-switch", Host: "192.0.2.7", TCPPort: 2222, Username: "netadmin", Key: "LAB"}
	must(s.Set(d, "root1"))
	const host = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
	err = s.PinKey(101, host)
	must(err)
	pw := "fixture password <1> \"ä\""
	must(s.SetPassword(101, &pw, nil))
	c := offboxcfg.Default()
	c.Host, c.User, c.HostKey = "192.0.2.9", "backup", host
	must(offboxcfg.Save(filepath.Join(dir, offboxcfg.File), c))
	must(os.WriteFile(filepath.Join(dir, "offbox-backup-secret.json"), []byte("{\n  \"password\": \"fixture password 2\",\n  \"password_for\": \"backup@192.0.2.9:22\",\n  \"key\": \"fixture key\\n\",\n  \"public\": \"fixture public\"\n}\n"), 0o600))
	must(aaa.Save(filepath.Join(dir, aaa.File), aaa.Config{Mode: "radius", Servers: []string{"192.0.2.1:1812", "192.0.2.2:1812"}, Secret: "fixture secret & <3>", TimeoutS: 3}))
	must(os.WriteFile(filepath.Join(dir, aaa.ClientFile), []byte(read("aaa/chain.pem")+read("aaa/key.pem")), 0o600))
	must(os.WriteFile(filepath.Join(dir, aaa.PendingKeyFile), []byte(read("aaa/key.pem")), 0o600))
}

func TestSharedState(t *testing.T) {
	u := masterkeytest.New(t, 1, "clear")
	do := func(dir, form string) {
		t.Helper()
		u.Form(form)
		if err := reform(dir, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	if os.Getenv("CON_NG_SEALED_FIXTURE") == "write" {
		for _, form := range []string{"clear", "sealed"} {
			to := filepath.Join(shared, form)
			os.RemoveAll(to)
			if err := os.MkdirAll(to, 0o755); err != nil {
				t.Fatal(err)
			}
			from := filepath.Join(shared, "clear")
			if form == "clear" {
				from = t.TempDir()
				makeShared(t, from)
			}
			dir := copied(t, from)
			do(dir, form)
			for name, b := range files(t, dir) {
				if err := os.WriteFile(filepath.Join(to, name), b, 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	same := func(dir string) {
		t.Helper()
		got, want := files(t, dir), files(t, filepath.Join(shared, "clear"))
		if len(got) != len(want) {
			t.Fatalf("%d files, not %d", len(got), len(want))
		}
		for name, b := range want {
			if !bytes.Equal(got[name], b) {
				t.Errorf("%s: %s\nwant %s", name, got[name], b)
			}
		}
	}
	dir := copied(t, filepath.Join(shared, "sealed"))
	do(dir, "clear")
	same(dir)
	do(dir, "sealed")
	masterkeytest.Nowhere(t, dir, "fixture password")
	masterkeytest.Nowhere(t, dir, "fixture key")
	masterkeytest.Nowhere(t, dir, "fixture secret")
	masterkeytest.Nowhere(t, dir, "PRIVATE KEY")
	do(dir, "clear")
	same(dir)
}
