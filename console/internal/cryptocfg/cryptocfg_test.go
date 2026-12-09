// SPDX-License-Identifier: GPL-2.0-only

package cryptocfg

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The defaults are what the unit had before these settings: TLS 1.3 with every group the
// FIPS mode allows, the hybrids first; SSH with the post-quantum hybrid first and plain
// Curve25519 as the fallback, AES-256-CTR, HMAC-SHA2-256.
func TestDefaults(t *testing.T) {
	d := Default()
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	if d.TLS12 {
		t.Error("TLS 1.2 on by default")
	}
	want := []tls.CurveID{tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768, tls.X25519MLKEM768, tls.CurveP384, tls.CurveP256, tls.CurveP521}
	got := d.Curves()
	if len(got) != len(want) {
		t.Fatalf("curves %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("curves %v, want %v", got, want)
		}
	}
	if s := d.SSHDLines(); s != "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nCiphers aes256-ctr\nMACs hmac-sha2-256-etm@openssh.com\n" {
		t.Fatalf("sshd lines %q", s)
	}
}

func TestValidate(t *testing.T) {
	for name, c := range map[string]Config{
		"no group":         {Groups: nil, SSHKex: []string{"curve25519-sha256"}, SSHCiphers: []string{"aes256-ctr"}, SSHMACs: []string{"hmac-sha2-256-etm@openssh.com"}},
		"unknown group":    {Groups: []string{"X25519"}, SSHKex: []string{"curve25519-sha256"}, SSHCiphers: []string{"aes256-ctr"}, SSHMACs: []string{"hmac-sha2-256-etm@openssh.com"}},
		"no kex":           {Groups: []string{"P-384"}, SSHCiphers: []string{"aes256-ctr"}, SSHMACs: []string{"hmac-sha2-256-etm@openssh.com"}},
		"a stream cipher":  {Groups: []string{"P-384"}, SSHKex: []string{"curve25519-sha256"}, SSHCiphers: []string{"chacha20-poly1305@openssh.com"}, SSHMACs: []string{"hmac-sha2-256-etm@openssh.com"}},
		"no mac":           {Groups: []string{"P-384"}, SSHKex: []string{"curve25519-sha256"}, SSHCiphers: []string{"aes256-ctr"}},
		"twice":            {Groups: []string{"P-384", "P-384"}, SSHKex: []string{"curve25519-sha256"}, SSHCiphers: []string{"aes256-ctr"}, SSHMACs: []string{"hmac-sha2-256-etm@openssh.com"}},
		"a line in a name": {Groups: []string{"P-384"}, SSHKex: []string{"curve25519-sha256\nPermitRootLogin yes"}, SSHCiphers: []string{"aes256-ctr"}, SSHMACs: []string{"hmac-sha2-256-etm@openssh.com"}},
	} {
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Post-quantum only: what is left when every classic key exchange is taken out.
func TestPostQuantumOnly(t *testing.T) {
	c := Default().PostQuantumOnly()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, g := range c.Groups {
		if !strings.Contains(g, "MLKEM") {
			t.Errorf("group %s", g)
		}
	}
	if strings.Join(c.SSHKex, ",") != "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com" {
		t.Errorf("kex %v", c.SSHKex)
	}
	if !c.IsPostQuantumOnly() || Default().IsPostQuantumOnly() {
		t.Error("IsPostQuantumOnly")
	}
}

// The order is always the catalog's (strongest first), whatever order they were given in.
func TestOrderIsTheCatalogs(t *testing.T) {
	c := Default()
	c.Groups = []string{"P-256", "SecP384r1MLKEM1024"}
	c.SSHCiphers = []string{"aes128-ctr", "aes256-ctr"}
	c = c.Normal()
	if strings.Join(c.Groups, ",") != "SecP384r1MLKEM1024,P-256" || strings.Join(c.SSHCiphers, ",") != "aes256-ctr,aes128-ctr" {
		t.Fatalf("%v %v", c.Groups, c.SSHCiphers)
	}
}

// Would a connection with this version and group still be taken?
func TestAllows(t *testing.T) {
	c := Default()
	if !c.Allows(tls.VersionTLS13, tls.X25519MLKEM768) || c.Allows(tls.VersionTLS12, tls.CurveP384) {
		t.Error("defaults")
	}
	c = c.PostQuantumOnly()
	if c.Allows(tls.VersionTLS13, tls.CurveP384) {
		t.Error("classic allowed in post-quantum only")
	}
}

func TestLoadSave(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "crypto.json")
	c, err := Load(path)
	if err != nil || !c.Equal(Default()) {
		t.Fatalf("missing file: %v %+v", err, c)
	}
	c.TLS12 = true
	c.SSHMACs = []string{"hmac-sha2-512-etm@openssh.com"}
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	back, err := Load(path)
	if err != nil || !back.Equal(c) {
		t.Fatalf("%v %+v", err, back)
	}
	os.WriteFile(path, []byte(`{"tls_groups":["X25519"]}`), 0o600)
	if _, err := Load(path); err == nil {
		t.Fatal("a bad file was taken")
	}
}
