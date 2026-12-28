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
	if strings.Join(d.TLSCiphers, ",") != "AES-256-GCM,AES-128-GCM" {
		t.Fatalf("TLS ciphers %v", d.TLSCiphers)
	}
	if s := d.SSHDLines(); s != "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nCiphers aes256-ctr\nMACs hmac-sha2-256-etm@openssh.com\n" {
		t.Fatalf("sshd lines %q", s)
	}
}

func TestValidate(t *testing.T) {
	both := []string{"AES-256-GCM", "AES-128-GCM"}
	for name, c := range map[string]Config{
		"no TLS cipher":    {TLSCiphers: []string{}, Groups: []string{"P-384"}, SSHKex: []string{"curve25519-sha256"}, SSHCiphers: []string{"aes256-ctr"}, SSHMACs: []string{"hmac-sha2-256-etm@openssh.com"}},
		"TLS ciphers left": {Groups: []string{"P-384"}, SSHKex: []string{"curve25519-sha256"}, SSHCiphers: []string{"aes256-ctr"}, SSHMACs: []string{"hmac-sha2-256-etm@openssh.com"}},
		"ChaCha20 for TLS": {TLSCiphers: []string{"CHACHA20-POLY1305"}, Groups: []string{"P-384"}, SSHKex: []string{"curve25519-sha256"}, SSHCiphers: []string{"aes256-ctr"}, SSHMACs: []string{"hmac-sha2-256-etm@openssh.com"}},
		"no group":         {TLSCiphers: both, Groups: nil, SSHKex: []string{"curve25519-sha256"}, SSHCiphers: []string{"aes256-ctr"}, SSHMACs: []string{"hmac-sha2-256-etm@openssh.com"}},
		"unknown group":    {TLSCiphers: both, Groups: []string{"X25519"}, SSHKex: []string{"curve25519-sha256"}, SSHCiphers: []string{"aes256-ctr"}, SSHMACs: []string{"hmac-sha2-256-etm@openssh.com"}},
		"no kex":           {TLSCiphers: both, Groups: []string{"P-384"}, SSHCiphers: []string{"aes256-ctr"}, SSHMACs: []string{"hmac-sha2-256-etm@openssh.com"}},
		"a stream cipher":  {TLSCiphers: both, Groups: []string{"P-384"}, SSHKex: []string{"curve25519-sha256"}, SSHCiphers: []string{"chacha20-poly1305@openssh.com"}, SSHMACs: []string{"hmac-sha2-256-etm@openssh.com"}},
		"no mac":           {TLSCiphers: both, Groups: []string{"P-384"}, SSHKex: []string{"curve25519-sha256"}, SSHCiphers: []string{"aes256-ctr"}},
		"twice":            {TLSCiphers: both, Groups: []string{"P-384", "P-384"}, SSHKex: []string{"curve25519-sha256"}, SSHCiphers: []string{"aes256-ctr"}, SSHMACs: []string{"hmac-sha2-256-etm@openssh.com"}},
		"a line in a name": {TLSCiphers: both, Groups: []string{"P-384"}, SSHKex: []string{"curve25519-sha256\nPermitRootLogin yes"}, SSHCiphers: []string{"aes256-ctr"}, SSHMACs: []string{"hmac-sha2-256-etm@openssh.com"}},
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
	c.TLSCiphers = []string{"AES-128-GCM", "AES-256-GCM"}
	c = c.Normal()
	if strings.Join(c.Groups, ",") != "SecP384r1MLKEM1024,P-256" || strings.Join(c.SSHCiphers, ",") != "aes256-ctr,aes128-ctr" || strings.Join(c.TLSCiphers, ",") != "AES-256-GCM,AES-128-GCM" {
		t.Fatalf("%v %v", c.Groups, c.SSHCiphers)
	}
}

// Could the browser of a connection connect again? By what it offered; if that is not known,
// only by what the connection has.
func TestTakes(t *testing.T) {
	const (
		s256, s128 = tls.TLS_AES_256_GCM_SHA384, tls.TLS_AES_128_GCM_SHA256
		e256, e128 = tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
		r256, r128 = tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
		v13, v12   = tls.VersionTLS13, tls.VersionTLS12
		mlkem      = tls.X25519MLKEM768
	)
	browser := &Offer{Groups: []tls.CurveID{mlkem, tls.X25519, tls.CurveP256, tls.CurveP384}, Suites: []uint16{s128, s256, e128, r128, e256, r256}}
	with := func(tls12 bool, groups, ciphers string) Config {
		c := Default()
		c.TLS12, c.Groups, c.TLSCiphers = tls12, strings.Split(groups, ","), strings.Split(ciphers, ",")
		return c
	}
	const both = "AES-256-GCM,AES-128-GCM"
	for _, x := range []struct {
		what   string
		c      Config
		ver    uint16
		group  tls.CurveID
		suite  uint16
		o      *Offer
		groups string // what ClientOf has
		cipher string
		want   bool
	}{
		{"the defaults", Default(), v13, mlkem, s256, browser, "X25519MLKEM768,P-384,P-256", both, true},
		{"P-384 or stronger, the browser has P-384 too", with(false, "SecP384r1MLKEM1024,P-384", "AES-256-GCM"), v13, mlkem, s256, browser, "X25519MLKEM768,P-384,P-256", both, true},
		{"the same, the offer not known", with(false, "SecP384r1MLKEM1024,P-384", "AES-256-GCM"), v13, mlkem, s256, nil, "X25519MLKEM768", "AES-256-GCM", false},
		{"none of its groups", with(false, "SecP384r1MLKEM1024,P-521", both), v13, mlkem, s256, browser, "X25519MLKEM768,P-384,P-256", both, false},
		{"the cipher in use goes, it has the other", with(false, "P-256", "AES-128-GCM"), v13, tls.CurveP256, s256, browser, "X25519MLKEM768,P-384,P-256", both, true},
		{"the only cipher it has goes", with(false, "P-256", "AES-256-GCM"), v13, tls.CurveP256, s128, &Offer{Groups: browser.Groups, Suites: []uint16{s128}}, "X25519MLKEM768,P-384,P-256", "AES-128-GCM", false},
		{"the cipher in use goes, the offer not known", with(false, "P-256", "AES-128-GCM"), v13, tls.CurveP256, s256, nil, "P-256", "AES-256-GCM", false},
		{"TLS 1.3 with AES-256 for TLS 1.2 only", with(false, "P-256", "AES-256-GCM"), v13, tls.CurveP256, s128, &Offer{Suites: []uint16{s128, e256}}, "P-256", "AES-128-GCM", false},
		{"it came on TLS 1.2, which goes", Default(), v12, tls.CurveP256, e256, browser, "P-384,P-256", both, false},
		{"TLS 1.2, which stays", with(true, "P-384", "AES-128-GCM"), v12, tls.CurveP256, e256, browser, "P-384,P-256", both, true},
		{"TLS 1.2 with a hybrid group left alone", with(true, "X25519MLKEM768", both), v12, tls.CurveP256, e256, browser, "P-384,P-256", both, false},
		{"TLS 1.2, AES-128 for the other kind of certificate only", with(true, "P-256", "AES-128-GCM"), v12, tls.CurveP256, e256, &Offer{Suites: []uint16{e256, r128}}, "P-256", "AES-256-GCM", false},
		{"no cipher of ours", Default(), v13, mlkem, tls.TLS_CHACHA20_POLY1305_SHA256, nil, "X25519MLKEM768", "", false},
	} {
		who := ClientOf(x.ver, x.group, x.suite, x.o)
		if g, ci := strings.Join(who.Groups, ","), strings.Join(who.Ciphers, ","); g != x.groups || ci != x.cipher {
			t.Errorf("%s: the client has %q, %q", x.what, g, ci)
		}
		if got := x.c.Takes(who); got != x.want {
			t.Errorf("%s: %v", x.what, got)
		}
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

// A file from before the TLS ciphers' setting (or with null for them) means both on; an
// empty list or an unknown name does not.
func TestLoadWithoutTLSCiphers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crypto.json")
	const rest = `"tls_groups":["P-384"],"ssh_kex":["curve25519-sha256"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-256-etm@openssh.com"]}`
	for _, f := range []string{`{` + rest, `{"tls_ciphers":null,` + rest} {
		os.WriteFile(path, []byte(f), 0o600)
		if c, err := Load(path); err != nil || strings.Join(c.TLSCiphers, ",") != "AES-256-GCM,AES-128-GCM" || strings.Join(c.Groups, ",") != "P-384" {
			t.Errorf("%s: %v %+v", f, err, c)
		}
	}
	for _, f := range []string{`{"tls_ciphers":[],` + rest, `{"tls_ciphers":["AES-192-GCM"],` + rest} {
		os.WriteFile(path, []byte(f), 0o600)
		if _, err := Load(path); err == nil {
			t.Errorf("%s: taken", f)
		}
	}
	c := Default()
	c.TLSCiphers = []string{"AES-256-GCM"}
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	if back, err := Load(path); err != nil || !back.Equal(c) || back.Equal(Default()) {
		t.Fatalf("%v %+v", err, back)
	}
}
