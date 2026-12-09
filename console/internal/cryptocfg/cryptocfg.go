// SPDX-License-Identifier: GPL-2.0-only

// Package cryptocfg is which cryptography the unit offers, as an administrator sets it (the
// web UI's Crypto panel, or con-crypto): for the web UI, the TLS versions and key exchange
// groups; for SSH (port 22 and the device ports), the key exchanges, ciphers and MACs. It
// is kept in crypto.json in the service's state directory; with no file, the defaults.
//
// Only what the unit can do is offered. The web UI's TLS is Go's in FIPS 140 mode: TLS
// 1.3's cipher suites are not a setting there (AES-GCM), and plain X25519 is not allowed.
// SSH is OpenSSH built without OpenSSL: no NIST-curve key exchange, no GCM, and the
// stream cipher the owner ruled out (2026-12-02) is never offered.
package cryptocfg

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"con-ng/console/internal/safefile"
)

// Choice is one algorithm offered, strongest first in its list.
type Choice struct {
	Name string `json:"name"`
	PQ   bool   `json:"pq"`   // post-quantum (a hybrid with a classic one)
	Note string `json:"note"` // for the panel
	Def  bool   `json:"default"`
}

// The catalog.
var (
	Groups = []Choice{
		{Name: "SecP384r1MLKEM1024", PQ: true, Note: "ML-KEM-1024 with P-384", Def: true},
		{Name: "SecP256r1MLKEM768", PQ: true, Note: "ML-KEM-768 with P-256", Def: true},
		{Name: "X25519MLKEM768", PQ: true, Note: "ML-KEM-768 with X25519: what browsers offer", Def: true},
		{Name: "P-384", Note: "classic", Def: true},
		{Name: "P-256", Note: "classic", Def: true},
		{Name: "P-521", Note: "classic", Def: true},
	}
	SSHKex = []Choice{
		{Name: "mlkem768x25519-sha256", PQ: true, Note: "ML-KEM-768 with X25519 (OpenSSH 9.9 and later)", Def: true},
		{Name: "sntrup761x25519-sha512@openssh.com", PQ: true, Note: "Streamlined NTRU Prime with X25519 (OpenSSH 9.0 and later)"},
		{Name: "curve25519-sha256", Note: "classic", Def: true},
	}
	SSHCiphers = []Choice{
		{Name: "aes256-ctr", Note: "AES-256", Def: true},
		{Name: "aes192-ctr", Note: "AES-192"},
		{Name: "aes128-ctr", Note: "AES-128"},
	}
	SSHMACs = []Choice{
		{Name: "hmac-sha2-512-etm@openssh.com", Note: "HMAC-SHA2-512"},
		{Name: "hmac-sha2-256-etm@openssh.com", Note: "HMAC-SHA2-256", Def: true},
		{Name: "umac-128-etm@openssh.com", Note: "UMAC-128"},
	}
)

var curveIDs = map[string]tls.CurveID{
	"SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024, "SecP256r1MLKEM768": tls.SecP256r1MLKEM768,
	"X25519MLKEM768": tls.X25519MLKEM768, "P-384": tls.CurveP384, "P-256": tls.CurveP256, "P-521": tls.CurveP521,
}

// Config is the unit's choice.
type Config struct {
	TLS12      bool     `json:"tls12"` // offer TLS 1.2 as well as 1.3
	Groups     []string `json:"tls_groups"`
	SSHKex     []string `json:"ssh_kex"`
	SSHCiphers []string `json:"ssh_ciphers"`
	SSHMACs    []string `json:"ssh_macs"`
}

func defaults(cs []Choice) []string {
	var out []string
	for _, c := range cs {
		if c.Def {
			out = append(out, c.Name)
		}
	}
	return out
}

// Default is the unit's choice until an administrator makes another.
func Default() Config {
	return Config{Groups: defaults(Groups), SSHKex: defaults(SSHKex), SSHCiphers: defaults(SSHCiphers), SSHMACs: defaults(SSHMACs)}
}

func check(what string, names []string, cs []Choice) error {
	if len(names) == 0 {
		return fmt.Errorf("%s: at least one is needed", what)
	}
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			return fmt.Errorf("%s: %q is there twice", what, n)
		}
		seen[n] = true
		if !slices.ContainsFunc(cs, func(c Choice) bool { return c.Name == n }) {
			return fmt.Errorf("%s: %q is not one the unit offers", what, n)
		}
	}
	return nil
}

// Validate says whether the choice can be used: each list known names, none twice, at
// least one in each.
func (c Config) Validate() error {
	return errors.Join(check("TLS groups", c.Groups, Groups), check("SSH key exchange", c.SSHKex, SSHKex),
		check("SSH ciphers", c.SSHCiphers, SSHCiphers), check("SSH MACs", c.SSHMACs, SSHMACs))
}

func inOrder(names []string, cs []Choice) []string {
	var out []string
	for _, c := range cs {
		if slices.Contains(names, c.Name) {
			out = append(out, c.Name)
		}
	}
	return out
}

// Normal puts each list in the catalog's order, the strongest first.
func (c Config) Normal() Config {
	return Config{TLS12: c.TLS12, Groups: inOrder(c.Groups, Groups), SSHKex: inOrder(c.SSHKex, SSHKex),
		SSHCiphers: inOrder(c.SSHCiphers, SSHCiphers), SSHMACs: inOrder(c.SSHMACs, SSHMACs)}
}

// pqAll is every post-quantum choice of a list.
func pqAll(cs []Choice) []string {
	var out []string
	for _, c := range cs {
		if c.PQ {
			out = append(out, c.Name)
		}
	}
	return out
}

// PostQuantumOnly is c with every key exchange post-quantum: all the post-quantum ones the
// unit has, no classic one.
func (c Config) PostQuantumOnly() Config {
	c = c.Normal()
	c.Groups = pqAll(Groups)
	c.SSHKex = pqAll(SSHKex)
	return c
}

// IsPostQuantumOnly says whether every key exchange offered is post-quantum.
func (c Config) IsPostQuantumOnly() bool {
	for _, l := range []struct {
		names []string
		cs    []Choice
	}{{c.Groups, Groups}, {c.SSHKex, SSHKex}} {
		for _, n := range l.names {
			if i := slices.IndexFunc(l.cs, func(x Choice) bool { return x.Name == n }); i < 0 || !l.cs[i].PQ {
				return false
			}
		}
	}
	return true
}

// Equal says whether two choices are the same.
func (c Config) Equal(o Config) bool {
	return c.TLS12 == o.TLS12 && slices.Equal(c.Groups, o.Groups) && slices.Equal(c.SSHKex, o.SSHKex) &&
		slices.Equal(c.SSHCiphers, o.SSHCiphers) && slices.Equal(c.SSHMACs, o.SSHMACs)
}

// Curves are the TLS groups, in order, for tls.Config.CurvePreferences.
func (c Config) Curves() []tls.CurveID {
	var out []tls.CurveID
	for _, g := range c.Normal().Groups {
		out = append(out, curveIDs[g])
	}
	return out
}

// MinVersion is the oldest TLS version offered.
func (c Config) MinVersion() uint16 {
	if c.TLS12 {
		return tls.VersionTLS12
	}
	return tls.VersionTLS13
}

// Allows says whether a connection made with this TLS version and group would still be
// taken (an administrator must not cut off the very browser making the change).
func (c Config) Allows(version uint16, group tls.CurveID) bool {
	return version >= c.MinVersion() && slices.Contains(c.Curves(), group)
}

// GroupName is a group's name in the catalog ("" if not one of them).
func GroupName(id tls.CurveID) string {
	for n, v := range curveIDs {
		if v == id {
			return n
		}
	}
	return ""
}

// SSHDLines are the lines of the SSH servers' configuration for c (both include them
// before their own lines, and the first value given wins).
func (c Config) SSHDLines() string {
	n := c.Normal()
	return "KexAlgorithms " + strings.Join(n.SSHKex, ",") + "\nCiphers " + strings.Join(n.SSHCiphers, ",") +
		"\nMACs " + strings.Join(n.SSHMACs, ",") + "\n"
}

// Load reads the choice kept at path; the defaults if there is no file.
func Load(path string) (Config, error) {
	data, err := safefile.Read(path)
	if errors.Is(err, os.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return Config{}, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return c.Normal(), nil
}

// Save keeps c at path, whole or not at all.
func Save(path string, c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c.Normal(), "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".crypto-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return safefile.Rename(tmp.Name(), path)
}
