// SPDX-License-Identifier: GPL-2.0-only

// Package cryptocfg is which cryptography the unit offers, as an administrator sets it (the
// web UI's Crypto panel, or con-crypto): for the web UI, the TLS versions, key exchange
// groups and ciphers; for SSH (port 22 and the device ports), the key exchanges, ciphers and MACs. It
// is kept in crypto.json in the service's state directory; with no file, the defaults.
//
// Only what the unit can do is offered. The web UI's TLS is Go's in FIPS 140 mode: AES-GCM
// only, and plain X25519 is not allowed. Go itself has no setting for TLS 1.3's cipher suites
// and ignores one silently: the unit's Go is patched to take it (see
// internal/mship/tlsprofile), and TestLiveTLSCiphers fails with a Go that is not.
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
	TLSCiphers = []Choice{
		{Name: "AES-256-GCM", Note: "AES-256", Def: true},
		{Name: "AES-128-GCM", Note: "AES-128", Def: true},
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

// tlsSuites are the TLS suites of each cipher: TLS 1.3's, then TLS 1.2's (with ECDHE, for
// each kind of certificate).
var tlsSuites = map[string][]uint16{
	"AES-256-GCM": {tls.TLS_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
	"AES-128-GCM": {tls.TLS_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
}

// Config is the unit's choice. TLSCiphers is missing in files from before that setting: Load
// then has them all.
type Config struct {
	TLS12      bool     `json:"tls12"` // offer TLS 1.2 as well as 1.3
	Groups     []string `json:"tls_groups"`
	TLSCiphers []string `json:"tls_ciphers"`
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
	return Config{Groups: defaults(Groups), TLSCiphers: defaults(TLSCiphers), SSHKex: defaults(SSHKex), SSHCiphers: defaults(SSHCiphers), SSHMACs: defaults(SSHMACs)}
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
	return errors.Join(check("TLS groups", c.Groups, Groups), check("TLS ciphers", c.TLSCiphers, TLSCiphers),
		check("SSH key exchange", c.SSHKex, SSHKex),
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
	return Config{TLS12: c.TLS12, Groups: inOrder(c.Groups, Groups), TLSCiphers: inOrder(c.TLSCiphers, TLSCiphers), SSHKex: inOrder(c.SSHKex, SSHKex),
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
	return c.TLS12 == o.TLS12 && slices.Equal(c.Groups, o.Groups) && slices.Equal(c.TLSCiphers, o.TLSCiphers) && slices.Equal(c.SSHKex, o.SSHKex) &&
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

// Suites are the TLS suites of the ciphers chosen, the strongest first, for
// tls.Config.CipherSuites.
func (c Config) Suites() []uint16 {
	var out []uint16
	for _, n := range c.Normal().TLSCiphers {
		out = append(out, tlsSuites[n]...)
	}
	return out
}

// Client is what is known of the browser on a connection, in the catalog's names and order:
// the TLS version, and the groups and ciphers it could connect with. The version is the newest
// it has (the unit always offers TLS 1.3).
type Client struct {
	Version uint16
	Groups  []string
	Ciphers []string
}

// ClientOf is the client of a connection with this version, group and suite, which offered
// these (Offer; nil if that is not known: then it is only known to have what it uses). On TLS
// 1.2 the hybrid groups are of no use to it, nor suites for another kind of certificate than
// the unit's.
func ClientOf(version uint16, group tls.CurveID, suite uint16, o *Offer) Client {
	if o == nil {
		o = &Offer{}
	}
	c := Client{Version: version}
	for _, g := range Groups {
		id := curveIDs[g.Name]
		if id == group || slices.Contains(o.Groups, id) && (version >= tls.VersionTLS13 || !g.PQ) {
			c.Groups = append(c.Groups, g.Name)
		}
	}
	kind := -1 // the suite's place in its cipher's list: the same for the unit's certificate
	for _, s := range tlsSuites {
		kind = max(kind, slices.Index(s, suite))
	}
	for _, n := range TLSCiphers {
		if kind >= 0 && (tlsSuites[n.Name][kind] == suite || slices.Contains(o.Suites, tlsSuites[n.Name][kind])) {
			c.Ciphers = append(c.Ciphers, n.Name)
		}
	}
	return c
}

// Takes says whether the client could still connect with c in force (an administrator must
// not cut off the very browser making the change).
func (c Config) Takes(who Client) bool {
	has := func(names, of []string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return slices.Contains(of, n) })
	}
	return who.Version >= c.MinVersion() && has(c.Groups, who.Groups) && has(c.TLSCiphers, who.Ciphers)
}

// CipherName is the cipher of a TLS suite in the catalog ("" if not one of them).
func CipherName(suite uint16) string {
	for n, s := range tlsSuites {
		if slices.Contains(s, suite) {
			return n
		}
	}
	return ""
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

// Damaged says of Load's error that the file was read and holds no choice; any other error
// (a read that failed, no plain file) says nothing of the choice kept.
func Damaged(err error) bool {
	var d damaged
	return errors.As(err, &d)
}

type damaged struct{ error }

func (d damaged) Unwrap() error { return d.error }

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
		return Config{}, damaged{fmt.Errorf("%s: %w", path, err)}
	}
	if c.TLSCiphers == nil { // from before the setting
		c.TLSCiphers = defaults(TLSCiphers)
	}
	if err := c.Validate(); err != nil {
		return Config{}, damaged{fmt.Errorf("%s: %w", path, err)}
	}
	return c.Normal(), nil
}

// Encode is c as its file holds it.
func Encode(c Config) ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(c.Normal(), "", "  ")
	return append(data, '\n'), err
}

// Save keeps c at path, whole or not at all.
func Save(path string, c Config) error {
	data, err := Encode(c)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".crypto-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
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
