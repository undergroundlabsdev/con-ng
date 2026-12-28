// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"fmt"
	"slices"
	"strings"

	"con-ng/console/internal/systems"
)

// SetAlgo is one algorithm Choose set for a kind.
type SetAlgo struct {
	List   string `json:"list"` // kex, hostkeys, ciphers or macs
	Name   string `json:"name"`
	Legacy bool   `json:"legacy"`
}

func (s SetAlgo) String() string {
	if s.Legacy {
		return s.List + " " + s.Name + " (legacy)"
	}
	return s.List + " " + s.Name
}

// strength is Choose's order of each kind, strongest first: its own, independent of the
// catalogue's (for display) and of OpenSSH's preference. It holds every catalogue name of
// the kind exactly once (a test keeps it so).
var strength = map[string][]string{
	// Post-quantum hybrids; elliptic curves by size; the fixed SHA-2 finite-field groups,
	// largest first; the SHA-2 group exchange (its group may be 1024 bits with this client);
	// then the retired SHA-1 ones.
	"kex": {"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
		"ecdh-sha2-nistp521", "ecdh-sha2-nistp384", "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
		"diffie-hellman-group18-sha512", "diffie-hellman-group16-sha512", "diffie-hellman-group14-sha256",
		"diffie-hellman-group-exchange-sha256", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1",
		"diffie-hellman-group1-sha1"},
	// AES-256, -192, -128; within a size GCM, CTR, CBC; 3DES last.
	"ciphers": {"aes256-gcm@openssh.com", "aes256-ctr", "aes256-cbc", "aes192-ctr", "aes192-cbc",
		"aes128-gcm@openssh.com", "aes128-ctr", "aes128-cbc", "3des-cbc"},
	"macs": {"hmac-sha2-512-etm@openssh.com", "hmac-sha2-512", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-256",
		"umac-128-etm@openssh.com", "umac-128@openssh.com", "hmac-sha1-etm@openssh.com", "hmac-sha1",
		"umac-64-etm@openssh.com", "umac-64@openssh.com", "hmac-sha1-96", "hmac-md5"},
	// The post-quantum hybrid; then the curves by size, as the owner's rule has them (P-384
	// and above; Ed25519 to go), Ed25519 between P-384 and P-256; RSA by its hash.
	"hostkeys": {"ssh-mldsa44-ed25519", "ecdsa-sha2-nistp521", "ecdsa-sha2-nistp384", "ssh-ed25519", "ecdsa-sha2-nistp256",
		"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"},
}

// kinds are the lists in the order Choose takes them, with their words for people.
var kinds = []struct{ list, words string }{
	{"kex", "key exchange method"}, {"hostkeys", "host-key algorithm"}, {"ciphers", "cipher"}, {"macs", "MAC"}}

func offerOf(o Offer, list string) []string {
	switch list {
	case "kex":
		return o.Kex
	case "hostkeys":
		return o.HostKeys
	case "ciphers":
		return o.Ciphers
	}
	return o.MACs
}

// Choose makes definition d fit what the system offers, kind by kind: where what d would
// offer (its choice, or the defaults) shares a name with the system, the kind is left as it
// is; where it shares none, the strongest of the system's that the catalogue has (strength;
// never ChaCha20, never a certificate) becomes the kind's one choice. A kind with nothing
// shared is an error saying what the system offers. set is what was set, in Choose's order.
// The definition given back holds no name the catalogue no longer offers (systems.Retired),
// so that it can be saved.
func Choose(d systems.Def, o Offer) (systems.Def, []SetAlgo, error) {
	d.Algorithms = systems.Algos{Kex: current(d.Algorithms.Kex, "kex"), Ciphers: current(d.Algorithms.Ciphers, "ciphers"),
		MACs: current(d.Algorithms.MACs, "macs"), HostKeys: current(d.Algorithms.HostKeys, "hostkeys")}
	marks := map[string]string{}
	for _, c := range systems.Catalogue() {
		marks[c.List+" "+c.Name] = c.Mark
	}
	var set []SetAlgo
	// With a host key accepted, host keys of its type are the ones that count, while the
	// system offers any (KeyGone says when it no longer does).
	pinned, _, _ := strings.Cut(d.HostKey, " ")
	if pinned != "" && KeyGone(d, o) {
		pinned = ""
	}
	for _, k := range kinds {
		theirs := offerOf(o, k.list)
		ofType := func(n string) bool { return k.list != "hostkeys" || pinned == "" || keyType(n) == pinned }
		shared := false
		for _, n := range Offered(d, k.list) {
			if slices.Contains(theirs, n) && ofType(n) {
				shared = true
				break
			}
		}
		if shared {
			continue
		}
		pick := ""
		for _, n := range strength[k.list] {
			if marks[k.list+" "+n] != "" && !isChaCha(n) && keyType(n) != "" && slices.Contains(theirs, n) && ofType(n) {
				pick = n
				break
			}
		}
		if pick == "" {
			return d, nil, fmt.Errorf("the unit has no %s this system offers: it offers %s", k.words, offerText(theirs))
		}
		switch k.list {
		case "kex":
			d.Algorithms.Kex = []string{pick}
		case "hostkeys":
			d.Algorithms.HostKeys = []string{pick}
		case "ciphers":
			d.Algorithms.Ciphers = []string{pick}
		case "macs":
			d.Algorithms.MACs = []string{pick}
		}
		set = append(set, SetAlgo{List: k.list, Name: pick, Legacy: marks[k.list+" "+pick] == systems.MarkLegacy})
	}
	return d, set, nil
}

// KeyGone says whether d has a host key accepted of a type the system no longer offers: the
// connection cannot use it, and only a new key accepted lets it connect again.
func KeyGone(d systems.Def, o Offer) bool {
	pinned, _, _ := strings.Cut(d.HostKey, " ")
	if pinned == "" {
		return false
	}
	for _, a := range o.HostKeys {
		if keyType(a) == pinned {
			return false
		}
	}
	return true
}

// current is a definition's list without the names the catalogue no longer offers.
func current(names []string, list string) []string {
	var out []string
	for _, n := range names {
		if !systems.Retired(list, n) {
			out = append(out, n)
		}
	}
	return out
}

// KeyType is the type of key a host-key algorithm signs with ("ssh-rsa" for rsa-sha2-512);
// "" for a certificate's.
func KeyType(alg string) string { return keyType(alg) }

func offerText(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

func isChaCha(name string) bool { return strings.Contains(strings.ToLower(name), "chacha20") }
