// SPDX-License-Identifier: GPL-2.0-only

package systems

import (
	"slices"
	"strings"
)

// The marks of the catalogue's algorithms.
const (
	MarkDefault = "default"           // OpenSSH offers it without being asked
	MarkAllowed = "allowed"           // offered only when chosen, and not retired
	MarkLegacy  = "legacy (insecure)" // retired: only for a device that has nothing better
)

// Choice is one algorithm a system's definition may name: List is the definition's list it
// belongs in (kex, ciphers, macs or hostkeys).
type Choice struct {
	Name string `json:"name"`
	List string `json:"list"`
	Mark string `json:"mark"`
	Hint string `json:"hint,omitempty"` // what to know of it beside its mark ("" for nothing)
}

// The client's defaults are OpenSSH 10.6p2's own (myproposal.h: KEX_CLIENT_KEX,
// KEX_CLIENT_ENCRYPT, KEX_CLIENT_MAC, KEX_DEFAULT_PK_ALG), in its order, without ChaCha20,
// which is never offered, and without diffie-hellman-group-exchange-sha256: this build's
// client takes a group down to 1024 bits (its floor, lowered for old gear, has no switch at
// run time), so that one is a retired choice, offered only when chosen. (The client is
// given each list in Choose's order of strength: package sysport's Offered.) The retired ones
// are those the client (br-external's openssh-outbound, built with OpenSSL) has beside them;
// the image check A46 proves it offers each, and a test holds A46's list and this one
// together.
var (
	defaultKex = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
		"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256"}
	defaultCiphers = []string{"aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr"}
	defaultMACs    = []string{"umac-64-etm@openssh.com", "umac-128-etm@openssh.com", "hmac-sha2-256-etm@openssh.com",
		"hmac-sha2-512-etm@openssh.com", "hmac-sha1-etm@openssh.com", "umac-64@openssh.com", "umac-128@openssh.com",
		"hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"}
	// Without certificates (a certificate is never pinned: the connection narrows to the
	// pinned plain key's type) and without security keys (sk-*, webauthn-*: the client is
	// built without them, and refuses their names). See retiredHostKeys.
	defaultHostKeys = []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
		"rsa-sha2-512", "rsa-sha2-256", "ssh-mldsa44-ed25519"}

	legacyKex = []string{"diffie-hellman-group-exchange-sha256", "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
		"diffie-hellman-group-exchange-sha1"}
	// hints are what a person is told of a choice beside its mark.
	hints          = map[string]string{"kex diffie-hellman-group-exchange-sha256": "it may use a 1024-bit group"}
	legacyCiphers  = []string{"aes128-cbc", "aes192-cbc", "aes256-cbc", "3des-cbc"}
	legacyMACs     = []string{"hmac-sha1-96", "hmac-md5"} // hmac-sha1 is among OpenSSH's defaults
	legacyHostKeys = []string{"ssh-rsa"}                  // RSA keys signing with SHA-1
)

// Catalogue is every algorithm a definition may name, list by list (kex, ciphers, macs,
// hostkeys), each list's defaults first in OpenSSH's order.
func Catalogue() []Choice {
	var out []Choice
	add := func(list, mark string, names []string) {
		for _, n := range names {
			out = append(out, Choice{Name: n, List: list, Mark: mark, Hint: hints[list+" "+n]})
		}
	}
	add("kex", MarkDefault, defaultKex)
	add("kex", MarkLegacy, legacyKex)
	add("ciphers", MarkDefault, defaultCiphers)
	add("ciphers", MarkLegacy, legacyCiphers)
	add("macs", MarkDefault, defaultMACs)
	add("macs", MarkLegacy, legacyMACs)
	add("hostkeys", MarkDefault, defaultHostKeys)
	add("hostkeys", MarkLegacy, legacyHostKeys)
	return out
}

// retiredHostKeys are host-key algorithms the catalogue offered once and no longer does: a
// definition saved with one still loads, and the client is never told it.
var retiredHostKeys = []string{"ssh-ed25519-cert-v01@openssh.com", "ecdsa-sha2-nistp256-cert-v01@openssh.com",
	"ecdsa-sha2-nistp384-cert-v01@openssh.com", "ecdsa-sha2-nistp521-cert-v01@openssh.com",
	"sk-ssh-ed25519-cert-v01@openssh.com", "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
	"webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", "rsa-sha2-512-cert-v01@openssh.com",
	"rsa-sha2-256-cert-v01@openssh.com", "ssh-mldsa44-ed25519-cert", "sk-ssh-ed25519@openssh.com",
	"sk-ecdsa-sha2-nistp256@openssh.com", "webauthn-sk-ecdsa-sha2-nistp256@openssh.com"}

// Retired says whether name, in the catalogue's list, is one the catalogue no longer offers
// but a saved definition may still hold (it is left out of what the client offers).
func Retired(list, name string) bool {
	return list == "hostkeys" && slices.Contains(retiredHostKeys, name)
}

// offered says whether name is in the catalogue's list.
func offered(list, name string) bool {
	for _, c := range Catalogue() {
		if c.List == list && c.Name == name {
			return true
		}
	}
	return false
}

func isChaCha(name string) bool { return strings.Contains(strings.ToLower(name), "chacha20") }
