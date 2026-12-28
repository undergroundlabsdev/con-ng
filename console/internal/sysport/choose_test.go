// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"slices"
	"strings"
	"testing"

	"con-ng/console/internal/systems"
)

var ciscoOffer = Offer{Software: "SSH-1.99-Cisco-1.25", Kex: []string{"diffie-hellman-group1-sha1"}, HostKeys: []string{"ssh-rsa"},
	Ciphers: []string{"aes128-cbc", "3des-cbc", "aes192-cbc", "aes256-cbc"}, MACs: []string{"hmac-sha1", "hmac-sha1-96", "hmac-md5", "hmac-md5-96"}}

// What the system offers chooses a kind's algorithm only where the definition's choice (or
// the defaults) shares none with it: then the strongest the catalogue has of the system's.
func TestChoose(t *testing.T) {
	d := systems.Def{N: 101, Name: "r", Host: "192.0.2.1", TCPPort: 22, Username: "admin"}
	got, set, err := Choose(d, ciscoOffer)
	if err != nil {
		t.Fatal(err)
	}
	a := got.Algorithms
	if strings.Join(a.Kex, ",") != "diffie-hellman-group1-sha1" || strings.Join(a.HostKeys, ",") != "ssh-rsa" ||
		strings.Join(a.Ciphers, ",") != "aes256-cbc" || len(a.MACs) != 0 {
		t.Errorf("chose %+v", a)
	}
	var words []string
	for _, s := range set {
		words = append(words, s.String())
	}
	if w := strings.Join(words, ", "); w != "kex diffie-hellman-group1-sha1 (legacy), hostkeys ssh-rsa (legacy), ciphers aes256-cbc (legacy)" {
		t.Errorf("set: %s", w)
	}
	// Chosen already, and shared: unchanged.
	if again, set, err := Choose(got, ciscoOffer); err != nil || len(set) != 0 || strings.Join(again.Algorithms.Ciphers, ",") != "aes256-cbc" {
		t.Errorf("again: %+v %v %v", again.Algorithms, set, err)
	}
	// A modern system: nothing set.
	modern := Offer{Kex: []string{"curve25519-sha256"}, HostKeys: []string{"ssh-ed25519"}, Ciphers: []string{"aes256-gcm@openssh.com"}, MACs: []string{"hmac-sha2-256"}}
	if _, set, err := Choose(d, modern); err != nil || len(set) != 0 {
		t.Errorf("modern: %v %v", set, err)
	}
	// Nothing shared: said, with what it offers (names only), nothing chosen.
	none := modern
	none.Kex = []string{"ecdh-sha2-1.3.132.0.10", "diffie-hellman-group1-sha1x"}
	if _, _, err := Choose(d, none); err == nil ||
		err.Error() != "the unit has no key exchange method this system offers: it offers ecdh-sha2-1.3.132.0.10, diffie-hellman-group1-sha1x" {
		t.Errorf("nothing shared: %v", err)
	}
	// ChaCha20 is never chosen.
	cha := modern
	cha.Ciphers = []string{"chacha20-poly1305@openssh.com"}
	if _, _, err := Choose(d, cha); err == nil || !strings.HasPrefix(err.Error(), "the unit has no cipher this system offers") {
		t.Errorf("chacha: %v", err)
	}
}

// Choose's order of strength covers every catalogue name of each kind exactly once, and
// names nothing else: a catalogue change cannot leave a name unranked.
func TestStrengthCoversCatalogue(t *testing.T) {
	for _, k := range kinds {
		var cat []string
		for _, c := range systems.Catalogue() {
			if c.List == k.list {
				cat = append(cat, c.Name)
			}
		}
		seen := map[string]int{}
		for _, n := range strength[k.list] {
			seen[n]++
		}
		for _, n := range cat {
			if seen[n] != 1 {
				t.Errorf("%s: %s ranked %d times", k.list, n, seen[n])
			}
		}
		if len(strength[k.list]) != len(cat) {
			t.Errorf("%s: %d ranked, %d in the catalogue", k.list, len(strength[k.list]), len(cat))
		}
	}
}

// What the client is given to offer, the defaults or an explicit choice, is in Choose's order
// of strength (M6): a modern device negotiates AES-256 and P-384 where they are shared, the
// first of the client's list it also has. The connection's host keys stay those of the
// accepted key's type; the fetch's too once a key is accepted (M2).
func TestOfferedInStrengthOrder(t *testing.T) {
	d := systems.Def{N: 101, Name: "m", Host: "192.0.2.1", TCPPort: 22, Username: "admin"}
	for list, want := range map[string]string{
		"kex": "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,ecdh-sha2-nistp521,ecdh-sha2-nistp384," +
			"curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group18-sha512,diffie-hellman-group16-sha512," +
			"diffie-hellman-group14-sha256",
		"ciphers":  "aes256-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-gcm@openssh.com,aes128-ctr",
		"macs":     "hmac-sha2-512-etm@openssh.com,hmac-sha2-512,hmac-sha2-256-etm@openssh.com,hmac-sha2-256,umac-128-etm@openssh.com,umac-128@openssh.com,hmac-sha1-etm@openssh.com,hmac-sha1,umac-64-etm@openssh.com,umac-64@openssh.com",
		"hostkeys": "ssh-mldsa44-ed25519,ecdsa-sha2-nistp521,ecdsa-sha2-nistp384,ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256",
	} {
		if got := strings.Join(Offered(d, list), ","); got != want {
			t.Errorf("%s defaults:\n%s\nwant\n%s", list, got, want)
		}
	}
	d.Algorithms = systems.Algos{Ciphers: []string{"3des-cbc", "aes128-cbc", "aes256-cbc"}, Kex: []string{"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"}}
	if got := strings.Join(Offered(d, "ciphers"), ","); got != "aes256-cbc,aes128-cbc,3des-cbc" {
		t.Errorf("a chosen list: %s", got)
	}
	if got := strings.Join(Offered(d, "kex"), ","); got != "diffie-hellman-group14-sha1,diffie-hellman-group1-sha1" {
		t.Errorf("a chosen kex list: %s", got)
	}
	// The accepted key's type rules the host keys: the connection, and the fetch.
	d.HostKey = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7"
	d.Algorithms.HostKeys = []string{"rsa-sha2-256", "ecdsa-sha2-nistp384", "rsa-sha2-512"}
	args, err := command(d, filesFor("/run", 101, 1), "", true)
	if err != nil || !strings.Contains(strings.Join(args, " "), "HostKeyAlgorithms=rsa-sha2-512,rsa-sha2-256 ") {
		t.Errorf("the connection: %v %v", args, err)
	}
	args, err = fetchCommand(d, "/run/fetch-1.known")
	if err != nil || !strings.Contains(strings.Join(args, " "), "HostKeyAlgorithms=rsa-sha2-512,rsa-sha2-256 ") {
		t.Errorf("the fetch with a key accepted: %v %v", args, err)
	}
	d.HostKey = ""
	args, _ = fetchCommand(d, "/run/fetch-1.known")
	if !strings.Contains(strings.Join(args, " "), "HostKeyAlgorithms=ecdsa-sha2-nistp384,rsa-sha2-512,rsa-sha2-256 ") {
		t.Errorf("the fetch with none accepted: %v", args)
	}
}

// diffie-hellman-group-exchange-sha256 (whose group the client takes down to 1024 bits) is
// below the fixed SHA-2 groups and above the SHA-1 ones; Choose picks it, marked, only where
// nothing stronger is shared (M7).
func TestGroupExchangeSHA256IsLegacy(t *testing.T) {
	ks := strength["kex"]
	at := func(n string) int { return slices.Index(ks, n) }
	if g := at("diffie-hellman-group-exchange-sha256"); g < at("diffie-hellman-group14-sha256") || g > at("diffie-hellman-group14-sha1") {
		t.Errorf("its place: %v", ks)
	}
	d := systems.Def{N: 101, Name: "r", Host: "192.0.2.1", TCPPort: 22, Username: "admin"}
	o := Offer{Kex: []string{"diffie-hellman-group-exchange-sha256", "diffie-hellman-group14-sha1"}, HostKeys: []string{"ssh-ed25519"},
		Ciphers: []string{"aes256-ctr"}, MACs: []string{"hmac-sha2-256"}}
	got, set, err := Choose(d, o)
	if err != nil || strings.Join(got.Algorithms.Kex, ",") != "diffie-hellman-group-exchange-sha256" || len(set) != 1 || !set[0].Legacy {
		t.Errorf("only it and SHA-1 shared: %v %+v %v", got.Algorithms.Kex, set, err)
	}
	o.Kex = append(o.Kex, "diffie-hellman-group14-sha256")
	if got, _, _ := Choose(d, o); len(got.Algorithms.Kex) != 0 {
		t.Errorf("a default shared: the defaults stay, got %v", got.Algorithms.Kex)
	}
}

// Of several shared, the strongest is chosen, whatever the catalogue's or OpenSSH's order.
func TestChooseStrongest(t *testing.T) {
	d := systems.Def{N: 101, Name: "r", Host: "192.0.2.1", TCPPort: 22, Username: "admin",
		Algorithms: systems.Algos{Kex: []string{"curve25519-sha256"}}}
	for _, c := range []struct {
		offer Offer
		list  string
		want  string
	}{
		{Offer{Kex: []string{"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"}, HostKeys: []string{"ssh-rsa"}, Ciphers: []string{"aes256-ctr"}, MACs: []string{"hmac-sha1"}}, "kex", "diffie-hellman-group14-sha1"},
		{Offer{Kex: []string{"diffie-hellman-group14-sha1"}, HostKeys: []string{"ssh-rsa"}, Ciphers: []string{"aes128-cbc", "aes256-cbc"}, MACs: []string{"hmac-sha1"}}, "ciphers", "aes256-cbc"},
		{Offer{Kex: []string{"diffie-hellman-group14-sha1"}, HostKeys: []string{"ssh-rsa"}, Ciphers: []string{"aes128-cbc"}, MACs: []string{"hmac-md5", "hmac-sha1-96"}}, "macs", "hmac-sha1-96"},
		{Offer{Kex: []string{"diffie-hellman-group14-sha1"}, HostKeys: []string{"ssh-rsa"}, Ciphers: []string{"aes128-cbc"}, MACs: []string{"hmac-md5", "hmac-sha1-96"}}, "hostkeys", "ssh-rsa"},
	} {
		got, set, err := Choose(d, c.offer)
		if err != nil {
			t.Errorf("%v: %v", c.offer, err)
			continue
		}
		var chosen []string
		switch c.list {
		case "kex":
			chosen = got.Algorithms.Kex
		case "ciphers":
			chosen = got.Algorithms.Ciphers
		case "macs":
			chosen = got.Algorithms.MACs
		case "hostkeys":
			chosen = got.Algorithms.HostKeys
		}
		if strings.Join(chosen, ",") != c.want {
			t.Errorf("%s from %v: %v (set %v)", c.list, c.offer, chosen, set)
		}
	}
	// Host keys by the owner's rule (P-384 and above; Ed25519 to go): nothing shared with
	// the definition, and the system offers Ed25519 and P-384: P-384.
	hk := d
	hk.Algorithms = systems.Algos{HostKeys: []string{"rsa-sha2-512"}}
	got, _, err := Choose(hk, Offer{Kex: []string{"curve25519-sha256"}, HostKeys: []string{"ssh-ed25519", "ecdsa-sha2-nistp384"},
		Ciphers: []string{"aes256-ctr"}, MACs: []string{"hmac-sha2-256"}})
	if err != nil || strings.Join(got.Algorithms.HostKeys, ",") != "ecdsa-sha2-nistp384" {
		t.Errorf("Ed25519 and P-384 offered: %v %v", got.Algorithms.HostKeys, err)
	}
	// A saved explicit choice replaced from the defaults: the strongest, not OpenSSH's first.
	d.Algorithms = systems.Algos{Ciphers: []string{"3des-cbc"}, MACs: []string{"hmac-md5"}}
	got, _, err = Choose(d, Offer{Kex: []string{"curve25519-sha256"}, HostKeys: []string{"ssh-ed25519"},
		Ciphers: []string{"aes128-gcm@openssh.com", "aes256-gcm@openssh.com"}, MACs: []string{"umac-64-etm@openssh.com", "hmac-sha2-512-etm@openssh.com"}})
	if err != nil || strings.Join(got.Algorithms.Ciphers, ",") != "aes256-gcm@openssh.com" || strings.Join(got.Algorithms.MACs, ",") != "hmac-sha2-512-etm@openssh.com" {
		t.Errorf("from the defaults: %+v %v", got.Algorithms, err)
	}
}

// A definition saved with a host-key name no longer offered: Choose judges on the list
// without it, and what it gives back holds none (so that it can be saved).
func TestChooseDropsRetired(t *testing.T) {
	d := systems.Def{N: 101, Name: "r", Host: "192.0.2.1", TCPPort: 22, Username: "admin",
		Algorithms: systems.Algos{HostKeys: []string{"ssh-ed25519-cert-v01@openssh.com", "ssh-rsa"}}}
	got, set, err := Choose(d, ciscoOffer)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got.Algorithms.HostKeys, ",") != "ssh-rsa" {
		t.Errorf("host keys %v", got.Algorithms.HostKeys)
	}
	for _, s := range set {
		if s.List == "hostkeys" {
			t.Errorf("host keys set although ssh-rsa is shared: %v", set)
		}
	}
	got.HostKey = ""
	if err := got.Validate(); err != nil {
		t.Errorf("not a definition the store takes: %v", err)
	}
}

// With a host key accepted, the host-key choice keeps to the accepted key's type while the
// system offers it; KeyGone says when it no longer does.
func TestChooseKeepsPinnedType(t *testing.T) {
	d := systems.Def{N: 101, Name: "r", Host: "192.0.2.1", TCPPort: 22, Username: "admin",
		Algorithms: systems.Algos{HostKeys: []string{"ssh-rsa"}}, HostKey: "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7"}
	o := Offer{Kex: []string{"curve25519-sha256"}, HostKeys: []string{"ssh-ed25519", "rsa-sha2-512"}, Ciphers: []string{"aes256-ctr"}, MACs: []string{"hmac-sha2-256"}}
	got, set, err := Choose(d, o)
	if err != nil || strings.Join(got.Algorithms.HostKeys, ",") != "rsa-sha2-512" || KeyGone(d, o) {
		t.Errorf("RSA still offered: %v %v %v, gone %v", got.Algorithms.HostKeys, set, err, KeyGone(d, o))
	}
	// Shared with the definition, but not of the accepted key's type: not shared at all.
	d.Algorithms.HostKeys = []string{"ssh-rsa", "ssh-ed25519"}
	o.HostKeys = []string{"ssh-ed25519", "rsa-sha2-256"}
	if got, _, _ := Choose(d, o); strings.Join(got.Algorithms.HostKeys, ",") != "rsa-sha2-256" {
		t.Errorf("of the accepted type: %v", got.Algorithms.HostKeys)
	}
	o.HostKeys = []string{"ssh-ed25519"}
	if !KeyGone(d, o) {
		t.Error("an RSA key accepted, no RSA offered: not gone")
	}
	d.HostKey = ""
	if KeyGone(d, o) {
		t.Error("gone with no key accepted")
	}
}
