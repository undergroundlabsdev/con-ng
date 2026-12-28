// SPDX-License-Identifier: GPL-2.0-only

package systems

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestCatalogue(t *testing.T) {
	seen := map[string]bool{}
	marks := map[string]int{}
	for _, c := range Catalogue() {
		if strings.Contains(strings.ToLower(c.Name), "chacha") {
			t.Errorf("%s is offered", c.Name)
		}
		if c.List != "kex" && c.List != "ciphers" && c.List != "macs" && c.List != "hostkeys" {
			t.Errorf("%s: list %q", c.Name, c.List)
		}
		if c.Mark != MarkDefault && c.Mark != MarkAllowed && c.Mark != MarkLegacy {
			t.Errorf("%s: mark %q", c.Name, c.Mark)
		}
		if seen[c.List+" "+c.Name] {
			t.Errorf("%s is in %s twice", c.Name, c.List)
		}
		seen[c.List+" "+c.Name] = true
		marks[c.Mark]++
	}
	// OpenSSH 10.6's own client defaults, ChaCha20 left out, are the defaults here; and
	// diffie-hellman-group-exchange-sha256, whose group the client takes down to 1024 bits
	// (the build's lowered floor), only when chosen (M7).
	for list, names := range map[string]string{
		"kex": "mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com curve25519-sha256 " +
			"curve25519-sha256@libssh.org ecdh-sha2-nistp256 ecdh-sha2-nistp384 ecdh-sha2-nistp521 " +
			"diffie-hellman-group16-sha512 diffie-hellman-group18-sha512 diffie-hellman-group14-sha256",
		"ciphers": "aes128-gcm@openssh.com aes256-gcm@openssh.com aes128-ctr aes192-ctr aes256-ctr",
		"macs": "umac-64-etm@openssh.com umac-128-etm@openssh.com hmac-sha2-256-etm@openssh.com hmac-sha2-512-etm@openssh.com " +
			"hmac-sha1-etm@openssh.com umac-64@openssh.com umac-128@openssh.com hmac-sha2-256 hmac-sha2-512 hmac-sha1",
		// Without certificates (a certificate is never pinned) and without security keys
		// (the image's client is built without them, and refuses their names).
		"hostkeys": "ssh-ed25519 ecdsa-sha2-nistp256 ecdsa-sha2-nistp384 ecdsa-sha2-nistp521 rsa-sha2-512 rsa-sha2-256 ssh-mldsa44-ed25519",
	} {
		var got []string
		for _, c := range Catalogue() {
			if c.List == list && c.Mark == MarkDefault {
				got = append(got, c.Name)
			}
		}
		if strings.Join(got, " ") != names {
			t.Errorf("%s defaults:\n%s\nwant\n%s", list, strings.Join(got, " "), names)
		}
	}
	if marks[MarkLegacy] == 0 {
		t.Error("no legacy algorithm")
	}
	found := false
	for _, c := range Catalogue() {
		if c.List == "kex" && c.Name == "diffie-hellman-group-exchange-sha256" {
			found = true
			if c.Mark != MarkLegacy || c.Hint != "it may use a 1024-bit group" {
				t.Errorf("group-exchange-sha256: %+v", c)
			}
		} else if c.Hint != "" {
			t.Errorf("%s has a hint: %q", c.Name, c.Hint)
		}
	}
	if !found {
		t.Error("diffie-hellman-group-exchange-sha256 is no choice")
	}
	// A definition saved with it keeps it.
	d := Def{N: 101, Name: "x", Host: "h", TCPPort: 22, Username: "a", Algorithms: Algos{Kex: []string{"diffie-hellman-group-exchange-sha256"}}}
	if err := d.Validate(); err != nil {
		t.Errorf("a definition choosing it: %v", err)
	}
}

// TestCatalogueMatchesImageCheck: the image check A46 (tests/test_artifacts.sh) proves the
// client offers the catalogue's retired algorithms; it names them itself (it runs on the
// build VM, without Go). Both lists are the same: every name A46 checks is in the
// catalogue, and every name of the catalogue beyond OpenSSH's defaults is checked by A46.
func TestCatalogueMatchesImageCheck(t *testing.T) {
	src, err := os.ReadFile("../../../tests/test_artifacts.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	from := strings.Index(text, "\n# A46 ")
	to := strings.Index(text, "ok A46;")
	if from < 0 || to < from {
		t.Fatal("A46 not found in tests/test_artifacts.sh")
	}
	lists := map[string]string{"kex": "kex", "key": "hostkeys", "cipher": "ciphers", "mac": "macs"}
	checked := map[string]bool{}
	for _, m := range regexp.MustCompile(`\b(kex|key|cipher|mac):"([^"]*)"`).FindAllStringSubmatch(text[from:to], -1) {
		for _, name := range strings.Fields(m[2]) {
			checked[lists[m[1]]+" "+name] = true
		}
	}
	if len(checked) < 11 {
		t.Fatalf("A46 names only %d algorithms: %v", len(checked), checked)
	}
	in := map[string]bool{}
	for _, c := range Catalogue() {
		in[c.List+" "+c.Name] = true
		if c.Mark != MarkDefault && !checked[c.List+" "+c.Name] {
			t.Errorf("%s (%s, %s) is not checked by A46", c.Name, c.List, c.Mark)
		}
	}
	for k := range checked {
		if !in[k] {
			t.Errorf("A46 checks %s, not in the catalogue", k)
		}
	}
}

// Certificate and security-key host-key algorithms are not offered (a new definition may not
// name one), but a definition saved before with one still loads; such names are left out
// when the client is told what to offer.
func TestRetiredHostKeyNames(t *testing.T) {
	for _, name := range []string{"ssh-ed25519-cert-v01@openssh.com", "rsa-sha2-512-cert-v01@openssh.com", "ssh-mldsa44-ed25519-cert",
		"sk-ssh-ed25519@openssh.com", "webauthn-sk-ecdsa-sha2-nistp256@openssh.com"} {
		for _, c := range Catalogue() {
			if c.Name == name {
				t.Errorf("%s is offered", name)
			}
		}
		d := good()
		d.Algorithms.HostKeys = []string{name}
		if err := d.Validate(); err == nil {
			t.Errorf("a new definition with %s", name)
		}
		dir := t.TempDir()
		os.WriteFile(dir+"/"+File, []byte(`{"systems":[{"n":101,"name":"sw","host":"sw.example","tcp_port":22,"username":"a","algorithms":{"hostkeys":["`+name+`","ssh-rsa"]}}]}`), 0o600)
		s, err := Load(dir)
		if err != nil {
			t.Errorf("a saved definition with %s: %v", name, err)
			continue
		}
		if got, _ := s.Def(101); len(got.Algorithms.HostKeys) != 2 {
			t.Errorf("loaded %v", got.Algorithms.HostKeys)
		}
		if !Retired("hostkeys", name) || Retired("hostkeys", "ssh-rsa") {
			t.Errorf("Retired(%s)", name)
		}
	}
}
