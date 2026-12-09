// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/cryptocfg"
)

// crypto-sshd writes the SSH servers' lines for the choice kept; a damaged file gives the
// defaults (the SSH servers must keep starting), and says so.
func TestCryptoSSHD(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	out := filepath.Join(t.TempDir(), "sshd-crypto.conf")
	var msg bytes.Buffer
	if err := command(config{state: dir}, []string{"crypto-sshd", out}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(out); string(b) != cryptocfg.Default().SSHDLines() {
		t.Fatalf("defaults: %q", b)
	}
	cryptocfg.Save(filepath.Join(dir, "crypto.json"), cryptocfg.Default().PostQuantumOnly())
	command(config{state: dir}, []string{"crypto-sshd", out}, nil, &msg)
	if b, _ := os.ReadFile(out); !strings.HasPrefix(string(b), "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n") {
		t.Fatalf("pq only: %q", b)
	}
	os.WriteFile(filepath.Join(dir, "crypto.json"), []byte("{damaged"), 0o600)
	msg.Reset()
	if err := command(config{state: dir}, []string{"crypto-sshd", out}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(out); string(b) != cryptocfg.Default().SSHDLines() || !strings.Contains(msg.String(), "defaults") {
		t.Fatalf("damaged: %q, said %q", b, msg.String())
	}
}

func TestCryptoShowAndDefault(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	cryptocfg.Save(filepath.Join(dir, "crypto.json"), cryptocfg.Default().PostQuantumOnly())
	var msg bytes.Buffer
	if err := command(config{state: dir}, []string{"crypto", "show"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg.String(), "post-quantum only: yes") || !strings.Contains(msg.String(), "SSH key exchange: mlkem768x25519-sha256") {
		t.Fatalf("show: %s", msg.String())
	}
	msg.Reset()
	if err := command(config{state: dir}, []string{"crypto", "default"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if c, _ := cryptocfg.Load(filepath.Join(dir, "crypto.json")); !c.Equal(cryptocfg.Default()) {
		t.Fatalf("after default: %+v", c)
	}
}
