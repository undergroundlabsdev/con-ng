// SPDX-License-Identifier: GPL-2.0-only

package systems

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"con-ng/console/internal/audit"
)

const (
	pinA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
	pinB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJi"
)

// reopen is OpenMarked of dir (as the service opens it), its audit lines kept.
func reopen(t *testing.T, dir string) (*Store, *[]string) {
	t.Helper()
	var lines []string
	s, err := OpenMarked(dir, func(by, text string, _ audit.Mark) { lines = append(lines, by+": "+text) })
	if err != nil {
		t.Fatal(err)
	}
	return s, &lines
}

// restore writes systems.json as a restore would: d alone.
func restore(t *testing.T, dir string, d Def) {
	t.Helper()
	b, _ := json.Marshal(defsFile{Systems: []Def{d}})
	if err := os.WriteFile(filepath.Join(dir, File), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func secretsText(t *testing.T, dir string) string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(dir, SecretsFile))
	return string(b)
}

// A secret Load leaves out (its system gone, or moved to another host by a restore) leaves
// the file when the service opens the store: its bytes are gone (M4).
func TestDroppedSecretLeavesTheFile(t *testing.T) {
	for what, change := range map[string]func(dir string){
		"moved":   func(dir string) { d := good(); d.Host = "elsewhere.example"; restore(t, dir, d) },
		"removed": func(dir string) { os.Remove(filepath.Join(dir, File)) },
	} {
		s, dir, _ := open(t)
		s.Set(good(), "alice")
		s.SetPassword(101, ptr("core-sw's password"), nil)
		if !strings.Contains(secretsText(t, dir), "core-sw's password") {
			t.Fatal("not saved")
		}
		change(dir)
		reopen(t, dir)
		if strings.Contains(secretsText(t, dir), "core-sw's password") {
			t.Errorf("%s: the dropped password is still in the file", what)
		}
	}
}

// A password is bound to the host key accepted when it was saved, or since accepted by an
// administrator (PinKey): a restore that brings another pin drops it, said; a record of the
// interim builds (no fingerprint) is adopted once with the key accepted now (M5).
func TestPasswordBoundToAcceptedKey(t *testing.T) {
	s, dir, _ := open(t)
	s.Set(good(), "alice")
	s.SetPassword(101, ptr("core-sw's password"), nil)
	if !strings.Contains(secretsText(t, dir), `"host_key_fingerprint": "none"`) {
		t.Errorf("saved with no key accepted:\n%s", secretsText(t, dir))
	}
	// Accepted by an administrator: the password stays, under that key.
	if err := s.PinKey(101, pinA); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(secretsText(t, dir), `"host_key_fingerprint": "`+hostKeyFP(pinA)+`"`) {
		t.Errorf("after the accept:\n%s", secretsText(t, dir))
	}
	s2, lines := reopen(t, dir)
	if pw, _ := s2.HasSecret(101); !pw {
		t.Fatalf("the key accepted here lost the password: %q", *lines)
	}
	secrets := secretsText(t, dir)
	// A restore that brings another pin: dropped, said, gone from the file.
	d := good()
	d.HostKey = pinB
	restore(t, dir, d)
	s3, lines := reopen(t, dir)
	if pw, _ := s3.HasSecret(101); pw {
		t.Error("another pin kept the password")
	}
	if want := "-: system NET-A: its saved password is removed: the accepted host key is not the one it was saved under"; !slices.Contains(*lines, want) {
		t.Errorf("no %q in %q", want, *lines)
	}
	if strings.Contains(secretsText(t, dir), "core-sw's password") {
		t.Error("the password is still in the file")
	}
	// A pin brought where the password was saved with none accepted: dropped too.
	os.WriteFile(filepath.Join(dir, SecretsFile), []byte(strings.Replace(secrets, hostKeyFP(pinA), "none", 1)), 0o600)
	restore(t, dir, d)
	if s4, _ := reopen(t, dir); s4 != nil {
		if pw, _ := s4.HasSecret(101); pw {
			t.Error("a pin brought onto a password saved with none kept it")
		}
	}
	// The interim builds' record (no fingerprint): adopted with the key accepted now.
	d.HostKey = pinA
	restore(t, dir, d)
	interim := `{"systems":{"101":{"password":"interim password","host":"core-sw.example","tcp_port":22,"username":"netops"}}}`
	os.WriteFile(filepath.Join(dir, SecretsFile), []byte(interim), 0o600)
	s5, lines := reopen(t, dir)
	if sec, ok, _ := s5.Credentials(101); !ok || sec.Password != "interim password" {
		t.Errorf("the interim record was dropped: %q", *lines)
	}
	if !strings.Contains(secretsText(t, dir), `"host_key_fingerprint": "`+hostKeyFP(pinA)+`"`) {
		t.Errorf("not adopted:\n%s", secretsText(t, dir))
	}
	// Once adopted, it is bound: another pin drops it.
	d.HostKey = pinB
	restore(t, dir, d)
	if s6, _ := reopen(t, dir); s6 != nil {
		if pw, _ := s6.HasSecret(101); pw {
			t.Error("the adopted record kept the password under another pin")
		}
	}
}
