// SPDX-License-Identifier: GPL-2.0-only

package systems

import (
	"os"
	"path/filepath"
	"testing"

	"con-ng/console/internal/audit"
)

type marked struct {
	text string
	m    audit.Mark
}

// openMarked is a store in a new directory, with what it records kept with its marks.
func openMarked(t *testing.T) (*Store, *[]marked) {
	t.Helper()
	s, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fakeKeygen(t, s)
	var lines []marked
	s.AuditMarked = func(by, text string, m audit.Mark) { lines = append(lines, marked{text, m}) }
	return s, &lines
}

// Each line about a system is marked with its number and a safe text without the host,
// the user name or the key's name; each line of the key store never leaves the unit.
func TestAuditMarks(t *testing.T) {
	s, lines := openMarked(t)
	d := good()
	if err := s.Set(d, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportKey("lab", testKey(t, "ecdsa-p384-pkcs8.pem"), "alice"); err != nil {
		t.Fatal(err)
	}
	d.Key = "lab"
	if err := s.Set(d, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(d.N, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveKey("lab", "alice"); err != nil {
		t.Fatal(err)
	}
	fp := testFingerprint(t, "ecdsa-p384-pkcs8.pem")
	want := []marked{
		{"system NET-A defined: " + d.Name + ", " + d.Host + ", " + d.Username,
			audit.Mark{System: 101, Safe: "system NET-A defined: " + d.Name}},
		{"key lab added (imported, " + fp + ")", audit.UnitOnly},
		{"system NET-A changed: " + d.Name + ", " + d.Host + ", " + d.Username + ", key lab",
			audit.Mark{System: 101, Safe: "system NET-A changed: " + d.Name}},
		{"system NET-A removed: " + d.Name + ", " + d.Host + ", " + d.Username,
			audit.Mark{System: 101, Safe: "system NET-A removed: " + d.Name}},
		{"key lab removed", audit.UnitOnly},
	}
	if len(*lines) != len(want) {
		t.Fatalf("lines %+v", *lines)
	}
	for i, w := range want {
		if (*lines)[i] != w {
			t.Errorf("line %d: %+v, want %+v", i, (*lines)[i], w)
		}
	}
}

// A key made, and the lines of the start's move of pasted keys, never leave the unit; the
// plain Audit gets none of them (a marked line never goes through it).
func TestAuditMarksKeysMadeAndMoved(t *testing.T) {
	s, lines := openMarked(t)
	var plain []string
	s.Audit = func(by, text string) { plain = append(plain, text) }
	if _, err := s.MakeKey("k1", KeyECDSAP384, "alice"); err != nil {
		t.Fatal(err)
	}
	s.waitKeyJob()
	if len(*lines) != 1 || !(*lines)[0].m.UnitOnly || len(plain) != 0 {
		t.Fatalf("made: %+v; plain %q", *lines, plain)
	}

	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, File), []byte(`{"systems":[
{"n":101,"name":"a","host":"h1","tcp_port":22,"username":"u","ssh_off":true}]}`), 0o600)
	os.WriteFile(filepath.Join(dir, SecretsFile), mustJSON(map[string]any{"systems": map[string]any{
		"101": map[string]any{"key": testKey(t, "ecdsa-p384-openssh"), "host": "h1", "tcp_port": 22, "username": "u"},
	}}), 0o600)
	var moved []marked
	if _, err := OpenMarked(dir, func(by, text string, m audit.Mark) { moved = append(moved, marked{text, m}) }); err != nil {
		t.Fatal(err)
	}
	if len(moved) != 1 || !moved[0].m.UnitOnly {
		t.Fatalf("moved: %+v", moved)
	}
}

// With no AuditMarked, a marked line is dropped: never sent through the plain Audit (every
// line of the store is marked: a system's, or the key store's, which never leave the unit).
func TestMarkedLinesNeverPlain(t *testing.T) {
	s, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var plain []string
	s.Audit = func(by, text string) { plain = append(plain, text) }
	if _, err := s.ImportKey("lab", testKey(t, "ecdsa-p384-pkcs8.pem"), "alice"); err != nil {
		t.Fatal(err)
	}
	d := good()
	d.Key = "lab"
	if err := s.Set(d, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(101, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveKey("lab", "alice"); err != nil {
		t.Fatal(err)
	}
	if len(plain) != 0 {
		t.Errorf("marked lines through the plain Audit: %q", plain)
	}
}
