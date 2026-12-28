// SPDX-License-Identifier: GPL-2.0-only

package systems

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/unitid"
)

// idsDir is a unit's state folder, with its id.
func idsDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := unitid.Make(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func at(n int, name, host string) Def {
	return Def{N: n, Name: name, Host: host, TCPPort: 22, Username: "netops", SSHOff: true}
}

// three has three systems, the last by Telnet, and gives their ids.
func three(t *testing.T, dir string) (*Store, map[int]string) {
	t.Helper()
	s, _ := reopen(t, dir)
	for _, d := range []Def{at(101, "a", "a.example"), at(102, "b", "b.example"),
		{N: 103, Name: "c", Host: "c.example", TCPPort: 23, SSHOff: true, Protocol: Telnet}} {
		if err := s.Set(d, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	return s, idsOf(t, s)
}

func idsOf(t *testing.T, s *Store) map[int]string {
	t.Helper()
	out, seen := map[int]string{}, map[string]bool{}
	for _, d := range s.Defs() {
		if !ValidID(d.ID) || seen[d.ID] {
			t.Fatalf("system %d: id %q", d.N, d.ID)
		}
		out[d.N], seen[d.ID] = d.ID, true
	}
	return out
}

func sameIDs(a, b map[int]string, ns ...int) bool {
	for _, n := range ns {
		if a[n] == "" || a[n] != b[n] {
			return false
		}
	}
	return true
}

// older changes the file as the con-ng before the ids does: read and written without them,
// and with no protocol, as the one before the protocols.
func older(t *testing.T, dir string, change func(map[int]*Def)) {
	t.Helper()
	var f struct {
		Systems []Def `json:"systems"`
	}
	if err := json.Unmarshal(fileIn(t, dir, File), &f); err != nil {
		t.Fatal(err)
	}
	defs := map[int]*Def{}
	for i := range f.Systems {
		f.Systems[i].Protocol, f.Systems[i].ID = "", ""
		defs[f.Systems[i].N] = &f.Systems[i]
	}
	change(defs)
	b, _ := json.MarshalIndent(f, "", "  ")
	if bytes.Contains(b, []byte(`"id"`)) {
		t.Fatal("the older version writes ids")
	}
	putIn(t, dir, File, b)
}

func fileIn(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func putIn(t *testing.T, dir, name string, b []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestIDsMadeOnce(t *testing.T) {
	dir := idsDir(t)
	three(t, dir)
	os.Remove(filepath.Join(dir, IDsFile))
	older(t, dir, func(map[int]*Def) {})
	s, _ := reopen(t, dir)
	ids := idsOf(t, s)
	if len(ids) != 3 {
		t.Fatalf("%v", ids)
	}
	before, _ := os.Stat(filepath.Join(dir, File))
	kept, _ := os.Stat(filepath.Join(dir, IDsFile))
	again, _ := reopen(t, dir)
	after, _ := os.Stat(filepath.Join(dir, File))
	keptAfter, _ := os.Stat(filepath.Join(dir, IDsFile))
	if !sameIDs(ids, idsOf(t, again), 101, 102, 103) || !os.SameFile(before, after) || !os.SameFile(kept, keptAfter) {
		t.Fatal("a second opening changes the ids or writes a file")
	}
}

// The other bank's con-ng drops the ids: they are found again by what each system is.
func TestIDsSurviveOlderVersion(t *testing.T) {
	dir := idsDir(t)
	_, ids := three(t, dir)
	older(t, dir, func(d map[int]*Def) { d[101].Name = "renamed" })
	s, _ := reopen(t, dir)
	if !sameIDs(ids, idsOf(t, s), 101, 102, 103) {
		t.Fatalf("%v, were %v", idsOf(t, s), ids)
	}
	older(t, dir, func(d map[int]*Def) { d[102].Host = "other.example" })
	s, _ = reopen(t, dir)
	if now := idsOf(t, s); !sameIDs(ids, now, 101, 103) || now[102] == ids[102] {
		t.Fatalf("another address: %v, were %v", now, ids)
	}
}

func TestIDsThroughChanges(t *testing.T) {
	dir := idsDir(t)
	s, ids := three(t, dir)
	d, _ := s.Def(101)
	d.Host, d.ID = "moved.example", strings.Repeat("0", 32) // no caller gives an id
	if err := s.Set(d, "admin"); err != nil {
		t.Fatal(err)
	}
	if !sameIDs(ids, idsOf(t, s), 101) {
		t.Fatal("another address is not another system")
	}
	older(t, dir, func(map[int]*Def) {}) // the mark is the new address's
	s, _ = reopen(t, dir)
	if !sameIDs(ids, idsOf(t, s), 101, 102, 103) {
		t.Fatal("the change of address did not reach the second copy")
	}
	// The same device, defined again, and power lost between the two files' writes.
	kept := fileIn(t, dir, IDsFile)
	if err := s.Remove(102, "admin"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(fileIn(t, dir, IDsFile)), ids[102]) {
		t.Fatal("a removed system's id is still kept")
	}
	if err := s.Set(at(102, "b", "b.example"), "admin"); err != nil {
		t.Fatal(err)
	}
	putIn(t, dir, IDsFile, kept)
	s, _ = reopen(t, dir)
	if now := idsOf(t, s); now[102] == ids[102] || !sameIDs(ids, now, 101, 103) {
		t.Fatal("a system defined anew has the removed one's id")
	}
}

func TestIDsFileDamaged(t *testing.T) {
	dir := idsDir(t)
	_, ids := three(t, dir)
	good := fileIn(t, dir, IDsFile)
	if bytes.Contains(good, []byte("example")) {
		t.Fatal("an address can be read")
	}
	if fi, _ := os.Stat(filepath.Join(dir, IDsFile)); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	twice := strings.ReplaceAll(string(good), ids[102], ids[101])
	for what, b := range map[string]string{"cut": string(good[:40]), "empty": "", "twice": twice} {
		putIn(t, dir, IDsFile, []byte(b))
		s, _ := reopen(t, dir)
		if !sameIDs(ids, idsOf(t, s), 101, 102, 103) || !bytes.Equal(fileIn(t, dir, IDsFile), good) {
			t.Errorf("%s: %s", what, fileIn(t, dir, IDsFile))
		}
	}
	os.Remove(filepath.Join(dir, IDsFile))
	elsewhere := filepath.Join(t.TempDir(), "x")
	os.WriteFile(elsewhere, []byte("mine"), 0o600)
	os.Symlink(elsewhere, filepath.Join(dir, IDsFile))
	reopen(t, dir)
	if b, _ := os.ReadFile(elsewhere); string(b) != "mine" || !bytes.Equal(fileIn(t, dir, IDsFile), good) {
		t.Error("a link is followed, or stays")
	}
}

// An id that cannot be used is replaced; the rest of the file stays as it is.
func TestIDsReplaced(t *testing.T) {
	dir := idsDir(t)
	_, ids := three(t, dir)
	good := string(fileIn(t, dir, File))
	for what, bad := range map[string]string{"no id": "x", "capitals": strings.Repeat("A", 32), "twice": ids[101]} {
		putIn(t, dir, File, []byte(strings.Replace(good, ids[102], bad, 1)))
		os.Remove(filepath.Join(dir, IDsFile))
		s, _ := reopen(t, dir)
		now := idsOf(t, s)
		if !sameIDs(ids, now, 101, 103) || now[102] == ids[102] || len(s.Said) != 1 || !strings.Contains(s.Said[0], "NET-B") {
			t.Errorf("%s: %v, said %q", what, now, s.Said)
		}
		if want := strings.Replace(good, ids[102], now[102], 1); want != string(fileIn(t, dir, File)) {
			t.Errorf("%s: the file is changed elsewhere", what)
		}
	}
}

// Neither file can be written (a folder in the way of each): the ids hold in memory.
func TestIDsHoldInMemory(t *testing.T) {
	dir := idsDir(t)
	s := &Store{dir: filepath.Join(dir, "gone"), defs: map[int]Def{101: at(101, "a", "a.example")}}
	s.takeIDs()
	if !ValidID(s.defs[101].ID) || len(s.Said) != 1 {
		t.Fatalf("%+v, said %q", s.defs, s.Said)
	}
}

func TestIDsAtARestore(t *testing.T) {
	dir := idsDir(t)
	_, ids := three(t, dir)
	backup := fileIn(t, dir, File)
	restored := func(data []byte) map[int]string {
		t.Helper()
		from := t.TempDir()
		putIn(t, from, File, data)
		defs, err := LoadDefs(from)
		if err != nil {
			t.Fatal(err)
		}
		out, err := RestoredIDs(data, defs, dir)
		if err != nil {
			t.Fatal(err)
		}
		putIn(t, dir, File, out)
		s, _ := reopen(t, dir)
		return idsOf(t, s)
	}
	from := t.TempDir()
	putIn(t, from, File, backup)
	older(t, from, func(map[int]*Def) {})
	if !sameIDs(ids, restored(fileIn(t, from, File)), 101, 102, 103) {
		t.Error("a backup without ids")
	}
	other := []byte(strings.Replace(string(backup), ids[101], strings.Repeat("ab", 16), 1))
	if !sameIDs(ids, restored(other), 101, 102, 103) {
		t.Error("another id for a system that is the same: the unit's stays")
	}
	os.Remove(filepath.Join(dir, IDsFile)) // a factory reset
	os.Remove(filepath.Join(dir, unitid.File))
	unitid.Make(dir)
	if !sameIDs(ids, restored(backup), 101, 102, 103) {
		t.Error("after a factory reset: the backup's ids")
	}
}

// The mark, which the C service makes too (test_systems.c).
func TestIDsMark(t *testing.T) {
	const want = "37c8ab6a6d85c314c52251498fd078241f4c64bd61eb352d238334c6df7923089a769ff6fde337875d2429ece99681b0"
	if m := Mark("0123456789abcdef0123456789abcdef", at(101, "a", "a.example")); m != want {
		t.Fatal(m)
	}
}
