// SPDX-License-Identifier: GPL-2.0-only

package unitdb

import (
	"bytes"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/mship/ca"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/store"
)

var t0 = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func openDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	err = db.Update("test", func(tx *store.Tx) error {
		if err := tx.Put(store.Meta{Generation: 3, UnitDBVersion: 42, TagDBVersion: 17, RootID: "root"}); err != nil {
			return err
		}
		if err := tx.Put(store.Mothership{ID: "id-lab", Name: "ms-lab", Address: "10.0.0.5:7022", Role: "primary"}); err != nil {
			return err
		}
		return tx.Put(store.Mothership{ID: "id-colo", Name: "ms-colo", Address: "10.9.0.5:7022", Role: "secondary"})
	})
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestBuild(t *testing.T) {
	db := openDB(t)
	var u link.UnitDB
	db.View(func(v *store.View) { u = Build(v, "dev1", t0.In(time.FixedZone("x", 3600))) })
	if u.Version != 42 || u.Generation != 3 || u.Device != "dev1" {
		t.Fatalf("version %d generation %d device %q, want 42, 3 and dev1", u.Version, u.Generation, u.Device)
	}
	if !u.Issued.Equal(t0) || u.Issued.Location() != time.UTC {
		t.Fatalf("issued %v, want %v in UTC", u.Issued, t0)
	}
	want := []link.MothershipEntry{
		{ID: "id-colo", Name: "ms-colo", Address: "10.9.0.5:7022", Role: "secondary"},
		{ID: "id-lab", Name: "ms-lab", Address: "10.0.0.5:7022", Role: "primary"},
	}
	if len(u.Motherships) != len(want) {
		t.Fatalf("motherships %+v", u.Motherships)
	}
	for i := range want {
		if u.Motherships[i] != want[i] {
			t.Fatalf("mothership %d is %+v, want %+v", i, u.Motherships[i], want[i])
		}
	}
	// no tags and no ports in phase 1, written as [] and {} rather than null
	b, err := json.Marshal(u)
	if err != nil {
		t.Fatal(err)
	}
	for _, empty := range []string{`"tags":[]`, `"ports":{}`, `"port_tags":{}`} {
		if !bytes.Contains(b, []byte(empty)) {
			t.Fatalf("want %s (empty, not null): %s", empty, b)
		}
	}
	if bytes.Contains(b, []byte("tag_list")) {
		t.Fatalf("the tags in a unit's database: %s", b)
	}
}

// The device's port tags go in its database's port_tags, the tags in the tag database's
// tag_list; tags and ports stay empty, as units of test13-16 parse them as names.
func TestBuildTags(t *testing.T) {
	db := openDB(t)
	err := db.Update("test", func(tx *store.Tx) error {
		for _, tg := range []store.Tag{
			{ID: 7, Name: "firewall", Color: "#c0392b", Comment: "edge firewalls"},
			{ID: 9, Name: "core", Color: "#2980b9"},
		} {
			if err := tx.Put(tg); err != nil {
				return err
			}
		}
		if err := tx.Put(store.Device{ID: "dev1", Name: "slc16", PortTags: map[int][]uint16{11: {7}, 3: {7, 9}}}); err != nil {
			return err
		}
		return tx.Put(store.Device{ID: "dev2", Name: "slc16-b", PortTags: map[int][]uint16{1: {9}}})
	})
	if err != nil {
		t.Fatal(err)
	}
	var u link.UnitDB
	db.View(func(v *store.View) { u = Build(v, "dev1", t0) })
	c, err := ca.Create(t.TempDir(), t0)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Sign(c, u)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{`"tags":[]`, `"ports":{}`, `"port_tags":{"11":[7],"3":[7,9]}`} {
		if !bytes.Contains(s.DB, []byte(part)) {
			t.Fatalf("want %s in %s", part, s.DB)
		}
	}
	// another device's ports are not in it, nor the tags
	if bytes.Contains(s.DB, []byte(`"1":`)) || bytes.Contains(s.DB, []byte("firewall")) {
		t.Fatalf("another device's port tags, or the tags: %s", s.DB)
	}

	var tg link.TagDB
	db.View(func(v *store.View) { tg = BuildTags(v, t0.In(time.FixedZone("x", 3600))) })
	if tg.Version != 17 || tg.Generation != 3 || !tg.Issued.Equal(t0) || tg.Issued.Location() != time.UTC {
		t.Fatalf("tag database version %d, generation %d, issued %v", tg.Version, tg.Generation, tg.Issued)
	}
	st, err := SignTags(c, tg)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"version":17,"generation":3,"issued":"2026-12-06T12:00:00Z","tag_list":[` +
		`{"id":9,"name":"core","color":"#2980b9","comment":""},{"id":7,"name":"firewall","color":"#c0392b","comment":"edge firewalls"}]}`
	if string(st.DB) != want {
		t.Fatalf("tag database %s, want %s", st.DB, want)
	}
	// each verifies under its own context only: neither passes for the other
	if ca.Verify(c.Cert(), link.TagDBContext, st.DB, st.Sig) != nil || ca.Verify(c.Cert(), link.UnitDBContext, st.DB, st.Sig) == nil {
		t.Fatal("the tag database's signature is not under the tag context alone")
	}
	if ca.Verify(c.Cert(), link.UnitDBContext, s.DB, s.Sig) != nil || ca.Verify(c.Cert(), link.TagDBContext, s.DB, s.Sig) == nil {
		t.Fatal("the unit database's signature is not under the unit context alone")
	}
	// no tags: [] rather than null
	empty, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer empty.Close()
	empty.View(func(v *store.View) { tg = BuildTags(v, t0) })
	if b, _ := json.Marshal(tg); !bytes.Contains(b, []byte(`"tag_list":[]`)) {
		t.Fatalf("no tags: %s", b)
	}
}

// putLimits stores 1024 tags at the limits of design 10 (ids of five digits; names and
// comments of name and comment, as tag i gives them) and gives device dev1 48 ports of 8
// tags each.
func putLimits(t *testing.T, db *store.DB, name, comment func(i int) string) {
	t.Helper()
	err := db.Update("test", func(tx *store.Tx) error {
		ids := make([]uint16, 0, 8)
		for i := 0; i < 1024; i++ {
			id := uint16(65535 - i)
			if err := tx.Put(store.Tag{ID: id, Name: name(i), Color: "#c0392b", Comment: comment(i)}); err != nil {
				return err
			}
			if i < 8 {
				ids = append(ids, id)
			}
		}
		pt := map[int][]uint16{}
		for p := 1; p <= 48; p++ {
			pt[p] = ids
		}
		return tx.Put(store.Device{ID: "dev1", Name: "slc16", PortTags: pt})
	})
	if err != nil {
		t.Fatal(err)
	}
}

// emoji gives n four-byte characters, the last two numbering i (up to 1024).
func emoji(n, i int) string {
	return strings.Repeat("😀", n-2) + string(rune(0x1F300+i/32)) + string(rune(0x1F300+i%32))
}

// 1024 tags at the limits stay under 1 MiB in the tag database: every character a
// four-byte emoji (the design's worst case, about 845 KB), or characters that JSON's HTML
// escaping would make six bytes each; a 48-port unit with 8 tags a port has a small
// database of its own.
func TestBuildAtTheLimits(t *testing.T) {
	c, err := ca.Create(t.TempDir(), t0)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		what          string
		name, comment func(i int) string
	}{
		{"emoji", func(i int) string { return emoji(64, i) }, func(i int) string { return emoji(128, i) }},
		{"<&>", func(i int) string { return fmt.Sprintf("%s%04d", strings.Repeat("<", 60), i) },
			func(i int) string { return strings.Repeat("&", 64) + strings.Repeat(">", 64) }},
	} {
		db := openDB(t)
		putLimits(t, db, tc.name, tc.comment)
		var u link.UnitDB
		var tg link.TagDB
		db.View(func(v *store.View) { u, tg = Build(v, "dev1", t0), BuildTags(v, t0) })
		if len(tg.TagList) != 1024 || len(u.PortTags) != 48 || len(u.PortTags["48"]) != 8 {
			t.Fatalf("%s: %d tags, %d ports, %d tags on port 48", tc.what, len(tg.TagList), len(u.PortTags), len(u.PortTags["48"]))
		}
		tg.ContentHash = TagsHash(tg)
		s, err := SignTags(c, tg)
		if err != nil {
			t.Fatalf("%s: %v", tc.what, err)
		}
		if len(s.DB) > link.MaxUnitDB {
			t.Fatalf("%s: %d bytes, over 1 MiB", tc.what, len(s.DB))
		}
		u.ContentHash = ContentHash(u)
		su, err := Sign(c, u)
		if err != nil || len(su.DB) > 8*1024 {
			t.Fatalf("%s: the unit's database: %d bytes (%v)", tc.what, len(su.DB), err)
		}
		t.Logf("%s: the tag database %d bytes, the unit's %d", tc.what, len(s.DB), len(su.DB))
		var back link.TagDB
		if err := json.Unmarshal(s.DB, &back); err != nil || back.TagList[0].Name != tg.TagList[0].Name {
			t.Fatalf("%s: read back %v", tc.what, err)
		}
	}
}

// A database over 1 MiB is not signed.
func TestSignRefusesOverOneMiB(t *testing.T) {
	c, err := ca.Create(t.TempDir(), t0)
	if err != nil {
		t.Fatal(err)
	}
	db := openDB(t)
	putLimits(t, db, func(i int) string { return fmt.Sprintf("tag %d", i) },
		func(int) string { return strings.Repeat("x", 1100) }) // past the limits, as no tag can be
	var tg link.TagDB
	db.View(func(v *store.View) { tg = BuildTags(v, t0) })
	if _, err := SignTags(c, tg); !errors.Is(err, ErrTooLarge) || !strings.HasPrefix(err.Error(), "the tag database would be over 1 MiB (") {
		t.Fatalf("signing a tag database over 1 MiB: %v", err)
	}
	// a unit's database too (no tag can make one so large: a list of motherships)
	u := link.UnitDB{Motherships: []link.MothershipEntry{{Name: strings.Repeat("m", link.MaxUnitDB)}}}
	if _, err := Sign(c, u); !errors.Is(err, ErrTooLarge) || !strings.HasPrefix(err.Error(), "the unit's database would be over 1 MiB (") {
		t.Fatalf("signing a unit database over 1 MiB: %v", err)
	}
}

func TestBuildEmpty(t *testing.T) {
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var u link.UnitDB
	db.View(func(v *store.View) { u = Build(v, "dev1", t0) })
	if u.Version != 0 || u.Generation != 0 || u.Motherships == nil || len(u.Motherships) != 0 {
		t.Fatalf("empty database built as %+v", u)
	}
}

func TestSign(t *testing.T) {
	c, err := ca.Create(t.TempDir(), t0)
	if err != nil {
		t.Fatal(err)
	}
	db := openDB(t)
	var u link.UnitDB
	db.View(func(v *store.View) { u = Build(v, "dev1", t0) })
	s, err := Sign(c, u)
	if err != nil {
		t.Fatal(err)
	}
	if err := ca.Verify(c.Cert(), link.UnitDBContext, s.DB, s.Sig); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
	// signed for the unit's database only: no other context verifies it
	for _, other := range []string{"", "con-ng unit-db v2"} {
		if ca.Verify(c.Cert(), other, s.DB, s.Sig) == nil {
			t.Fatalf("the database's signature verified under the context %q", other)
		}
	}
	var back link.UnitDB
	if err := json.Unmarshal(s.DB, &back); err != nil {
		t.Fatal(err)
	}
	if back.Version != 42 || back.Device != "dev1" || len(back.Motherships) != 2 {
		t.Fatalf("signed database is %+v", back)
	}
	// the signature covers the bytes: one changed byte fails
	bad := bytes.Replace(s.DB, []byte("ms-lab"), []byte("ms-lob"), 1)
	if err := ca.Verify(c.Cert(), link.UnitDBContext, bad, s.Sig); err == nil {
		t.Fatal("a changed database verified")
	}
}

// A unit without db in its hello's can gets the database without the tags.
func TestWithoutTags(t *testing.T) {
	db := openDB(t)
	putLimits(t, db, func(i int) string { return emoji(64, i) }, func(i int) string { return emoji(128, i) })
	var u link.UnitDB
	db.View(func(v *store.View) { u = WithoutTags(Build(v, "dev1", t0)) })
	c, err := ca.Create(t.TempDir(), t0)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Sign(c, u)
	if err != nil {
		t.Fatal(err)
	}
	for _, empty := range []string{`"tags":[]`, `"ports":{}`, `"port_tags":{}`} {
		if !bytes.Contains(s.DB, []byte(empty)) {
			t.Fatalf("want %s: %s", empty, s.DB)
		}
	}
	if u.Version != 42 || len(u.Motherships) != 2 || len(s.DB) > 1024 {
		t.Fatalf("version %d, %d motherships, %d bytes", u.Version, len(u.Motherships), len(s.DB))
	}
}

// The content hash is SHA-384 of the database as Sign encodes it, without its version, its
// time of issue and the hash itself: the same content issued again has the same hash, and
// any port tag, mothership or generation changes it.
func TestContentHash(t *testing.T) {
	base := link.UnitDB{Version: 7, Generation: 2, Device: "dev1", Issued: t0,
		Motherships: []link.MothershipEntry{{Name: "ms-lab", Address: "10.0.0.5:7022", Role: "primary"}},
		Tags:        []link.Tag{}, Ports: map[string][]string{},
		PortTags: map[string][]uint16{"11": {7}}}
	h := ContentHash(base)
	if len(h) != 96 || strings.Trim(h, "0123456789abcdef") != "" {
		t.Fatalf("hash %q, want 96 lower-case hex digits (SHA-384)", h)
	}
	// exactly: SHA-384 of Sign's JSON (no HTML escaping) with version 0, issued zero and no hash
	plain := base
	plain.Version, plain.Issued = 0, time.Time{}
	c, err := ca.Create(t.TempDir(), t0)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Sign(c, plain)
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("%x", sha512.Sum384(s.DB)); h != want {
		t.Fatalf("hash %s, want %s (SHA-384 of %s)", h, want, s.DB)
	}

	same := base
	same.Version, same.Issued, same.ContentHash = 8, t0.Add(time.Hour), "something else"
	if ContentHash(same) != h {
		t.Fatal("the hash changed with the version, the time of issue or the hash field")
	}
	for what, change := range map[string]func(*link.UnitDB){
		"generation":    func(u *link.UnitDB) { u.Generation++ },
		"device":        func(u *link.UnitDB) { u.Device = "dev2" },
		"mothership":    func(u *link.UnitDB) { u.Motherships[0].Address = "10.0.0.6:7022" },
		"a port's tags": func(u *link.UnitDB) { u.PortTags["11"] = []uint16{7, 8} },
		"another port":  func(u *link.UnitDB) { u.PortTags["12"] = []uint16{7} },
	} {
		u := base
		u.Motherships = append([]link.MothershipEntry(nil), base.Motherships...)
		u.PortTags = map[string][]uint16{"11": {7}}
		change(&u)
		if ContentHash(u) == h {
			t.Errorf("the hash did not change with %s", what)
		}
	}
}

// The tag database's hash is the same: SHA-384 of its JSON as SignTags encodes it, without
// version, time of issue and hash; any tag's change changes it.
func TestTagsHash(t *testing.T) {
	base := link.TagDB{Version: 7, Generation: 2, Issued: t0,
		TagList: []link.Tag{{ID: 7, Name: "<firewall>", Color: "#c0392b", Comment: "edge & core"}}}
	h := TagsHash(base)
	plain := base
	plain.Version, plain.Issued = 0, time.Time{}
	c, err := ca.Create(t.TempDir(), t0)
	if err != nil {
		t.Fatal(err)
	}
	s, err := SignTags(c, plain)
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("%x", sha512.Sum384(s.DB)); h != want {
		t.Fatalf("hash %s, want %s (SHA-384 of %s)", h, want, s.DB)
	}
	same := base
	same.Version, same.Issued, same.ContentHash = 9, t0.Add(time.Hour), "x"
	if TagsHash(same) != h {
		t.Fatal("the hash changed with the version, the time of issue or the hash field")
	}
	for what, change := range map[string]func(*link.TagDB){
		"generation":      func(d *link.TagDB) { d.Generation++ },
		"a tag's name":    func(d *link.TagDB) { d.TagList[0].Name = "firewalls" },
		"a tag's colour":  func(d *link.TagDB) { d.TagList[0].Color = "#c0392c" },
		"a tag's comment": func(d *link.TagDB) { d.TagList[0].Comment = "" },
		"a tag's id":      func(d *link.TagDB) { d.TagList[0].ID = 8 },
		"another tag":     func(d *link.TagDB) { d.TagList = append(d.TagList, link.Tag{ID: 8, Name: "core", Color: "#000000"}) },
	} {
		d := base
		d.TagList = append([]link.Tag(nil), base.TagList...)
		change(&d)
		if TagsHash(d) == h {
			t.Errorf("the hash did not change with %s", what)
		}
	}
}

// Sign carries the content hash it is given in the database signed.
func TestSignCarriesTheContentHash(t *testing.T) {
	c, err := ca.Create(t.TempDir(), t0)
	if err != nil {
		t.Fatal(err)
	}
	db := openDB(t)
	var u link.UnitDB
	db.View(func(v *store.View) { u = Build(v, "dev1", t0) })
	if u.ContentHash != "" {
		t.Fatalf("Build set the hash %q", u.ContentHash)
	}
	u.ContentHash = ContentHash(u)
	s, err := Sign(c, u)
	if err != nil {
		t.Fatal(err)
	}
	var back link.UnitDB
	if err := json.Unmarshal(s.DB, &back); err != nil || back.ContentHash != u.ContentHash {
		t.Fatalf("signed hash %q (%v), want %q", back.ContentHash, err, u.ContentHash)
	}
	// none given, none written
	u.ContentHash = ""
	if s, _ = Sign(c, u); bytes.Contains(s.DB, []byte("content_hash")) {
		t.Fatalf("an empty hash written: %s", s.DB)
	}
}

// Each mothership entry carries the ID of its record, and it is in the JSON.
func TestUnitDBMothershipEntryHasID(t *testing.T) {
	db := openDB(t)
	var u link.UnitDB
	db.View(func(v *store.View) { u = Build(v, "dev1", t0) })
	b, err := json.Marshal(u)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"id-lab", "id-colo"} {
		if !bytes.Contains(b, []byte(`"id":"`+id+`"`)) {
			t.Fatalf("no %s in %s", id, b)
		}
	}
}
