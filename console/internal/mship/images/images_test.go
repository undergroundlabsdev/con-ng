// SPDX-License-Identifier: GPL-2.0-only

package images

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"con-ng/console/internal/flashimage"
)

func kernel(n int) []byte {
	b := bytes.Repeat([]byte{7}, n)
	copy(b, []byte{0x27, 0x05, 0x19, 0x56})
	binary.BigEndian.PutUint32(b[12:], uint32(n-64))
	return b
}

func with(head string, n int) []byte {
	b := bytes.Repeat([]byte{9}, n)
	copy(b, head)
	return b
}

func open(t *testing.T) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "images")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.Free = func(string) (int64, error) { return 1 << 40, nil }
	return s, dir
}

func sizes(k, r []byte) map[string]int64 {
	return map[string]int64{"kernel": int64(len(k)), "rootfs": int64(len(r))}
}

func add(t *testing.T, s *Store, label string) Image {
	t.Helper()
	k, r := kernel(3000), with("hsqs", 5000)
	id, err := s.Begin("ada", SLC, label, true, sizes(k, r))
	if err != nil {
		t.Fatal(err)
	}
	if _, whole, err := s.Put(id, "kernel", bytes.NewReader(k), nil); whole || err != nil {
		t.Fatal(whole, err)
	}
	im, whole, err := s.Put(id, "rootfs", bytes.NewReader(r), nil)
	if !whole || err != nil {
		t.Fatal(whole, err)
	}
	return im
}

func names(t *testing.T, dir string) (out []string) {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range list {
		out = append(out, e.Name())
	}
	return out
}

func TestAdd(t *testing.T) {
	s, dir := open(t)
	const label = `../../x <b>1.0</b>`
	im := add(t, s, label)
	got, err := s.Get(im.ID)
	h := sha256.Sum256(kernel(3000))
	if err != nil || got.Label != label || got.By != "ada" || !got.Knows || got.Parts[0].SHA256 != hex.EncodeToString(h[:]) || got.Parts[1].Kind != "rootfs" {
		t.Fatalf("%+v %v", got, err)
	}
	if n := names(t, dir); len(n) != 1 || n[0] != im.ID || !ValidID(im.ID) {
		t.Errorf("%v", n)
	}
	for path, mode := range map[string]os.FileMode{"": 0o700, im.ID: 0o700, im.ID + "/kernel": 0o600, im.ID + "/rootfs": 0o600, im.ID + "/info.json": 0o600} {
		if fi, err := os.Stat(filepath.Join(dir, path)); err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v %v", path, fi, err)
		}
	}
	f, err := s.Open(im.ID, "rootfs")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(f)
	f.Close()
	if !bytes.Equal(b, with("hsqs", 5000)) {
		t.Error("other bytes")
	}
	if _, err := s.Open(im.ID, "../info.json"); err == nil {
		t.Error("a file that is no part")
	}
	if len(s.List()) != 1 {
		t.Error("the list")
	}
	s.InUse = func(id string) bool { return id == im.ID }
	if err := s.Remove(im.ID); !errors.Is(err, ErrInUse) {
		t.Error(err)
	}
	s.InUse = nil
	if err := s.Remove(im.ID); err != nil || len(names(t, dir)) != 0 {
		t.Error(err, names(t, dir))
	}
	if err := s.Remove("../db"); !errors.Is(err, ErrNone) {
		t.Error(err)
	}
}

func TestIM42xx(t *testing.T) {
	s, _ := open(t)
	b := with("\x45\x3d\xcd\x28", 4000)
	id, err := s.Begin("ada", IM42xx, "1", false, map[string]int64{"image": 4000})
	if err != nil {
		t.Fatal(err)
	}
	if im, whole, err := s.Put(id, "image", bytes.NewReader(b), nil); err != nil || !whole || im.Family != IM42xx {
		t.Fatal(im, whole, err)
	}
	if _, err := s.Begin("ada", IM42xx, "1", false, map[string]int64{"image": MaxIM42xx + 1}); err == nil {
		t.Error("more than the flash holds")
	}
}

// Each family's image is taken for that family alone: the ACM7000's begins with the IM4248's number.
func TestACM7000(t *testing.T) {
	s, _ := open(t)
	put := func(family string, b []byte) error {
		id, err := s.Begin("ada", family, "1", true, map[string]int64{"image": int64(len(b))})
		if err != nil {
			t.Fatal(err)
		}
		im, whole, err := s.Put(id, "image", bytes.NewReader(b), nil)
		if err == nil && (!whole || im.Family != family || im.Parts[0].Kind != "image") {
			t.Errorf("%+v, %v", im, whole)
		}
		return err
	}
	acm, im4248 := flashimage.Sample("1.2.3", 9000), with("\x45\x3d\xcd\x28", 9000)
	if err := put(ACM7000, acm); err != nil {
		t.Fatal(err)
	}
	if err := put(IM42xx, im4248); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		family string
		b      []byte
		want   string
	}{
		"the IM4248's for an ACM7000": {ACM7000, im4248, "not a con-ng image for the flash of an ACM7000"},
		"the SLC's for an ACM7000":    {ACM7000, with("hsqs", 9000), "not a con-ng image for the flash of an ACM7000"},
		"cut off":                     {ACM7000, acm[:8000], "not whole"},
		"an ACM7000's for the IM4248": {IM42xx, acm, "not a con-ng image for the IM4248"},
	} {
		if err := put(c.family, c.b); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := len(s.List()); n != 2 {
		t.Errorf("%d images", n)
	}
	if _, err := s.Begin("ada", ACM7000, "1", false, map[string]int64{"image": flashimage.Max + 1}); err == nil {
		t.Error("more than con-update takes")
	}
}

func TestRefused(t *testing.T) {
	k, r := kernel(3000), with("hsqs", 5000)
	ext2 := with("", 5000)
	ext2[1080], ext2[1081] = 0x53, 0xef
	for name, c := range map[string]struct {
		k, r io.Reader
		may  func() error
		ok   bool
	}{
		"good":        {bytes.NewReader(k), bytes.NewReader(r), nil, true},
		"ext2":        {bytes.NewReader(k), bytes.NewReader(ext2), nil, true},
		"kernel head": {bytes.NewReader(r[:3000]), bytes.NewReader(r), nil, false},
		"kernel cut":  {bytes.NewReader(kernel(4000)[:3000:3000]), bytes.NewReader(r), nil, false},
		"rootfs head": {bytes.NewReader(k), bytes.NewReader(with("PK", 5000)), nil, false},
		"broken off":  {bytes.NewReader(k), iotest.TimeoutReader(iotest.OneByteReader(bytes.NewReader(r))), nil, false},
		"too short":   {bytes.NewReader(k), bytes.NewReader(r[:4999]), nil, false},
		"too long":    {bytes.NewReader(k), bytes.NewReader(append(r[:5000:5000], 1)), nil, false},
		"no right":    {bytes.NewReader(k), bytes.NewReader(r), func() error { return errors.New("no") }, false},
	} {
		t.Run(name, func(t *testing.T) {
			s, dir := open(t)
			id, err := s.Begin("ada", SLC, "1", true, sizes(k, r))
			if err != nil {
				t.Fatal(err)
			}
			_, whole, err := s.Put(id, "kernel", c.k, c.may)
			if err == nil {
				_, whole, err = s.Put(id, "rootfs", c.r, c.may)
			}
			if whole != c.ok || (err == nil) != c.ok {
				t.Fatal(whole, err)
			}
			if n := names(t, dir); (len(n) == 1) != c.ok {
				t.Errorf("left: %v", n)
			}
			if _, _, err := s.Put(id, "rootfs", bytes.NewReader(r), nil); !errors.Is(err, ErrGone) {
				t.Errorf("after its end: %v", err)
			}
		})
	}
}

func TestBegin(t *testing.T) {
	s, dir := open(t)
	good := map[string]int64{"kernel": 3000, "rootfs": 5000}
	begin := func(family, label string, sizes map[string]int64) func() error {
		return func() error { _, err := s.Begin("a", family, label, true, sizes); return err }
	}
	for name, f := range map[string]func() error{
		"family":    begin("x86", "1", good),
		"no label":  begin(SLC, "", good),
		"two lines": begin(SLC, "1\n2", good),
		"long":      begin(SLC, strings.Repeat("x", 65), good),
		"too big":   begin(SLC, "1", map[string]int64{"kernel": 3000, "rootfs": MaxPart + 1}),
		"one part":  begin(SLC, "1", map[string]int64{"kernel": 3000}),
		"no room": func() error {
			s.Free = func(string) (int64, error) { return KeepFree + 7999, nil }
			defer func() { s.Free = func(string) (int64, error) { return KeepFree + 8000, nil } }()
			return begin(SLC, "1", good)()
		},
	} {
		if err := f(); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if n := names(t, dir); len(n) != 0 {
		t.Errorf("left: %v", n)
	}
	for range MaxImages {
		add(t, s, "x")
	}
	if _, err := s.Begin("a", SLC, "1", true, good); !errors.Is(err, ErrFull) {
		t.Errorf("a ninth: %v", err)
	}
}

func TestOneAtATime(t *testing.T) {
	s, dir := open(t)
	now := time.Now()
	s.Now = func() time.Time { return now }
	k, r := kernel(3000), with("hsqs", 5000)
	id, err := s.Begin("ada", SLC, "1", true, sizes(k, r))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Begin("bob", SLC, "1", true, sizes(k, r)); !errors.Is(err, ErrBusy) {
		t.Errorf("a second: %v", err)
	}
	pr, pw := io.Pipe()
	done := make(chan error)
	go func() { _, _, err := s.Put(id, "kernel", pr, nil); done <- err }()
	pw.Write(k[:1500])
	now = now.Add(time.Hour) // it is slow, but it comes
	for _, who := range []string{"ada", "bob"} {
		if _, err := s.Begin(who, SLC, "1", true, sizes(k, r)); !errors.Is(err, ErrBusy) {
			t.Errorf("while it comes, %s: %v", who, err)
		}
	}
	s.Cancel(id)
	pw.CloseWithError(errors.New("gone"))
	if err := <-done; err == nil || len(names(t, dir)) != 0 {
		t.Error(err, names(t, dir))
	}
	// One that nobody goes on with gives its place up; at once for the same person.
	for _, label := range []string{"1", "2"} {
		if _, err = s.Begin("ada", SLC, label, true, sizes(k, r)); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(idle)
	id, err = s.Begin("bob", SLC, "3", true, sizes(k, r))
	if err != nil || len(names(t, dir)) != 1 {
		t.Error(err, names(t, dir))
	}
	s.Cancel(id)
	if n := names(t, dir); len(n) != 0 {
		t.Errorf("left: %v", n)
	}
	// Mothership ends in the middle.
	im := add(t, s, "whole")
	if _, err := s.Begin("ada", SLC, "half", true, sizes(k, r)); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	if n := names(t, dir); len(n) != 1 || n[0] != im.ID {
		t.Errorf("after a start: %v", n)
	}
}

func TestDamagedInfo(t *testing.T) {
	s, dir := open(t)
	im := add(t, s, "1")
	path := filepath.Join(dir, im.ID, "info.json")
	b, _ := os.ReadFile(path)
	for _, bad := range []string{"", "{}", strings.Replace(string(b), `"slc"`, `"im42xx"`, 1), strings.Replace(string(b), im.ID, NewID(), 1)} {
		os.WriteFile(path, []byte(bad), 0o600)
		if _, err := s.Get(im.ID); err == nil || len(s.List()) != 0 {
			t.Errorf("taken: %q", bad)
		}
	}
	os.WriteFile(path, b, 0o600)
	os.Truncate(filepath.Join(dir, im.ID, "kernel"), 100)
	if _, err := s.Open(im.ID, "kernel"); err == nil {
		t.Error("a file cut short was opened")
	}
}
