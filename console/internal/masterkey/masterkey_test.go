// SPDX-License-Identifier: GPL-2.0-only

package masterkey

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type vectors struct {
	Master, Number, Settings, Record string
	Identity                         struct {
		Make                             byte
		UUID, Version, Model, MAC1, MAC2 string
		Born                             uint64
	}
	Values []struct {
		Kind, Plain, Sealed string
		Bind                []string
	}
	Refused []struct {
		Why, Error, Kind, Sealed string
		Bind                     []string
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func load(t *testing.T) (v vectors, master Key) {
	t.Helper()
	b, err := os.ReadFile("../../../console-c/tests/fixtures/sealed/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	copy(master.Number[:], unhex(t, v.Number))
	copy(master.secret[:], unhex(t, v.Master))
	return v, master
}

func TestVectors(t *testing.T) {
	v, master := load(t)
	k, err := master.Settings()
	if err != nil || hex.EncodeToString(k.secret[:]) != v.Settings {
		t.Fatalf("settings key: %v", err)
	}
	ks := Keys{k}
	for i, c := range v.Values {
		want, _ := base64.StdEncoding.DecodeString(c.Plain)
		got, err := ks.Open(c.Kind, c.Bind, c.Sealed)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("value %d: %v", i, err)
		}
		again, err := ks.Seal(c.Kind, c.Bind, want)
		if err != nil || again == c.Sealed {
			t.Errorf("value %d sealed again: %v", i, err)
		}
		if got, err := ks.Open(c.Kind, c.Bind, again); err != nil || !bytes.Equal(got, want) {
			t.Errorf("value %d, own sealing: %v", i, err)
		}
	}
	for _, c := range v.Refused {
		want := ErrDamaged
		if c.Error == "other key" {
			want = ErrOtherKey
		}
		if got, err := ks.Open(c.Kind, c.Bind, c.Sealed); err != want || got != nil {
			t.Errorf("%s: %v, want %v", c.Why, err, want)
		}
	}
	if _, err := (Keys{}).Seal("x", nil, nil); err != ErrNoKey {
		t.Errorf("sealed without a key: %v", err)
	}
	// The record, made and read.
	id := Identity{Make: v.Identity.Make, Born: v.Identity.Born, Version: v.Identity.Version, Model: v.Identity.Model}
	copy(id.UUID[:], unhex(t, v.Identity.UUID))
	copy(id.MAC[0][:], unhex(t, v.Identity.MAC1))
	copy(id.MAC[1][:], unhex(t, v.Identity.MAC2))
	rec := bytes.Join([][]byte{id.encode(), master.encode(), master.encode()}, nil)
	if hex.EncodeToString(rec) != v.Record {
		t.Error("the record is not the vector's")
	}
	if got, ok := decodeIdentity(rec); !ok || got != id {
		t.Errorf("identity read as %+v", got)
	}
	for i := range keySize { // any changed byte of a key copy counts it out
		b := bytes.Clone(rec[identitySize:])
		b[i] ^= 4
		if _, ok := decodeKey(b); ok {
			t.Fatalf("byte %d of a key copy changed, and it counts", i)
		}
	}
}

func TestKeysFile(t *testing.T) {
	ks := Keys{newKey(2), newKey(1)}
	got, err := DecodeKeys(ks.Encode())
	if err != nil || len(got) != 2 || got[0] != ks[0] || got[1] != ks[1] {
		t.Fatal(got, err)
	}
	for _, n := range []int{0, 39, 41} {
		if _, err := DecodeKeys(make([]byte, n)); err == nil {
			t.Errorf("%d bytes taken", n)
		}
	}
	// No printing shows a key.
	for _, f := range []string{"%v", "%+v", "%#v", "%s"} {
		s := fmt.Sprintf(f, ks)
		if !strings.Contains(s, ks[0].Number.String()) || strings.Contains(s, "secret") || strings.Contains(s, fmt.Sprint(ks[0].secret[0], " ", ks[0].secret[1])) {
			t.Errorf("%s shows %s", f, s)
		}
	}
	s, _ := ks.Seal("a", nil, nil)
	o, _ := ks[1:].Seal("a", nil, nil)
	if n := Named([]byte("x" + s + "\n" + o + s + " con-ng:1:zz:")); len(n) != 2 || n[0] != ks[0].Number || n[1] != ks[1].Number {
		t.Errorf("named: %v", n)
	}
}

// nor is a NOR chip: programming clears bits. After left words the power goes: the word in
// hand is half done, and nothing works until the next start.
type nor struct {
	b      [Places][]byte
	left   int // -1: no cut
	off    bool
	buffer bool // each 32 bytes of the chip are one write, whose words go in any order: here the last first
	writes int
	bad    func(place, at int) bool // the chip gets the word here wrong
	flaky  [Places]bool
}

func newNor() *nor {
	n := &nor{left: -1}
	for i := range n.b {
		n.b[i] = bytes.Repeat([]byte{0xff}, AreaSize)
	}
	return n
}

var errOff = errors.New("no power")

func (n *nor) Read(p, at int, b []byte) error {
	if n.off {
		return errOff
	}
	copy(b, n.b[p][at:])
	if n.flaky[p] {
		n.writes++
		b[len(b)/2] ^= byte(n.writes)
	}
	return nil
}

func (n *nor) Write(p, at int, b []byte) error {
	if at%2 != 0 || len(b)%2 != 0 || at+len(b) > AreaSize {
		panic("a write the driver refuses")
	}
	if !ours(n.b[p]) {
		panic("a write into a place that is not ours")
	}
	var order []int
	for i := 0; i < len(b); i += 2 {
		order = append(order, i)
	}
	if n.buffer {
		slices.SortStableFunc(order, func(x, y int) int {
			if c := cmp.Compare((at+x)/32, (at+y)/32); c != 0 {
				return c
			}
			return cmp.Compare(y, x)
		})
	}
	for _, i := range order {
		if n.off {
			return errOff
		}
		w := n.b[p][at+i:][:2]
		for j := range w { // the driver's rule for each word
			if w[j]&b[i+j] != b[i+j] {
				return errors.New("the word is in use")
			}
		}
		if n.left == 0 {
			n.off = true
			w[0] &= b[i] | 0x55
			w[1] &= b[i+1] | 0x55
			return errOff
		}
		n.left--
		n.writes++
		if n.bad != nil && n.bad(p, at+i) { // never what was asked for, whatever the (random) bytes
			w[0] &= ^b[i]
			continue
		}
		w[0] &= b[i]
		w[1] &= b[i+1]
	}
	return nil
}

func (n *nor) start() *Contents { n.off, n.left = false, -1; return Read(n) }

func state(t *testing.T, c *Contents, sealed bool, want string) {
	t.Helper()
	if s, why := c.State(sealed); s != want {
		t.Fatalf("state %s (%s), want %s", s, why, want)
	}
}

func holds(n *nor, k Key) bool {
	return bytes.Contains(n.b[0], k.secret[:16]) || bytes.Contains(n.b[1], k.secret[:16]) ||
		bytes.Contains(n.b[0], k.secret[16:]) || bytes.Contains(n.b[1], k.secret[16:])
}

func born(t *testing.T) (*nor, *Contents) {
	t.Helper()
	n := newNor()
	c := n.start()
	state(t, c, false, None)
	state(t, c, true, Lost)
	if err := c.Create(n, Identity{Make: 1, Model: "SLC16"}); err != nil {
		t.Fatal(err)
	}
	state(t, c, true, OK)
	return n, c
}

func TestLife(t *testing.T) {
	n, c := born(t)
	first := c.keys[0]
	c = n.start()
	state(t, c, true, OK)
	if c.keys[0] != first || c.Identity().Model != "SLC16" || c.Identity().UUID == [16]byte{} {
		t.Fatal("not what was written")
	}
	if err := c.Create(n, Identity{}); err == nil {
		t.Fatal("a second first key")
	}
	uuid := c.Identity().UUID
	before := n.writes
	if done, err := c.Repair(n); done || err != nil || c.ZeroOld(n, nil) != nil || n.writes != before {
		t.Fatal("something written to a good chip", err)
	}
	if err := c.Renew(n); err != nil {
		t.Fatal(err)
	}
	c = n.start()
	state(t, c, true, OK)
	if len(c.keys) != 1 || c.keys[0].Number.Generation() != 2 || c.Identity().UUID != uuid || holds(n, first) {
		t.Fatal("the reset's key", c.keys)
	}
	// Until the places are full; then the key stays.
	for i := 3; i <= Slots; i++ {
		if err := c.Renew(n); err != nil {
			t.Fatal(i, err)
		}
	}
	last := c.keys[0]
	if err := c.Renew(n); !errors.Is(err, errNoRoom) || c.keys[0] != last {
		t.Fatal("past the last slot:", err)
	}
	c = n.start()
	state(t, c, true, OK)
	if c.keys[0] != last || last.Number.Generation() != Slots {
		t.Fatal(c.keys)
	}
}

// The power goes at every word of the birth.
func TestCutBirth(t *testing.T) {
	for _, buffer := range []bool{false, true} {
		cutBirth(t, buffer)
	}
}

func cutBirth(t *testing.T, buffer bool) {
	for cut := 0; ; cut++ {
		n := newNor()
		n.buffer = buffer
		n.left = cut
		err := n.startCut(cut).Create(n, Identity{Make: 1})
		if err == nil {
			if cut < 2*RecordSize/2 {
				t.Fatalf("whole after %d words", cut)
			}
			return
		}
		c := n.start()
		s, why := c.State(false)
		switch s {
		case None:
			if err := c.Create(n, Identity{Make: 1}); err != nil {
				t.Fatalf("cut %d: %v", cut, err)
			}
		case Weak:
			k := c.keys[0]
			if done, err := c.Repair(n); !done || err != nil || c.keys[0] != k {
				t.Fatalf("cut %d: repair: %v", cut, err)
			}
		case OK:
		default:
			t.Fatalf("cut %d: %s (%s)", cut, s, why)
		}
		c2 := n.start()
		state(t, c2, false, OK)
		if c2.keys[0] != c.keys[0] {
			t.Fatalf("cut %d: another key", cut)
		}
	}
}

func (n *nor) startCut(cut int) *Contents { c := n.start(); n.left = cut; return c }

// The power goes at every word of a reset, and again in the repair after it.
func TestCutReset(t *testing.T) {
	kept, renewed := 0, 0
	for cut := 0; ; cut++ {
		n, c := born(t)
		old := c.keys[0]
		c = n.startCut(cut)
		if err := c.Renew(n); err == nil {
			break
		}
		c = n.start()
		if len(c.keys) == 0 {
			t.Fatalf("cut %d: no key", cut)
		}
		use := c.keys[0]
		n.left = cut % 97 // the repair is cut too
		c.Repair(n)
		c = n.start()
		if c.keys[0] != use {
			t.Fatalf("cut %d: another key after the repair", cut)
		}
		if _, err := c.Repair(n); err != nil {
			t.Fatal(cut, err)
		}
		if err := c.ZeroOld(n, nil); err != nil {
			t.Fatal(cut, err)
		}
		c = n.start()
		state(t, c, true, OK)
		if c.keys[0] != use || len(c.keys) != 1 {
			t.Fatalf("cut %d: keys %v", cut, c.keys)
		}
		if use == old {
			kept++
		} else {
			renewed++
			if holds(n, old) {
				t.Fatalf("cut %d: the old key is still there", cut)
			}
		}
	}
	if kept == 0 || renewed == 0 {
		t.Fatal(kept, renewed)
	}
}

func TestFaults(t *testing.T) {
	// One copy of a key damaged, then a whole place, then both.
	n, c := born(t)
	k := c.keys[0]
	n.b[0][identitySize+20] &^= 0x81
	n.b[0][identitySize+21] = 0
	c = n.start()
	state(t, c, true, Weak)
	if done, err := c.Repair(n); !done || err != nil {
		t.Fatal(err)
	}
	c = n.start()
	state(t, c, true, OK)
	if c.keys[0] != k {
		t.Fatal("another key")
	}
	clear(n.b[1]) // zeros: not ours any more
	c = n.start()
	state(t, c, true, Weak)
	if done, err := c.Repair(n); done || err == nil {
		t.Fatal("repaired a place in other use", err)
	}
	clear(n.b[0])
	c = n.start()
	state(t, c, true, Lost)
	state(t, c, false, Unusable)
	if err := c.Create(n, Identity{}); err == nil {
		t.Fatal("made a key over something")
	}

	// A place that reads differently each time is not written; the other one serves.
	n, c = born(t)
	k = c.keys[0]
	clear(n.b[1][identitySize:][:2])
	n.flaky[1] = true
	c = n.start()
	state(t, c, true, Weak)
	if done, err := c.Repair(n); done || err == nil || c.keys[0] != k {
		t.Fatal(done, err)
	}

	// Slots that do not take a record: the next is tried, three in all.
	n = newNor()
	n.bad = func(p, at int) bool { return p == 0 && at/SlotSize < 2 && at%SlotSize == 300 }
	c = n.start()
	if err := c.Create(n, Identity{}); err != nil {
		t.Fatal(err)
	}
	c = n.start()
	state(t, c, false, OK)
	n = newNor()
	n.bad = func(p, at int) bool { return p == 1 && at%SlotSize == 300 }
	c = n.start()
	if err := c.Create(n, Identity{}); !strings.Contains(fmt.Sprint(err), "place 2: the chip did not take") {
		t.Fatal(err)
	}
	c = n.start()
	state(t, c, false, Weak)
	for range 100 { // repairs leave room for resets
		c.Repair(n)
		c = n.start()
	}
	if c.places[1].next > Slots-keepFree {
		t.Fatal("repairs used the place up:", c.places[1].next)
	}
	// Named by something sealed: an old key is kept, and still opens.
	n, c = born(t)
	old := c.keys[0]
	k = newKey(2)
	if err := c.writeBoth(n, k); err != nil {
		t.Fatal(err)
	}
	c = n.start()
	if err := c.ZeroOld(n, []Number{old.Number}); err != nil || !holds(n, old) || c.keys[0] != k || len(c.keys) != 2 {
		t.Fatal("the old key", err, c.keys)
	}
	oldKeys, _ := Keys{old}[0].Settings()
	s, _ := Keys{oldKeys}.Seal("a", nil, []byte("x"))
	ks, _ := c.Keys()
	if b, err := ks.Open("a", nil, s); err != nil || string(b) != "x" {
		t.Fatal(err)
	}
}

// TestReserved: a value of a reserved kind opens in its own place alone, and its file is never a
// stored login that holds up a new master key or an update.
func TestReserved(t *testing.T) {
	ks, dir := Keys{{Number: Number{0, 1}}}, t.TempDir()
	for _, c := range []struct {
		kind, file string
		one, other []string
	}{
		{UsersKey, UsersKeyFile, []string{strings.Repeat("ab", 48)}, []string{strings.Repeat("cd", 48)}},
		{UPSPassword, UPSFile, []string{"192.0.2.9", "3493", "monitor", "ups"}, []string{"192.0.2.66", "3493", "monitor", "ups"}},
		{WiFiPassword, WiFiFile, []string{"con-ng"}, []string{"other"}},
	} {
		s, err := ks.Seal(c.kind, c.one, []byte("seed"))
		if err != nil {
			t.Fatal(err)
		}
		if p, err := ks.Open(c.kind, c.one, s); err != nil || string(p) != "seed" {
			t.Fatal(c.kind, err)
		}
		if _, err := ks.Open(c.kind, c.other, s); !errors.Is(err, ErrDamaged) {
			t.Fatalf("%s opens elsewhere: %v", c.kind, err)
		}
		if err := os.WriteFile(filepath.Join(dir, c.file), []byte(`{"sealed":"`+s+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if l := Look(dir); l.Any() || len(l.Named) != 0 {
			t.Fatalf("%s is counted: %+v", c.kind, l)
		}
		if err := os.WriteFile(filepath.Join(dir, SealedFiles[0]), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		if !Look(dir).Any() {
			t.Fatal("a stored login is not counted")
		}
		os.Remove(filepath.Join(dir, SealedFiles[0]))
	}
}
