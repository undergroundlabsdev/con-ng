// SPDX-License-Identifier: GPL-2.0-only

package pushed

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/mship/ca"
)

var update = flag.Bool("update", false, "make the shared vectors anew")

const vectorFile = "../../../console-c/tests/fixtures/pushed/blocks.json"

// vectors are the blocks both makes open. Each case is a block, perhaps with one byte changed or
// cut short, and what becomes of it.
type vectors struct {
	Note   string
	Cert   []byte            // the CA's, DER
	Seed   []byte            // the unit's
	Blocks map[string][]byte // by name
	Cases  []vector
}

type vector struct {
	Name, Block string
	Flip        int    // the byte to change (its lowest bit); -1: none
	Cut         int    // bytes taken off the end
	InUse       []byte `json:",omitempty"` // as in the question; none: a start
	Answer      string // of pushed-open, its first line
	List        string `json:",omitempty"`
}

func newCA(t *testing.T) *ca.CA {
	t.Helper()
	c, err := ca.Create(t.TempDir(), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func at(gen, epoch, pos uint64) Header {
	return Header{Generation: gen, Epoch: epoch, Position: pos, Run: [16]byte{1, 2, 3, 15: 0xff}}
}

func place(h Header) []byte {
	b := binary.BigEndian.AppendUint64(nil, h.Generation)
	b = binary.BigEndian.AppendUint64(b, h.Epoch)
	b = append(b, h.Run[:]...)
	return binary.BigEndian.AppendUint64(b, h.Position)
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func makeVectors(t *testing.T) vectors {
	c, other := newCA(t), newCA(t)
	seed, public, err := NewPair()
	if err != nil {
		t.Fatal(err)
	}
	_, public2 := func() ([]byte, []byte) { s, p, _ := NewPair(); return s, p }()
	list := string(must(List{Mothership: "mothership <A&B>", Made: "2026-12-25T20:00:00Z", Users: []User{
		{ID: strings.Repeat("a1", 16), Number: 7, Name: "alice", Level: Admin, Keys: []string{testKey}}}}.Encode()))
	h := at(1, 2, 300)
	good := must(Seal(c, public, h, []byte(list)))
	unsigned := good[:len(good)-signature]
	resign := func(b []byte) []byte { return append(bytes.Clone(b), must(c.Sign(Context, b))...) }
	broken := bytes.Clone(unsigned)
	broken[len(broken)-1] ^= 1
	brokenKEM := bytes.Clone(unsigned)
	brokenKEM[kemAt] ^= 1
	v := vectors{
		Note: "Made by go test ./internal/pushed -run Vectors -update. The keys are of these tests alone.",
		Cert: c.Cert().Raw, Seed: seed,
		Blocks: map[string][]byte{
			"good":          good,
			"other key":     must(Seal(c, public2, h, []byte(list))),
			"other CA":      must(Seal(other, public, h, []byte(list))),
			"other context": append(bytes.Clone(unsigned), must(c.Sign("con-ng tag-db v1", unsigned))...),
			"signed, tag":   resign(broken),
			"signed, KEM":   resign(brokenKEM),
			"not JSON":      must(Seal(c, public, h, []byte("{\x00"))),
			"empty":         must(Seal(c, public, h, nil)),
		},
	}
	add := func(name, block string, flip, cut int, inUse []byte, answer, l string) {
		v.Cases = append(v.Cases, vector{name, block, flip, cut, inUse, answer, l})
	}
	refused := func(err error) string { return "refused: " + err.Error() }
	add("at a start", "good", -1, 0, nil, "ok", list)
	for _, x := range []struct {
		name  string
		inUse Header
		ok    bool
	}{
		{"a lower position in use", at(1, 2, 299), true},
		{"a lower epoch, a higher position", at(1, 1, 1000), true},
		{"a lower generation, a higher epoch", at(0, 9, 1000), true},
		{"the same place", h, false},
		{"a higher position in use", at(1, 2, 301), false},
		{"a higher epoch in use", at(1, 3, 1), false},
		{"a higher generation in use", at(2, 0, 0), false},
		{"the highest bit counts", at(1, 2, 1<<63), false},
	} {
		if x.ok {
			add(x.name, "good", -1, 0, place(x.inUse), "ok", list)
		} else {
			add(x.name, "good", -1, 0, place(x.inUse), refused(ErrOlder), "")
		}
	}
	add("one byte short", "good", -1, 1, nil, refused(ErrSignature), "")
	add("too short for a block", "good", -1, len(list)+1, nil, refused(ErrLength), "")
	add("nothing", "good", -1, len(good), nil, refused(ErrLength), "")
	add("the first byte", "good", 0, 0, nil, refused(ErrForm), "")
	add("another version", "good", 13, 0, nil, refused(ErrForm), "")
	add("the key's hash", "good", keyAt, 0, nil, refused(ErrKey), "")
	for name, flip := range map[string]int{"a: generation": genAt, "b: epoch": epochAt, "c: run": runAt, "d: position": posAt, "e: KEM": kemAt + 9,
		"f: nonce": nonceAt, "g: box": boxAt, "h: tag": len(unsigned) - 1, "i: signature": len(good) - 1} {
		add("one bit, "+name, "good", flip, 0, nil, refused(ErrSignature), "")
	}
	add("for another key", "other key", -1, 0, nil, refused(ErrKey), "")
	add("another CA", "other CA", -1, 0, nil, refused(ErrSignature), "")
	add("signed for another purpose", "other context", -1, 0, nil, refused(ErrSignature), "")
	add("signed, but not to be decrypted", "signed, tag", -1, 0, nil, refused(ErrOpen), "")
	add("signed, with another secret", "signed, KEM", -1, 0, nil, refused(ErrOpen), "")
	add("what is inside is not looked at", "not JSON", -1, 0, nil, "ok", "{\x00")
	add("an empty one", "empty", -1, 0, nil, "ok", "")
	return v
}

func (v vectors) block(c vector) []byte {
	b := bytes.Clone(v.Blocks[c.Block])
	if c.Flip >= 0 {
		b[c.Flip] ^= 1
	}
	return b[:len(b)-c.Cut]
}

func TestVectors(t *testing.T) {
	if *update {
		b, err := json.MarshalIndent(makeVectors(t), "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorFile, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) < 30 {
		t.Fatalf("%d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		var in, out bytes.Buffer
		for _, p := range [][]byte{v.Cert, v.Seed, c.InUse, v.block(c)} {
			in.Write(binary.BigEndian.AppendUint32(nil, uint32(len(p))))
			in.Write(p)
		}
		before := decrypted.Load()
		if err := HelpOpen(&in, &out); err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		answer, list, _ := strings.Cut(out.String(), "\n")
		if answer != c.Answer || list != c.List {
			t.Errorf("%s: %q and %q, want %q and %q", c.Name, answer, list, c.Answer, c.List)
		}
		// nothing is decrypted before the signature is right
		if want := c.Answer == "ok" || c.Answer == "refused: "+ErrOpen.Error(); (decrypted.Load() > before) != want {
			t.Errorf("%s: decrypted: %v", c.Name, !want)
		}
	}
}

// Each block has a key and a nonce of its own, and the header comes back as it was given.
func TestSeal(t *testing.T) {
	c := newCA(t)
	seed, public, err := NewPair()
	if err != nil {
		t.Fatal(err)
	}
	if len(seed) != 64 || len(public) != 1568 || Overhead != 6327 {
		t.Fatalf("%d, %d, %d", len(seed), len(public), Overhead)
	}
	h := at(1, 5, 1<<40+3)
	list := bytes.Repeat([]byte("x"), MostList)
	a, b := must(Seal(c, public, h, list)), must(Seal(c, public, h, list))
	if bytes.Equal(a[kemAt:nonceAt], b[kemAt:nonceAt]) || bytes.Equal(a[nonceAt:boxAt], b[nonceAt:boxAt]) || bytes.Equal(a[boxAt:boxAt+64], b[boxAt:boxAt+64]) {
		t.Error("two blocks share a key, a nonce or a text")
	}
	if len(a) != MostList+Overhead {
		t.Errorf("%d bytes", len(a))
	}
	if got, err := ReadHeader(a); err != nil || got != h || got.RunID() != "010203000000000000000000000000ff" {
		t.Errorf("%+v, %v", got, err)
	}
	if got, err := Open(c.Cert(), seed, a, nil); err != nil || !bytes.Equal(got, list) {
		t.Errorf("the largest list: %v", err)
	}
	if _, err := Open(c.Cert(), seed, append(a, 0), nil); !errors.Is(err, ErrLength) {
		t.Errorf("one byte more: %v", err)
	}
	if _, err := Seal(c, public, h, append(list, 'x')); err == nil {
		t.Error("too long a list was sealed")
	}
	if _, err := Seal(c, public[1:], h, nil); err == nil {
		t.Error("sealed for half a key")
	}
}

// The helper takes nothing it was not asked, and no part that is larger than it can be.
func TestHelperQuestion(t *testing.T) {
	c := newCA(t)
	seed, public, _ := NewPair()
	h := at(1, 0, 4)
	block := must(Seal(c, public, h, []byte("[]")))
	var q bytes.Buffer
	older := at(1, 0, 3)
	if err := WriteQuestion(&q, c.Cert().Raw, seed, &older, block); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := HelpOpen(bytes.NewReader(q.Bytes()), &out); err != nil || out.String() != "ok\n[]" {
		t.Fatalf("%q, %v", out.String(), err)
	}
	for n := 0; n < q.Len(); n += 97 {
		out.Reset()
		if err := HelpOpen(bytes.NewReader(q.Bytes()[:n]), &out); err == nil || out.Len() != 0 {
			t.Fatalf("cut at %d: %q, %v", n, out.String(), err)
		}
	}
	if err := HelpOpen(strings.NewReader("\xff\xff\xff\xff"), &out); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Errorf("a part of 4 GB: %v", err)
	}
	out.Reset()
	if err := HelpNew(&out); err != nil || out.Len() != SeedSize+PublicSize {
		t.Errorf("%d bytes, %v", out.Len(), err)
	}
}
