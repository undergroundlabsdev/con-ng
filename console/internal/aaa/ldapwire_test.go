// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The second reader of LDAP's answers, for the tests alone: written apart from the C one
// (console-c/aaa/ldapmsg.c) and in another way, a tree of all elements first and the message's
// shape after. Both must read the same bytes the same way.

// tree is an element; one that is not needed is not taken apart.
type tree struct {
	tag  byte
	body []byte
}

func (t tree) universal(n byte) bool { return t.tag == n }

// split takes b apart into the elements that fill it; whole false: they do not, and those before
// the fault are there all the same.
func split(b []byte) (all []tree, whole bool) {
	for len(b) != 0 {
		if len(b) < 2 || b[0]&31 == 31 {
			return all, false
		}
		head, size := 2, uint64(b[1])
		if b[1] > 127 {
			more := int(b[1]) - 128
			if more < 1 || more > 4 || len(b) < 2+more {
				return all, false
			}
			head += more
			size = uint64(binary.BigEndian.Uint32(append(make([]byte, 4-more), b[2:head]...)))
		}
		if uint64(len(b)-head) < size {
			return all, false
		}
		all = append(all, tree{b[0], b[head : head+int(size)]})
		b = b[head+int(size):]
	}
	return all, true
}

func whole(b []byte) (int, bool) {
	if len(b) == 0 || len(b) > 4 || b[0] > 127 {
		return 0, false
	}
	return int(binary.BigEndian.Uint32(append(make([]byte, 4-len(b)), b...))), true
}

type wireMsg struct {
	Kind     string
	ID, Code int
	Text, DN []byte
	Attrs    []wireAttr
}

type wireAttr struct {
	Name   []byte
	Values [][]byte
}

var wireKinds = []string{"bad", "big", "bind", "done", "extended", "entry", "reference"}

func secondReader(b []byte) (m wireMsg) {
	bad := wireMsg{Kind: "bad"}
	top, ok := split(b)
	if !ok || len(top) != 1 || !top[0].universal(0x30) {
		return bad
	}
	parts, ok := split(top[0].body)
	if !ok || len(parts) < 2 || len(parts) > 3 || !parts[0].universal(2) || len(parts) == 3 && parts[2].tag != 0xa0 {
		return bad
	}
	if m.ID, ok = whole(parts[0].body); !ok {
		return bad
	}
	op := parts[1]
	switch op.tag {
	case 0x61, 0x65, 0x78:
		m.Kind = map[byte]string{0x61: "bind", 0x65: "done", 0x78: "extended"}[op.tag]
		r, ok := split(op.body)
		if !ok || len(r) < 3 || !r[0].universal(10) || !r[1].universal(4) || !r[2].universal(4) {
			return bad
		}
		if m.Code, ok = whole(r[0].body); !ok {
			return bad
		}
		m.DN, m.Text = r[1].body, r[2].body
		return m
	case 0x73:
		m.Kind = "reference"
		return m
	case 0x64:
		m.Kind = "entry"
	default:
		return bad
	}
	// An entry: over a limit or malformed, whichever comes first in the bytes.
	big := wireMsg{Kind: "big"}
	e, ok := split(op.body)
	if len(e) < 1 || !e[0].universal(4) {
		return bad
	}
	if len(e[0].body) > 1024 {
		return big
	}
	if !ok || len(e) != 2 || !e[1].universal(0x30) {
		return bad
	}
	m.DN = e[0].body
	attrs, attrsWhole := split(e[1].body)
	for i, a := range attrs {
		if i == 16 {
			return big
		}
		f, ok := split(a.body)
		if !ok || !a.universal(0x30) || len(f) != 2 || !f[0].universal(4) || !f[1].universal(0x31) {
			return bad
		}
		at := wireAttr{Name: f[0].body}
		vals, valsWhole := split(f[1].body)
		for j, v := range vals {
			if j == 32 {
				return big
			}
			if !v.universal(4) {
				return bad
			}
			at.Values = append(at.Values, v.body)
		}
		if !valsWhole {
			if len(vals) == 32 {
				return big
			}
			return bad
		}
		m.Attrs = append(m.Attrs, at)
	}
	if !attrsWhole {
		if len(attrs) == 16 {
			return big
		}
		return bad
	}
	return m
}

func TestSecondReaderTable(t *testing.T) {
	var rows []struct {
		What, Hex, Kind, Text, DN string
		ID, Code                  int
		Attrs                     []struct {
			Name   string
			Values []string
		}
	}
	table(t, "wire.json", &rows)
	for _, r := range rows {
		b, err := hex.DecodeString(r.Hex)
		if err != nil {
			t.Fatal(err)
		}
		m := secondReader(b)
		if m.Kind != r.Kind {
			t.Errorf("%s: %s, want %s", r.What, m.Kind, r.Kind)
			continue
		}
		if r.Kind == "bad" || r.Kind == "big" {
			continue
		}
		want := fmt.Sprintf("%d %d %s %s", r.ID, r.Code, r.Text, r.DN)
		for _, a := range r.Attrs {
			want += " " + strings.Join(append([]string{hex.EncodeToString([]byte(a.Name))}, a.Values...), ",")
		}
		if got := strings.SplitN(m.line(), " ", 2)[1]; got != want {
			t.Errorf("%s:\n got %s\nwant %s", r.What, got, want)
		}
	}
}

// line is the message as ldapdump writes it.
func (m wireMsg) line() string {
	k := 0
	for wireKinds[k] != m.Kind {
		k++
	}
	if k < 2 {
		return fmt.Sprint(k)
	}
	s := fmt.Sprintf("%d %d %d %x %x", k, m.ID, m.Code, m.Text, m.DN)
	for _, a := range m.Attrs {
		s += fmt.Sprintf(" %x", a.Name)
		for _, v := range a.Values {
			s += fmt.Sprintf(",%x", v)
		}
	}
	return s
}

// TestTwoReaders gives the same damaged messages to both: CON_LDAPDUMP is console-c's ldapdump
// (best with the sanitizers), CON_LDAPDUMP_TIME how long (default 5 s).
func TestTwoReaders(t *testing.T) {
	prog := os.Getenv("CON_LDAPDUMP")
	if prog == "" {
		t.Skip("CON_LDAPDUMP is not set (make BUILD/ldapdump in console-c)")
	}
	long, err := time.ParseDuration(os.Getenv("CON_LDAPDUMP_TIME"))
	if err != nil {
		long = 5 * time.Second
	}
	cmd := exec.Command(prog)
	cmd.Stderr = os.Stderr
	in, _ := cmd.StdinPipe()
	pipe, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	out := bufio.NewReaderSize(pipe, 1<<20)
	var rows []struct{ Hex string }
	table(t, "wire.json", &rows)
	var seeds [][]byte
	for _, r := range rows {
		b, _ := hex.DecodeString(r.Hex)
		seeds = append(seeds, b)
	}
	// The generator runs from a seed that is said, so that a finding can be made again.
	seed := uint64(time.Now().UnixNano())
	rnd := rand.New(rand.NewPCG(seed, 1))
	kinds := map[string]int{}
	n := 0
	for end := time.Now().Add(long); time.Now().Before(end); n++ {
		b := damage(rnd, seeds)
		msg := append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
		if _, err := in.Write(msg); err != nil {
			t.Fatalf("seed %d: %v, before %x", seed, err, b)
		}
		got, err := out.ReadString('\n')
		if err != nil {
			t.Fatalf("seed %d: %v (did it end?) at %x", seed, err, b)
		}
		m := secondReader(b)
		kinds[m.Kind]++
		if got = strings.TrimSuffix(got, "\n"); got != m.line() {
			t.Fatalf("seed %d: %x\n   C %s\n  Go %s", seed, b, got, m.line())
		}
		if m.Kind != "bad" && len(seeds) < 4000 && rnd.IntN(20) == 0 {
			seeds = append(seeds, b) // what still makes sense is damaged further
		}
	}
	in.Close()
	io.Copy(io.Discard, out)
	if err := cmd.Wait(); err != nil {
		t.Error(err)
	}
	t.Logf("%d messages the same: %v", n, kinds)
}

// damage is a seed changed in one to four places. Half the time the lengths around are mended
// after, or nearly nothing would get past the first one.
func damage(rnd *rand.Rand, seeds [][]byte) []byte {
	b := append([]byte{}, seeds[rnd.IntN(len(seeds))]...)
	if rnd.IntN(2) == 0 {
		if m := remake(rnd, b); m != nil && len(m) < 60000 {
			return m
		}
	}
	for range 1 + rnd.IntN(4) {
		if len(b) == 0 {
			return b
		}
		i := rnd.IntN(len(b))
		switch rnd.IntN(5) {
		case 0:
			b[i] = byte(rnd.IntN(256))
		case 1:
			b[i] ^= 1 << rnd.IntN(8)
		case 2:
			b = append(b[:i], b[i+1:]...)
		case 3:
			b = append(b[:i], append([]byte{[]byte{0, 0x7f, 0x80, 0x81, 0x84, 0xff, 4, 0x30, 0x31}[rnd.IntN(9)]}, b[i:]...)...)
		case 4:
			b = b[:i]
		}
	}
	return b
}

// remake writes a message anew with one element of its tree changed, doubled or left out, and
// lengths of any form around it.
func remake(rnd *rand.Rand, b []byte) []byte {
	all, ok := split(b)
	if !ok || len(all) == 0 {
		return nil
	}
	pick := rnd.IntN(len(all))
	var out []byte
	for i, e := range all {
		body, tag := e.body, e.tag
		if i == pick {
			inner := []byte(nil)
			if tag&0x20 != 0 && rnd.IntN(8) != 0 {
				inner = remake(rnd, body)
			}
			switch {
			case inner != nil:
				body = inner
			case rnd.IntN(5) == 0:
				continue
			case rnd.IntN(4) == 0:
				for range 1 + rnd.IntN(18) {
					out = append(out, berTLV(tag, body)...)
				}
			case rnd.IntN(3) == 0:
				tag = []byte{2, 4, 10, 0x30, 0x31, 0x61, 0x64, 0x65, 0x73, 0x78, 0xa0}[rnd.IntN(11)]
			case rnd.IntN(2) == 0:
				body = append([]byte{byte(rnd.IntN(256))}, body...)
			default:
				body = body[:rnd.IntN(len(body)+1)]
			}
		}
		if rnd.IntN(4) == 0 {
			out = append(binary.BigEndian.AppendUint32(append(out, tag, 0x84), uint32(len(body))), body...)
		} else {
			out = append(out, berTLV(tag, body)...)
		}
	}
	return out
}
