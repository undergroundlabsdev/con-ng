// SPDX-License-Identifier: GPL-2.0-only

package telnet

import (
	"bytes"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"testing"
)

type step struct {
	line   int
	verb   string // "in" or "out"
	b      []byte
	want   []byte // data, or sent
	answer []byte
	end    bool
}

type vector struct {
	name  string
	steps []step
}

func unhex(t *testing.T, s string) (out []byte) {
	t.Helper()
	if s == "-" {
		return nil
	}
	for _, w := range strings.Fields(s) {
		w, times, many := strings.Cut(w, "x")
		n := 1
		b, err := hex.DecodeString(w)
		if err == nil && many {
			n, err = strconv.Atoi(times)
		}
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		out = append(out, bytes.Repeat(b, n)...)
	}
	return out
}

func vectors(t *testing.T) (all []vector) {
	t.Helper()
	text, err := os.ReadFile("../../../console-c/tests/fixtures/telnet/vectors.txt")
	if err != nil {
		t.Fatal(err)
	}
	for i, l := range strings.Split(string(text), "\n") {
		verb, rest, _ := strings.Cut(l, " ")
		if verb == "" || verb == "#" {
			continue
		}
		if verb == "case" {
			all = append(all, vector{name: rest})
			continue
		}
		v := &all[len(all)-1]
		if verb == "in" || verb == "out" {
			v.steps = append(v.steps, step{line: i + 1, verb: verb, b: unhex(t, rest)})
			continue
		}
		s := &v.steps[len(v.steps)-1]
		switch verb {
		case "data", "sent":
			s.want = unhex(t, rest)
		case "answer":
			s.answer = unhex(t, rest)
		case "end":
			s.end = true
		default:
			t.Fatalf("line %d: %q", i+1, l)
		}
	}
	if len(all) < 20 {
		t.Fatalf("%d vectors", len(all))
	}
	return all
}

// TestVectors: each as it is, and with what the device sends a byte at a time.
func TestVectors(t *testing.T) {
	for _, v := range vectors(t) {
		for _, bytewise := range []bool{false, true} {
			var c Client
			for _, s := range v.steps {
				if s.verb == "out" {
					if got := c.Out(nil, s.b); !bytes.Equal(got, s.want) {
						t.Errorf("%s, line %d: sent % x, want % x", v.name, s.line, got, s.want)
					}
					continue
				}
				var data, answer []byte
				var err error
				if bytewise {
					for i := range s.b {
						if data, answer, err = c.In(data, answer, s.b[i:i+1]); err != nil {
							break
						}
					}
				} else {
					data, answer, err = c.In(nil, nil, s.b)
				}
				if (err != nil) != s.end {
					t.Errorf("%s, line %d: %v", v.name, s.line, err)
				}
				if !bytes.Equal(data, s.want) || !bytes.Equal(answer, s.answer) {
					t.Errorf("%s, line %d (a byte at a time: %v): data % .40x answer % .60x, want % .40x and % .60x", v.name, s.line, bytewise, data, answer, s.want, s.answer)
				}
			}
		}
	}
}

// FuzzIn: whatever a device sends, however it is cut, gives no more than it may.
func FuzzIn(f *testing.F) {
	f.Add([]byte("login: \xff\xfb\x01\xff\xfd\x18\xff\xfa\x18\x01\xff\xf0"), 3)
	f.Add(bytes.Repeat([]byte{iac, do, 39}, 300), 1)
	f.Fuzz(func(t *testing.T, b []byte, cut int) {
		var whole, parts Client
		data, answer, err := whole.In(nil, nil, b)
		if len(data) > len(b) {
			t.Fatalf("%d bytes of data from %d", len(data), len(b))
		}
		if len(answer) > MaxAnswers*12 || len(whole.sub) > maxSub {
			t.Fatalf("%d bytes of answers, %d kept", len(answer), len(whole.sub))
		}
		if bytes.Contains(answer, []byte{iac, will, 39}) || bytes.Contains(answer, []byte{iac, sb, 39}) {
			t.Fatal("NEW-ENVIRON")
		}
		if cut <= 0 || cut > len(b) {
			return
		}
		d, a, e := parts.In(nil, nil, b[:cut])
		if e == nil {
			d, a, e = parts.In(d, a, b[cut:])
		}
		if !bytes.Equal(d, data) || !bytes.Equal(a, answer) || e != err {
			t.Fatalf("cut at %d: another result", cut)
		}
		// What people type comes back as it was from a device that sends it back.
		var dev Client
		if got, _, _ := dev.In(nil, nil, whole.Out(nil, b)); !whole.us[binary] && !bytes.Equal(got, b) && !bytes.Contains(b, []byte{'\r', 0}) {
			t.Fatalf("typed % x, there % x", b, got)
		}
	})
}
