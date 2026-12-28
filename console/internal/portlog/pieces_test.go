// SPDX-License-Identifier: GPL-2.0-only

package portlog

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The pieces of a day are together its last bytes, from a whole line, whatever the limit.
func TestPieces(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	for i := range 3000 {
		fmt.Fprintf(&b, "10:00:00 line %d %s\n", i, strings.Repeat("x", i%90))
	}
	text := b.String()
	put(t, dir, 1, "2026-12-01", text)
	for _, most := range []int{1, 100, Piece - 1, Piece, Piece + 1, 5*Piece + 7, len(text) - 1, len(text), 1 << 20} {
		want := text
		if most < len(text) {
			want = text[len(text)-most:]
			if i := strings.IndexByte(want, '\n'); i >= 0 {
				want = want[i+1:]
			}
		}
		if got, err := Read(dir, 1, "2026-12-01", "", most); err != nil || got != want {
			t.Errorf("most %d: %d bytes, want %d (%v)", most, len(got), len(want), err)
		}
	}
	r, err := Open(dir, 1, "2026-12-01", "", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := r.Next(nil); err != nil || p != text[:Piece] {
		t.Errorf("the first piece: %d bytes, %v", len(p), err)
	}
}

// A file that is replaced or gone between two pieces is not carried on with.
func TestPiecesReplaced(t *testing.T) {
	for _, gone := range []bool{false, true} {
		dir := t.TempDir()
		put(t, dir, 1, "2026-12-01", strings.Repeat("a line\n", 10000))
		r, err := Open(dir, 1, "2026-12-01", "", 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Next(nil); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(portDir(dir, 1), "2026-12-01.log")
		os.Rename(p, p+".old") // keeps its inode from being used again
		if !gone {
			put(t, dir, 1, "2026-12-01", strings.Repeat("another\n", 10000))
		}
		if got, err := r.Next(nil); err == nil || err == io.EOF {
			t.Errorf("gone %v: %d bytes, %v", gone, len(got), err)
		}
	}
}
