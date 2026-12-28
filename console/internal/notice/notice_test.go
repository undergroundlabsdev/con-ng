// SPDX-License-Identifier: GPL-2.0-only

package notice

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	got, err := Check("  Authorized use only.\r\nAll activity is recorded.   \r\n\r\n\n")
	if err != nil || got != "  Authorized use only.\nAll activity is recorded.\n" {
		t.Errorf("Check: %q, %v", got, err)
	}
	if got, err := Check(" \n\t\n"); err != nil || got != "" {
		t.Errorf("blank text: %q, %v (want none, no error)", got, err)
	}
	for what, text := range map[string]string{
		"an escape":      "Hello \x1b[2J world",
		"a backspace":    "a\bb",
		"a non-ASCII":    "café",
		"a NUL":          "a\x00b",
		"too long":       strings.Repeat("a", MaxLen+1),
		"too many lines": strings.Repeat("a\n", MaxLines+1),
	} {
		if _, err := Check(text); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
}

func TestReadWrite(t *testing.T) {
	d := t.TempDir()
	if got := Read(d); got != Default {
		t.Errorf("no file: %q, want the default", got)
	}
	if err := Ensure(d); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(d, File)); string(b) != Default {
		t.Errorf("Ensure wrote %q", b)
	}
	if err := Write(d, "Private.\r\n"); err != nil {
		t.Fatal(err)
	}
	if got := Read(d); got != "Private.\n" {
		t.Errorf("after Write: %q", got)
	}
	if err := Ensure(d); err != nil || Read(d) != "Private.\n" {
		t.Errorf("Ensure replaced a notice that was there: %q, %v", Read(d), err)
	}
	if err := Write(d, "bad \x1b"); err == nil || Read(d) != "Private.\n" {
		t.Errorf("a refused text was written: %q, %v", Read(d), err)
	}
	if err := Write(d, ""); err != nil || Read(d) != "" {
		t.Errorf("no notice: %q, %v", Read(d), err)
	}
	// A file someone put there by hand that does not pass: nothing of it is shown.
	os.WriteFile(filepath.Join(d, File), []byte("x\x1b[31m"), 0o600)
	if got := Read(d); got != "" {
		t.Errorf("a bad file: %q", got)
	}
	// Never through a link.
	os.Remove(filepath.Join(d, File))
	os.WriteFile(filepath.Join(d, "other"), []byte("secret\n"), 0o600)
	os.Symlink(filepath.Join(d, "other"), filepath.Join(d, File))
	if got := Read(d); got == "secret\n" {
		t.Error("read through a link")
	}
}

// The bound is on the text without the newline that is put at its end: what is kept passes
// again, at every length.
func TestLength(t *testing.T) {
	d := t.TempDir()
	for _, n := range []int{MaxLen - 1, MaxLen, MaxLen + 1} {
		for _, end := range []string{"", "\n", "\r\n"} {
			text := strings.Repeat("a", n)
			kept, err := Check(text + end)
			if n > MaxLen {
				if err == nil || err.Error() != "the notice is 2049 bytes, at most 2048" {
					t.Errorf("%d bytes and %q: %v", n, end, err)
				}
				continue
			}
			if err != nil || kept != text+"\n" {
				t.Errorf("%d bytes and %q: %d kept, %v", n, end, len(kept), err)
			}
			if again, err := Check(kept); err != nil || again != kept {
				t.Errorf("%d bytes and %q: the kept text does not pass: %v", n, end, err)
			}
			if err := Write(d, kept); err != nil || Read(d) != kept {
				t.Errorf("%d bytes and %q: %d bytes read, %v", n, end, len(Read(d)), err)
			}
		}
		// Counted in bytes, and refused at any length.
		text := strings.Repeat("a", n%2) + strings.Repeat("é", n/2)
		want := "plain letters"
		if n > MaxLen {
			want = "the notice is 2049 bytes"
		}
		if _, err := Check(text); len(text) != n || err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%d bytes with é: %v", len(text), err)
		}
	}
}
