// SPDX-License-Identifier: GPL-2.0-only

package audit

import (
	"path/filepath"
	"testing"
)

// A line that names USB consoles without being about one is written whole and leaves the
// unit without them.
func TestOutside(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	a := New(path, 1<<20)
	var got []string
	a.TapMarked = func(_, _, what string, m Mark) { got = append(got, what+"|"+m.Plain+"|"+m.Outside) }
	a.RecordMarked(AdminChange, "root1", "", "user mo: NET-A use, USB-1 use", Mark{Plain: "user mo", Outside: "user mo:\nNET-A use"})
	if len(got) != 1 || got[0] != "user mo: NET-A use|user mo|" {
		t.Errorf("tapped %q", got)
	}
	if text, _ := Tail(path, 10, ""); !contains(text, "USB-1 use") {
		t.Errorf("the record: %q", text)
	}
}
