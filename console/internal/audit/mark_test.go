// SPDX-License-Identifier: GPL-2.0-only

package audit

import (
	"path/filepath"
	"testing"
)

// A marked line is written as any other; the marked tap gets its mark (its safe text
// cleaned as the text is), and an unmarked line an empty mark.
func TestRecordMarked(t *testing.T) {
	a := New(filepath.Join(t.TempDir(), "audit.log"), 1<<20)
	type line struct {
		who, from, what string
		m               Mark
	}
	var got []line
	a.TapMarked = func(who, from, what string, m Mark) { got = append(got, line{who, from, what, m}) }
	a.RecordMarked(AdminChange, "alice", "", "system NET-A defined: rtr, rtr.example, admin",
		Mark{System: 101, Safe: "system NET-A defined:\nrtr"})
	a.Record(AdminChange, "bob", "", "login")
	a.RecordMarked(AdminChange, "-", "", "key k1 made", UnitOnly)
	a.RecordOnly("carol", "", "not tapped")
	if len(got) != 3 {
		t.Fatalf("tapped %+v", got)
	}
	if got[0].what != "system NET-A defined: rtr, rtr.example, admin" ||
		got[0].m != (Mark{System: 101, Safe: "system NET-A defined: rtr"}) {
		t.Errorf("marked: %+v", got[0])
	}
	if got[1].m != (Mark{}) || got[1].what != "login" {
		t.Errorf("unmarked: %+v", got[1])
	}
	if !got[2].m.UnitOnly {
		t.Errorf("unit only: %+v", got[2])
	}
	text, _ := Tail(a.path, 10, "")
	for _, want := range []string{"rtr.example, admin", "key k1 made", "not tapped"} {
		if !contains(text, want) {
			t.Errorf("%q missing from the file: %q", want, text)
		}
	}
}

// The plain tap, which cannot carry a mark, never gets a marked line (its mark would be
// lost on the way): only the unmarked ones.
func TestPlainTapNeverGetsMarkedLines(t *testing.T) {
	a := New(filepath.Join(t.TempDir(), "audit.log"), 1<<20)
	var got []string
	a.Tap = func(who, from, what string) { got = append(got, what) }
	a.RecordMarked(AdminChange, "-", "", "system NET-B connected", About(102))
	a.RecordMarked(AdminChange, "-", "", "key k removed", UnitOnly)
	a.RecordMarked(AdminChange, "-", "", "user u changed: systems NET-A use", Mark{Plain: "user u changed"})
	a.Record(AdminChange, "-", "", "x")
	if len(got) != 1 || got[0] != "x" {
		t.Fatalf("%v", got)
	}
	if text, _ := Tail(a.path, 10, ""); !contains(text, "system NET-B connected") || !contains(text, "key k removed") {
		t.Errorf("the record lacks the marked lines: %q", text)
	}
}

func TestAbout(t *testing.T) {
	for n, want := range map[int]Mark{0: {}, 3: {}, 48: {}, 101: {System: 101}, 116: {System: 116}, 117: {}} {
		if got := About(n); got != want {
			t.Errorf("About(%d) = %+v", n, got)
		}
	}
	if got := AboutWith(105, "safe"); got != (Mark{System: 105, Safe: "safe"}) {
		t.Errorf("AboutWith: %+v", got)
	}
	if got := AboutWith(5, "safe"); got != (Mark{}) {
		t.Errorf("AboutWith a serial port: %+v", got)
	}
}
