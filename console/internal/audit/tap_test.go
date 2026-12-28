// SPDX-License-Identifier: GPL-2.0-only

package audit

import (
	"path/filepath"
	"testing"
)

func TestAuditTap(t *testing.T) {
	a := New(filepath.Join(t.TempDir(), "audit.log"), 1<<20)
	type line struct{ who, from, what string }
	var got []line
	a.Tap = func(who, from, what string) { got = append(got, line{who, from, what}) }
	a.Record(AdminChange, "-", "", "the service\nstarted")
	a.Record(AdminChange, "alice", "10.0.0.1", "login")
	a.RecordOnly("bob", "", "acknowledged 2 alerts on port 3")
	want := []line{{"", "", "the service started"}, {"alice", "10.0.0.1", "login"}}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("tap got %+v, want %+v", got, want)
	}
	text, _ := Tail(a.path, 10, "")
	if want := "acknowledged 2 alerts on port 3"; !contains(text, want) {
		t.Errorf("RecordOnly line missing from the file: %q", text)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
