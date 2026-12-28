// SPDX-License-Identifier: GPL-2.0-only

package portset

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"con-ng/console/internal/hub"
)

func hubs(n int) []*hub.Hub {
	out := make([]*hub.Hub, n)
	for i := range out {
		out[i] = hub.New(fmt.Sprintf("port-%02d", i+1), nil)
	}
	return out
}

func TestSetLookup(t *testing.T) {
	serial := hubs(4)
	s := New(serial)
	sys101, sys105 := hub.New("system-101", nil), hub.New("system-105", nil)
	if err := s.Add(101, sys101); err != nil {
		t.Fatalf("Add(101): %v", err)
	}
	if err := s.Add(105, sys105); err != nil {
		t.Fatalf("Add(105): %v", err)
	}
	if s.Serial() != 4 {
		t.Errorf("Serial() = %d, want 4", s.Serial())
	}
	for n := 1; n <= 4; n++ {
		h, ok := s.Get(n)
		if !ok || h != serial[n-1] {
			t.Errorf("Get(%d) = %v, %v; want the serial hub", n, h, ok)
		}
		if s.IsSystem(n) {
			t.Errorf("IsSystem(%d) = true", n)
		}
	}
	if h, ok := s.Get(101); !ok || h != sys101 {
		t.Errorf("Get(101) = %v, %v", h, ok)
	}
	if h, ok := s.Get(105); !ok || h != sys105 {
		t.Errorf("Get(105) = %v, %v", h, ok)
	}
	for _, n := range []int{0, -1, 5, 48, 49, 100, 102, 116, 117} {
		if h, ok := s.Get(n); ok || h != nil {
			t.Errorf("Get(%d) = %v, %v; want absent", n, h, ok)
		}
	}
	for n, want := range map[int]bool{101: true, 102: true, 116: true, 100: false, 117: false, 0: false, 49: false} {
		if s.IsSystem(n) != want {
			t.Errorf("IsSystem(%d) = %v, want %v", n, !want, want)
		}
	}
	if got, want := s.Numbers(), []int{1, 2, 3, 4, 101, 105}; !slices.Equal(got, want) {
		t.Errorf("Numbers() = %v, want %v", got, want)
	}
}

func TestSetAddRefuses(t *testing.T) {
	s := New(hubs(2))
	h := hub.New("x", nil)
	for _, n := range []int{0, 1, 2, 3, 48, 100, 117} {
		if err := s.Add(n, h); err == nil {
			t.Errorf("Add(%d) accepted", n)
		}
	}
	if err := s.Add(116, h); err != nil {
		t.Fatalf("Add(116): %v", err)
	}
	if err := s.Add(116, hub.New("y", nil)); err == nil {
		t.Error("Add(116) twice accepted")
	}
	if err := s.Add(103, nil); err == nil {
		t.Error("Add of a nil hub accepted")
	}
	if got := s.Numbers(); !slices.Equal(got, []int{1, 2, 116}) {
		t.Errorf("Numbers() = %v", got)
	}
}

func TestSetEmpty(t *testing.T) {
	s := New(nil)
	if s.Serial() != 0 || len(s.Numbers()) != 0 {
		t.Errorf("empty set: Serial %d, Numbers %v", s.Serial(), s.Numbers())
	}
	if _, ok := s.Get(1); ok {
		t.Error("Get(1) on an empty set")
	}
}

// Remove takes a system's hub out of the set and gives it back; serial ports and numbers
// not there are refused.
func TestSetRemove(t *testing.T) {
	s := New(hubs(2))
	h := hub.New("system-101", nil)
	if err := s.Add(101, h); err != nil {
		t.Fatal(err)
	}
	got, ok := s.Remove(101)
	if !ok || got != h {
		t.Fatalf("Remove(101) = %v, %v", got, ok)
	}
	if _, ok := s.Get(101); ok {
		t.Error("101 still there")
	}
	if got := s.Numbers(); !slices.Equal(got, []int{1, 2}) {
		t.Errorf("Numbers() = %v", got)
	}
	for _, n := range []int{1, 2, 101, 102, 0, 117} {
		if h, ok := s.Remove(n); ok || h != nil {
			t.Errorf("Remove(%d) = %v, %v", n, h, ok)
		}
	}
	if _, ok := s.Get(1); !ok {
		t.Error("serial port 1 gone")
	}
	// The number can be given again.
	if err := s.Add(101, hub.New("system-101", nil)); err != nil {
		t.Errorf("Add(101) after Remove: %v", err)
	}
}

func TestLabel(t *testing.T) {
	for _, c := range []struct {
		n    int
		want string
	}{
		{1, "1"}, {3, "3"}, {48, "48"}, {0, "0"}, {-1, "-1"}, {49, "49"}, {100, "100"},
		{101, "NET-A"}, {102, "NET-B"}, {110, "NET-J"}, {115, "NET-O"}, {116, "NET-P"},
		{117, "117"}, {1000, "1000"},
	} {
		if got := Label(c.n); got != c.want {
			t.Errorf("Label(%d) = %q, want %q", c.n, got, c.want)
		}
	}
}

func TestParseLabel(t *testing.T) {
	for _, c := range []struct {
		s  string
		n  int
		ok bool
	}{
		{"NET-A", 101, true}, {"net-a", 101, true}, {"Net-B", 102, true}, {"nEt-p", 116, true}, {"NET-P", 116, true},
		{"101", 101, true}, {"116", 116, true}, {"3", 3, true}, {"1", 1, true}, {"48", 48, true}, {"200", 200, true},
		{"NET-Q", 0, false}, {"NET-", 0, false}, {"NET-AA", 0, false}, {"NET-1", 0, false}, {"NETA", 0, false},
		{"NET A", 0, false}, {" NET-A", 0, false}, {"NET-A ", 0, false}, {"A", 0, false}, {"", 0, false},
		{"-1", 0, false}, {"+3", 0, false}, {"0x10", 0, false}, {" 3", 0, false}, {"3.0", 0, false},
		{"NET-À", 0, false}, {"99999999999999999999", 0, false}, {"0101", 0, false}, {"03", 0, false}, {"0", 0, true},
	} {
		n, ok := ParseLabel(c.s)
		if n != c.n || ok != c.ok {
			t.Errorf("ParseLabel(%q) = %d, %v; want %d, %v", c.s, n, ok, c.n, c.ok)
		}
	}
}

func TestLabelRoundTrip(t *testing.T) {
	for n := 1; n <= 48; n++ {
		if got, ok := ParseLabel(Label(n)); !ok || got != n {
			t.Errorf("ParseLabel(Label(%d)) = %d, %v", n, got, ok)
		}
	}
	for n := FirstSystem; n <= LastSystem; n++ {
		if got, ok := ParseLabel(Label(n)); !ok || got != n {
			t.Errorf("ParseLabel(Label(%d) = %q) = %d, %v", n, Label(n), got, ok)
		}
		if got, ok := ParseLabel(strings.ToLower(Label(n))); !ok || got != n {
			t.Errorf("ParseLabel(lower %q) = %d, %v", Label(n), got, ok)
		}
	}
}

func TestCalled(t *testing.T) {
	for _, c := range []struct {
		n    int
		want string
	}{{1, "port 1"}, {3, "port 3"}, {48, "port 48"}, {100, "port 100"}, {101, "NET-A"}, {116, "NET-P"}, {117, "port 117"}} {
		if got := Called(c.n); got != c.want {
			t.Errorf("Called(%d) = %q, want %q", c.n, got, c.want)
		}
	}
}

func TestPair(t *testing.T) {
	for _, c := range []struct {
		a, b int
		want string
	}{{1, 2, "ports 1 and 2"}, {2, 105, "port 2 and NET-E"}, {101, 4, "NET-A and port 4"}, {101, 116, "NET-A and NET-P"}} {
		if got := Pair(c.a, c.b); got != c.want {
			t.Errorf("Pair(%d, %d) = %q, want %q", c.a, c.b, got, c.want)
		}
	}
}
