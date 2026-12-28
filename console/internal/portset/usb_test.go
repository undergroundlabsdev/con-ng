// SPDX-License-Identifier: GPL-2.0-only

package portset

import (
	"slices"
	"testing"

	"con-ng/console/internal/hub"
)

// The USB consoles stand between the serial ports and the systems, whatever their numbers.
func TestUSBOrder(t *testing.T) {
	s := New(hubs(2))
	for _, n := range []int{101, 210, 201, 116} {
		if err := s.Add(n, hub.New("x", nil)); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := s.Numbers(), []int{1, 2, 201, 210, 101, 116}; !slices.Equal(got, want) {
		t.Errorf("Numbers() = %v, want %v", got, want)
	}
	if !s.IsUSB(201) || s.IsUSB(101) || s.IsSystem(201) {
		t.Error("IsUSB")
	}
	if err := s.Add(201, hub.New("x", nil)); err == nil || err.Error() != "USB-1 is there already" {
		t.Error(err)
	}
	if err := s.Add(217, hub.New("x", nil)); err == nil {
		t.Error("217 taken")
	}
	if _, ok := s.Remove(201); !ok {
		t.Error("not removed")
	}
	if _, ok := s.Get(201); ok {
		t.Error("still there")
	}
}
