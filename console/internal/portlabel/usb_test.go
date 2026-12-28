// SPDX-License-Identifier: GPL-2.0-only

package portlabel

import "testing"

func TestUSBLabels(t *testing.T) {
	for n, want := range map[int]string{200: "200", 201: "USB-1", 209: "USB-9", 216: "USB-16", 217: "217", 101: "NET-A", 3: "3"} {
		if got := Label(n); got != want {
			t.Errorf("Label(%d) = %q, want %q", n, got, want)
		}
	}
	for s, want := range map[string]int{"USB-1": 201, "usb-1": 201, "Usb-16": 216, "USB-10": 210, "201": 201, "216": 216, "NET-A": 101} {
		if got, ok := Parse(s); !ok || got != want {
			t.Errorf("Parse(%q) = %d, %v, want %d", s, got, ok, want)
		}
	}
	for _, s := range []string{"USB-0", "USB-17", "USB-01", "USB-", "USB1", "USB-1 ", " USB-1", "USB-1x", "USB--1", "USB-+1", "USB-A", "USB-100"} {
		if n, ok := Parse(s); ok {
			t.Errorf("Parse(%q) = %d", s, n)
		}
	}
	for _, c := range []struct {
		a, b int
		want string
	}{{3, 201, "port 3 and USB-1"}, {201, 101, "USB-1 and NET-A"}, {201, 202, "USB-1 and USB-2"}, {1, 2, "ports 1 and 2"}} {
		if got := Pair(c.a, c.b); got != c.want {
			t.Errorf("Pair(%d, %d) = %q, want %q", c.a, c.b, got, c.want)
		}
	}
	if Called(202) != "USB-2" || Called(5) != "port 5" {
		t.Error(Called(202), Called(5))
	}
	if IsUSB(200) || !IsUSB(201) || !IsUSB(216) || IsUSB(217) || IsSystem(201) {
		t.Error("IsUSB")
	}
}
