// SPDX-License-Identifier: GPL-2.0-only

package audit

import (
	"path/filepath"
	"strings"
	"testing"
)

// A line about a USB console leaves the unit only by its safe text, for who sees the consoles
// (USB); a count one is in never does.
func TestUSBUnitOnly(t *testing.T) {
	if About(201) != (Mark{USB: 201, UnitOnly: true}) || About(216) != (Mark{USB: 216, UnitOnly: true}) ||
		AboutWith(201, "safe") != (Mark{USB: 201, UnitOnly: true, Safe: "safe"}) || About(217) != (Mark{}) {
		t.Errorf("%+v %+v %+v", About(201), AboutWith(201, "safe"), About(217))
	}
	for _, usb := range []bool{true, false} {
		a := New(filepath.Join(t.TempDir(), "audit.log"), Size)
		var out []string
		a.TapMarked = func(_, _, what string, m Mark) {
			if !m.UnitOnly {
				out = append(out, what)
			}
		}
		n := 3
		if usb {
			n = 201
		}
		for range changesEach + 3 {
			a.Change(false, n, "bob", "", "x", About(n))
		}
		a.Change(false, 4, "eve", "", "y", About(4))
		a.Close()
		all := strings.Join(out, "\n")
		if usb && (strings.Contains(all, "USB") || strings.Contains(all, "201") || strings.Contains(all, "kept one by one") || !strings.Contains(all, "y")) {
			t.Errorf("a mothership is told: %q", all)
		}
		if !usb && !strings.Contains(all, "3 by bob on port 3") {
			t.Errorf("the serial ports' count is gone: %q", all)
		}
	}
}
