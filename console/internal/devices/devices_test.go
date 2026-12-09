// SPDX-License-Identifier: GPL-2.0-only

package devices

import (
	"strings"
	"testing"

	"con-ng/console/internal/alert"
)

// Every device type's texts can be watched for, all of them at once on one port, and
// none of them is one that every normal boot prints.
func TestCatalog(t *testing.T) {
	seen := map[string]bool{}
	for _, d := range Types {
		if d.Key == "" || d.Label == "" || seen[d.Key] {
			t.Fatalf("type %+v: needs a key of its own and a label", d)
		}
		seen[d.Key] = true
		all := append(append([]string{}, d.Default...), d.Optional...)
		if err := alert.Check(all); err != nil {
			t.Errorf("%s: %v", d.Key, err)
		}
		for _, x := range all {
			if strings.Contains(x, ",") {
				t.Errorf("%s: %q: the port form takes texts with commas between them", d.Key, x)
			}
			for _, normal := range []string{"%SYS-5-RESTART", "KDB:", "Hit any key to stop autoboot"} {
				if strings.EqualFold(x, normal) {
					t.Errorf("%s: %q is printed on every boot", d.Key, x)
				}
			}
		}
	}
	for _, k := range []string{"cisco-ios", "cisco-nxos", "juniper", "extreme", "alcatel", "dell", "arista", "aruba", "ruckus", "linux"} {
		if _, ok := Get(k); !ok {
			t.Errorf("no type %s", k)
		}
	}
	if d, _ := Get("cisco-ios"); !has(d.Default, "%SYS-2-MALLOCFAIL") || !has(d.Optional, "rommon ") {
		t.Errorf("cisco-ios: %+v", d)
	}
	if _, ok := Get("nonesuch"); ok {
		t.Error("an unknown type")
	}
	if !Valid("") || !Valid("juniper") || Valid("nonesuch") {
		t.Error("Valid")
	}
}

func has(l []string, x string) bool {
	for _, y := range l {
		if y == x {
			return true
		}
	}
	return false
}
