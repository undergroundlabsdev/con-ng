// SPDX-License-Identifier: GPL-2.0-only

package settings

import (
	"strings"
	"testing"

	"con-ng/console/internal/ups"
)

// A restored UPS setting is checked as the service would read it; another unit's comes without
// the safe shutdown, and says so.
func TestUPSRestored(t *testing.T) {
	good := `{"entries":[{"server":"nas.example","port":3493,"name":"ups","link":"clear","cert":"","user":"","clear_password":false,"feeds":true}],"shutdown":true}`
	files := map[string][]byte{Manifest: []byte(formatLine + "\n" + unitLine + "aaaa\n"), ups.File: []byte(good)}
	p, err := Make(files, t.TempDir(), 16, "t", Choices{}, false)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ups.Parse(p.files[0].Data)
	if err != nil || p.files[0].Name != ups.File || c.Shutdown || len(c.Entries) != 1 || !strings.Contains(strings.Join(p.Notes, "\n"), "The UPS: the safe shutdown at a low battery is off") {
		t.Errorf("%+v %v %q", c, err, p.Notes)
	}
	if out, err := Prepare(map[string][]byte{ups.File: []byte(good)}, t.TempDir(), 16, "t"); err != nil || string(out[ups.File]) != good {
		t.Errorf("%q, %v", out[ups.File], err)
	}
	for bad, why := range map[string]string{`nope`: "the UPS's setting: ", `{"wait":5}`: "the wait before the shutdown is 30 to 600"} {
		if _, err := Prepare(map[string][]byte{ups.File: []byte(bad)}, t.TempDir(), 16, "t"); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
