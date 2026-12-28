// SPDX-License-Identifier: GPL-2.0-only

package settings

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/mpolicy"
)

// Updates from mothership are a line of the manifest: a restore lowers them, never raises them.
func TestUpdatesSettingBackedUp(t *testing.T) {
	joined := func(dir string) {
		os.WriteFile(filepath.Join(dir, "mothership.json"), []byte("{}"), 0o600)
		os.WriteFile(filepath.Join(dir, "mothership-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("ca")}), 0o600)
	}
	for i, was := range mpolicy.UpdateValues {
		for k, is := range mpolicy.UpdateValues {
			from, unit := state(t), t.TempDir()
			joined(from)
			joined(unit)
			mpolicy.SaveUpdates(from, was)
			mpolicy.SaveUpdates(unit, is)
			var buf bytes.Buffer
			if err := Backup(from, "core-rack", time.Unix(1800000000, 0), &buf); err != nil {
				t.Fatal(err)
			}
			files, err := Read(bytes.NewReader(buf.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			p, err := Make(files, unit, 16, "t", Choices{}, false)
			if err != nil {
				t.Fatal(err)
			}
			n := slices.IndexFunc(p.files, func(f File) bool { return f.Name == mpolicy.UpdatesFile })
			if (n >= 0) != (i < k) || n >= 0 && !strings.Contains(string(p.files[n].Data), `:"`+was+`"`) {
				t.Errorf("%s over %s: %d", was, is, n)
			}
			if note := strings.Contains(strings.Join(p.Notes, "\n"), "in the backup, but it stays "+is); note != (i > k) {
				t.Errorf("%s over %s: %q", was, is, p.Notes)
			}
		}
	}
}
