// SPDX-License-Identifier: GPL-2.0-only

package settings

import (
	"strings"

	"con-ng/console/internal/unitid"
)

// UnitFile has the unit's id (package unitid).
const UnitFile = unitid.File

const unitLine = "unit " // the manifest's

// UnitID is the id kept in dir, "" if there is none that can be used.
func UnitID(dir string) string { return unitid.Of(dir) }

// MakeUnitID makes the unit's id if it has none.
func MakeUnitID(dir string) error { return unitid.Make(dir) }

// unitOf is the id in a backup's manifest: the first line that begins so has it, whole.
func unitOf(manifest []byte) string {
	for l := range strings.Lines(string(manifest)) {
		l, whole := strings.CutSuffix(l, "\n")
		if id, ok := strings.CutPrefix(l, unitLine); ok {
			if !whole {
				return ""
			}
			return unitid.Valid(id)
		}
	}
	return ""
}
