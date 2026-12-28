// SPDX-License-Identifier: GPL-2.0-only

//go:build screen_vnc || screen_rdp || screen_ilo4

package screen

import (
	"embed"
	"io/fs"
)

//go:embed packed/port.js.gz
var allFS embed.FS

func init() {
	sub, err := fs.Sub(allFS, "packed")
	if err != nil {
		panic(err) // the folder is embedded above
	}
	parts = append(parts, Part{"", sub})
}
