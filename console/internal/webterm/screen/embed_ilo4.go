// SPDX-License-Identifier: GPL-2.0-only

//go:build screen_ilo4

package screen

import (
	"embed"
	"io/fs"
)

//go:embed packed/dvc.js.gz packed/frame-ilo4.html.gz packed/ilo4.js.gz packed/input.js.gz
var ilo4FS embed.FS

func init() {
	sub, err := fs.Sub(ilo4FS, "packed")
	if err != nil {
		panic(err) // the folder is embedded above
	}
	parts = append(parts, Part{ILO4, sub})
}
