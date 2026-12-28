// SPDX-License-Identifier: GPL-2.0-only

//go:build screen_rdp

package screen

import (
	"embed"
	"io/fs"
)

//go:embed packed/frame-rdp.html.gz packed/rdp.js.gz packed/rdp-worker.js.gz packed/con-ng-rdp.js.gz packed/con-ng-rdp.wasm.gz
var rdpFS embed.FS

func init() {
	sub, err := fs.Sub(rdpFS, "packed")
	if err != nil {
		panic(err) // the folder is embedded above
	}
	parts = append(parts, Part{RDP, sub})
}
