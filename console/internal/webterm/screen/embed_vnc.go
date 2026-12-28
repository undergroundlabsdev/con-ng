// SPDX-License-Identifier: GPL-2.0-only

//go:build screen_vnc

package screen

import (
	"embed"
	"io/fs"
)

//go:embed packed/frame-vnc.html.gz packed/novnc.js.gz packed/vnc.js.gz
var vncFS embed.FS

func init() {
	sub, err := fs.Sub(vncFS, "packed")
	if err != nil {
		panic(err) // the folder is embedded above
	}
	parts = append(parts, Part{VNC, sub})
}
