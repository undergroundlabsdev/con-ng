// SPDX-License-Identifier: GPL-2.0-only

// Package webterm is the browser terminal that both web UIs serve: the unit's (internal/web)
// and mothership's (internal/mship/web). It holds the page's script (terminal.js, with the
// find/download/View tools in termtools.js and the Keys menu in keys.js), the logic they
// share (logic.js), the terminal's style (term.css) and the vendored xterm.js files with
// their licence and hashes. The files are the same bytes for both; what differs between
// the hosts (the WebSocket's URL, the port's name, watch-only, which buttons the page has)
// is given by data attributes on the page's #terminal element, never by the files.
package webterm

import (
	"embed"
	"io/fs"
	"net/http"
)

// Prefix is where a web UI serves the files: a page names /static/term/terminal.js, and so on.
const Prefix = "/static/term/"

//go:embed term
var termFS embed.FS

// Files returns the files, with their names relative to Prefix ("terminal.js",
// "vendor/xterm.js").
func Files() fs.FS {
	sub, err := fs.Sub(termFS, "term")
	if err != nil {
		panic(err) // the directory is embedded above
	}
	return sub
}

// Handler serves Files under Prefix. A web UI mounts it with
// mux.Handle("GET "+webterm.Prefix, webterm.Handler()) and adds its own security and cache
// headers around it, as it does for its other static files.
func Handler() http.Handler {
	return http.StripPrefix(Prefix, http.FileServerFS(Files()))
}
