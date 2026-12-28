// SPDX-License-Identifier: GPL-2.0-only

// Package screen is the locked frame that draws a system's screen in the browser (VNC, RDP,
// iLO 4), and the files that run in it. What they draw comes from a device that may be hostile,
// so the frame has an origin of its own: no cookie, no key, no storage, no address of con-ng;
// one message port of the page around it is all it has.
// (docs/superpowers/specs/2026-12-25-screens-design.md, sections 2 and 8)
//
// The files are a set apart from the UI's others (internal/assets), as the viewers are large:
//
//   - only the gzip copy is in the program; that it holds the source is a test's work, not the
//     unit's (pack, TestFilesFresh);
//   - names, sizes and hashes are a table made with the copies (files_gen.go): nothing is read
//     before it is asked for, and then in small pieces;
//   - each address has the hash of its own file, so a new con-ng leaves the browser the viewer
//     it has, unless that very file is another one.
//
// Which kinds of screen are in the program is said by build tags: screen_vnc, screen_rdp,
// screen_ilo4 (SCREENS= of the Makefile). Without any there is no file at all.
package screen

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"con-ng/console/internal/assets"
)

//go:generate go run ../../../tools/screenfiles .

// Prefix is where a web UI serves the files.
const Prefix = "/static/screen/"

// Piece is how much of a file is in memory at once.
const Piece = 4 << 10

// The kinds of screen, by the systems' protocols.
const (
	VNC  = "vnc"
	RDP  = "rdp"
	ILO4 = "ilo4"
)

// RDPViewer is the RDP viewer's program: the page fetches it, as the frame cannot, and gives it
// to the frame.
const RDPViewer = "con-ng-rdp.wasm"

// Info is what is known of a file without reading it.
type Info struct {
	Hash   string // the first 32 hex digits of its SHA-256
	Type   string
	Size   int // as it is
	Packed int // its gzip copy
}

// FrameName is the frame's document for a kind of screen.
func FrameName(kind string) string { return "frame-" + kind + ".html" }

type entry struct {
	Info
	fsys fs.FS // has NAME.gz
}

// Set is the files of some kinds of screen.
type Set struct {
	// Pace, if set, is called before each piece of n bytes is sent and waits until it may be:
	// the files share the screens' rate. Its error ends the answer.
	Pace func(ctx context.Context, n int) error

	files map[string]entry
	kinds []string
}

// Part is the files that a build has for one kind ("" for all kinds together).
type Part struct {
	Kind string
	FS   fs.FS // NAME.gz of each
}

// New makes the set of the parts' files, which infos describes. No file is read.
func New(infos map[string]Info, parts ...Part) *Set {
	s := &Set{files: map[string]entry{}}
	for _, p := range parts {
		for name, i := range infos {
			if _, err := fs.Stat(p.FS, name+".gz"); err == nil {
				s.files[name] = entry{i, p.FS}
			}
		}
	}
	for _, kind := range []string{VNC, RDP, ILO4} {
		if _, ok := s.files[FrameName(kind)]; ok {
			s.kinds = append(s.kinds, kind)
		}
	}
	return s
}

// parts are what this program was built with (embed_*.go).
var parts []Part

// Files is the set of this program's own files.
var Files = sync.OnceValue(func() *Set { return New(infos, parts...) })

// Kinds are the kinds of screen that are there.
func (s *Set) Kinds() []string { return append([]string(nil), s.kinds...) }

// URL is a file's address, "" if it is not there.
func (s *Set) URL(name string) string {
	f, ok := s.files[name]
	if !ok {
		return ""
	}
	return Prefix + f.Hash + "/" + name
}

// Size is a file's size as it is sent, 0 if it is not there; Unpacked as the page gets it.
func (s *Set) Size(name string) int { return s.files[name].Packed }

func (s *Set) Unpacked(name string) int { return s.files[name].Size }

// ServeHTTP answers for the files. They are the same for everybody, with and without a login,
// and have nothing of the unit in them. It replaces the web UI's own protective headers by the
// frame's.
func (s *Set) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hash, name, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, Prefix), "/")
	f, ok := s.files[name]
	if !ok || hash != f.Hash || !strings.HasPrefix(r.URL.Path, Prefix) {
		http.NotFound(w, r)
		return
	}
	policy, ok := policy(r, name == FrameName(RDP))
	if !ok {
		http.Error(w, "the request's Host is not one", http.StatusBadRequest)
		return
	}
	h := w.Header()
	h.Set("Content-Security-Policy", policy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-DNS-Prefetch-Control", "off")
	// The frame has no origin of its own to be the same as. (No Access-Control-Allow-Origin: other
	// websites need not be able to read from the files that a con-ng is here, and which.)
	h.Set("Cross-Origin-Resource-Policy", "cross-origin")
	if strings.HasSuffix(name, ".html") {
		h.Del("X-Frame-Options") // frame-ancestors says who may
	}
	h.Set("Vary", "Accept-Encoding")
	if !assets.AcceptsGzip(r.Header.Values("Accept-Encoding")) {
		http.Error(w, "this file is there in gzip's form only", http.StatusNotAcceptable)
		return
	}
	h.Set("Cache-Control", assets.Immutable)
	etag := `"` + f.Hash + `"`
	h.Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Type", f.Type)
	h.Set("Content-Encoding", "gzip")
	h.Set("Content-Length", strconv.Itoa(f.Packed))
	if r.Method == http.MethodHead {
		return
	}
	s.send(w, r, f, name)
}

func (s *Set) send(w http.ResponseWriter, r *http.Request, f entry, name string) {
	in, err := f.fsys.Open(name + ".gz")
	if err != nil {
		panic(http.ErrAbortHandler) // it was there when the set was made
	}
	defer in.Close()
	buf := make([]byte, Piece)
	for {
		n, err := in.Read(buf)
		if n > 0 {
			if s.Pace != nil && s.Pace(r.Context(), n) != nil {
				panic(http.ErrAbortHandler) // not a whole file: the browser must see that
			}
			if _, err := w.Write(buf[:n]); err != nil {
				return
			}
		}
		if err == io.EOF {
			return
		}
		if err != nil {
			panic(http.ErrAbortHandler)
		}
	}
}

// policy is the frame's Content-Security-Policy; false for a Host that is not one. The host is
// named with the files' path, as nothing else of the unit is to run in the frame. A policy cannot
// name an IPv6 address, though: there it is 'self', all of the unit, which browsers take for the
// document's own address in a frame without an origin too (tried in Chrome and Firefox).
func policy(r *http.Request, wasm bool) (string, bool) {
	host := r.Host
	if host == "" || len(host) > 300 || strings.Trim(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_:[]") != "" {
		return "", false
	}
	scheme, run, worker := "https", "", ""
	if r.TLS == nil {
		scheme = "http"
	}
	if wasm {
		run = " 'wasm-unsafe-eval'"
		worker = "worker-src blob:; " // a frame without an origin has no other way to one (rdp.js)
	}
	from := scheme + "://" + host + Prefix
	if host[0] == '[' {
		from = "'self'"
	}
	return fmt.Sprintf("default-src 'none'; script-src %s%s; %sstyle-src 'unsafe-inline'; img-src data: blob:; "+
		"webrtc 'block'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox allow-scripts", from, run, worker), true
}
