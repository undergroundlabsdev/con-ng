// SPDX-License-Identifier: GPL-2.0-only

// Package assets serves a web UI's static files (its scripts, styles and drawings) so that a
// browser fetches each of them once per version of the software, and small:
//
//   - The pages name every file with the set's version, "/static/console.js?v=VERSION"
//     (Version: a hash of all the files' contents). A request with that version is answered
//     with "Cache-Control: public, max-age=31536000, immutable": the browser keeps the file
//     and does not ask again. A request without it, or with another version (a page from
//     before an upgrade), gets "no-cache": the browser asks each time, and an upgrade never
//     leaves an old script in use.
//   - Every answer carries a strong ETag made from the file's contents (embedded files have
//     no times, so there is no Last-Modified); If-None-Match with it is answered 304.
//   - A file with a gzip copy beside it (NAME.gz, made when the software is built: the unit
//     never compresses; see Stale and console/tools/gzassets) is sent as that copy to a
//     browser that accepts gzip, with Content-Encoding: gzip; every answer says
//     "Vary: Accept-Encoding". The copies themselves are not served under their own names.
//     A copy is checked once, when the files are read: one that does not hold its file is
//     not used. The copies are part of the version, so a new copy is a new URL.
//
// Only files are served: a folder, or a name not in the set, is 404.
package assets

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Immutable is the Cache-Control of a request with the set's version; Revalidate that of any
// other.
const (
	Immutable  = "public, max-age=31536000, immutable"
	Revalidate = "no-cache"
)

// Piece is how much of a file an answer holds in memory at once.
const Piece = 4 << 10

// Mount is a folder of files served under a URL prefix ("/static/", "/static/term/").
type Mount struct {
	Prefix string
	FS     fs.FS
}

// Set is the files of some mounts. Its zero value is not usable: make one with New.
type Set struct {
	mounts []Mount // longest prefix first
	once   sync.Once
	files  map[string]*file // by URL path
	ver    string
}

type file struct {
	fsys   fs.FS
	name   string // in fsys
	ctype  string
	size   int64
	etag   string // quoted
	gz     bool   // name+".gz" is its gzip copy
	gzSize int64
	gzETag string
}

// New makes the set of the mounts' files. The files are read (and hashed) once, at the
// first request or the first call of Version, and not kept: each answer reads its file again
// from its fs.FS.
func New(mounts ...Mount) *Set {
	m := append([]Mount(nil), mounts...)
	sort.SliceStable(m, func(i, j int) bool { return len(m[i].Prefix) > len(m[j].Prefix) })
	return &Set{mounts: m}
}

// Version is the set's version: the first 16 hex digits of a SHA-256 over every file's path
// and contents. It changes when any file changes.
func (s *Set) Version() string {
	s.once.Do(s.load)
	return s.ver
}

// URL is path (a URL path under one of the set's mounts) with the set's version.
func (s *Set) URL(p string) string {
	return p + "?v=" + s.Version()
}

func (s *Set) load() {
	s.files = map[string]*file{}
	var paths []string
	for _, m := range s.mounts {
		fs.WalkDir(m.FS, ".", func(name string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(name, ".gz") {
				return nil
			}
			urlPath := m.Prefix + name
			if _, taken := s.files[urlPath]; taken {
				return nil // a longer prefix's mount has it
			}
			if s.owner(urlPath) != m.Prefix {
				return nil // under a longer prefix: that mount's, not this one's
			}
			data, err := fs.ReadFile(m.FS, name)
			if err != nil {
				return nil
			}
			f := &file{fsys: m.FS, name: name, size: int64(len(data)), etag: tag(data, "")}
			f.ctype = mime.TypeByExtension(path.Ext(name))
			if f.ctype == "" {
				f.ctype = http.DetectContentType(data)
			}
			// The gzip copy only when it holds this very file (a stale copy is not sent:
			// the file goes as it is); its own ETag from its own bytes.
			if gz, err := fs.ReadFile(m.FS, name+".gz"); err == nil && gunzips(gz, data) {
				f.gz, f.gzSize, f.gzETag = true, int64(len(gz)), tag(gz, "-gz")
			}
			s.files[urlPath] = f
			paths = append(paths, urlPath)
			return nil
		})
	}
	sort.Strings(paths)
	h := sha256.New()
	for _, p := range paths {
		// the gzip copy is in the version too: a new copy of the same file is a new URL
		io.WriteString(h, p+"\x00"+s.files[p].etag+"\x00"+s.files[p].gzETag+"\x00")
	}
	s.ver = hex.EncodeToString(h.Sum(nil))[:16]
}

// owner is the prefix of the mount a URL path belongs to ("" for none).
func (s *Set) owner(urlPath string) string {
	for _, m := range s.mounts {
		if strings.HasPrefix(urlPath, m.Prefix) {
			return m.Prefix
		}
	}
	return ""
}

// gunzips says whether gz is a gzip stream of data.
func gunzips(gz, data []byte) bool {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return false
	}
	got, err := io.ReadAll(io.LimitReader(zr, int64(len(data))+1))
	return err == nil && bytes.Equal(got, data)
}

// tag is a strong ETag of the contents, the gzip copy's marked by its suffix.
func tag(data []byte, suffix string) string {
	sum := sha256.Sum256(data)
	return `"` + hex.EncodeToString(sum[:12]) + suffix + `"`
}

// ServeHTTP answers a GET or HEAD of one of the set's files (r.URL.Path the whole path).
func (s *Set) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.once.Do(s.load)
	f, ok := s.files[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	h := w.Header()
	if r.URL.RawQuery == "v="+s.ver {
		h.Set("Cache-Control", Immutable)
	} else {
		h.Set("Cache-Control", Revalidate)
	}
	h.Set("Vary", "Accept-Encoding")
	name, size, etag := f.name, f.size, f.etag
	if f.gz && AcceptsGzip(r.Header.Values("Accept-Encoding")) {
		name, size, etag = f.name+".gz", f.gzSize, f.gzETag
		h.Set("Content-Encoding", "gzip")
	}
	h.Set("ETag", etag)
	if noneMatch(r.Header.Values("If-None-Match"), etag) {
		h.Del("Content-Encoding")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Type", f.ctype)
	h.Set("Content-Length", strconv.FormatInt(size, 10))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	body, err := f.fsys.Open(name)
	if err != nil {
		for _, k := range []string{"Content-Length", "Content-Encoding", "ETag", "Vary"} {
			h.Del(k)
		}
		h.Set("Cache-Control", "no-store") // an error is never kept
		http.Error(w, "the file cannot be read", http.StatusInternalServerError)
		return
	}
	defer body.Close()
	w.WriteHeader(http.StatusOK)
	// In small pieces: each request that waits for its client holds one.
	io.CopyBuffer(w, body, make([]byte, Piece))
}

// noneMatch says whether If-None-Match (its values) names etag, or is "*" (RFC 9110 13.1.2:
// the weak comparison, a W/ prefix ignored).
func noneMatch(values []string, etag string) bool {
	for _, v := range values {
		for _, t := range strings.Split(v, ",") {
			t = strings.TrimSpace(t)
			if t == "*" || strings.TrimPrefix(t, "W/") == etag {
				return true
			}
		}
	}
	return false
}

// AcceptsGzip says whether Accept-Encoding (its values) lets the answer be gzip: gzip,
// x-gzip or * named with a q above 0, and gzip not refused by name (q=0).
func AcceptsGzip(values []string) bool {
	named, star := -1.0, -1.0
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			coding, params, _ := strings.Cut(part, ";")
			coding = strings.ToLower(strings.TrimSpace(coding))
			q := 1.0
			for _, p := range strings.Split(params, ";") {
				k, val, ok := strings.Cut(strings.TrimSpace(p), "=")
				if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
					if f, err := strconv.ParseFloat(strings.TrimSpace(val), 64); err == nil {
						q = f
					} else {
						q = 0
					}
				}
			}
			switch coding {
			case "gzip", "x-gzip":
				named = max(named, q)
			case "*":
				star = max(star, q)
			}
		}
	}
	if named >= 0 {
		return named > 0
	}
	return star > 0
}

// Stale lists the problems of fsys's gzip copies: a .js, .css or .svg file without its
// NAME.gz, or a NAME.gz that is not NAME's contents. Each package with files tests that this
// is empty; console/tools/gzassets makes the copies again.
func Stale(fsys fs.FS) []string {
	var bad []string
	fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			bad = append(bad, name+": "+err.Error())
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasSuffix(name, ".gz") {
			if _, err := fs.Stat(fsys, strings.TrimSuffix(name, ".gz")); err != nil {
				bad = append(bad, name+": a copy of nothing")
			}
			return nil
		}
		if !Compressed(name) {
			return nil
		}
		data, _ := fs.ReadFile(fsys, name)
		gz, err := fs.ReadFile(fsys, name+".gz")
		if err != nil {
			bad = append(bad, name+": no gzip copy")
			return nil
		}
		zr, err := gzip.NewReader(bytes.NewReader(gz))
		if err != nil {
			bad = append(bad, name+".gz: "+err.Error())
			return nil
		}
		got, err := io.ReadAll(zr)
		if err != nil || !bytes.Equal(got, data) {
			bad = append(bad, name+".gz: not the file's contents (run go generate)")
		}
		return nil
	})
	return bad
}

// Compressed says whether a file of this name has a gzip copy: the scripts, styles and
// drawings.
func Compressed(name string) bool {
	switch path.Ext(name) {
	case ".js", ".css", ".svg":
		return true
	}
	return false
}
