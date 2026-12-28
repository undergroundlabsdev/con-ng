// SPDX-License-Identifier: GPL-2.0-only

package screen_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"con-ng/console/internal/webterm/screen"
	"con-ng/console/internal/webterm/screen/pack"
)

func unpacked(t *testing.T, gz []byte) []byte {
	t.Helper()
	z, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestFilesFresh: the copies in packed/ hold what src/ gives, and the table says so (else: go
// generate ./internal/webterm/screen).
func TestFilesFresh(t *testing.T) {
	want, err := pack.Build(os.DirFS("src"), pack.Kinds)
	if err != nil {
		t.Fatal(err)
	}
	table := screen.Infos()
	if len(table) != len(want) {
		t.Errorf("the table has %v, want %v", slices.Sorted(maps.Keys(table)), slices.Sorted(maps.Keys(want)))
	}
	there, _ := fs.Glob(os.DirFS("packed"), "*")
	if len(there) != len(want) {
		t.Errorf("packed/ has %q", there)
	}
	for name, f := range want {
		gz, err := os.ReadFile("packed/" + name + ".gz")
		if err != nil {
			t.Error(err)
			continue
		}
		if !bytes.Equal(unpacked(t, gz), f.Source) {
			t.Errorf("%s: its copy is another file", name)
		}
		got := table[name]
		if got.Hash != f.Hash || got.Type != f.Type || got.Size != len(f.Source) || got.Packed != len(gz) {
			t.Errorf("%s: the table says %+v", name, got)
		}
	}
}

// TestBuilt: this program has the files of the kinds it was built with, and no others.
func TestBuilt(t *testing.T) {
	s := screen.Files()
	if got := s.Kinds(); !slices.Equal(got, builtWith) {
		t.Errorf("kinds %q, built with %q", got, builtWith)
	}
	if got := s.URL("port.js") != ""; got != (len(builtWith) > 0) {
		t.Errorf("port.js is there: %v", got)
	}
	for _, k := range []string{screen.VNC, screen.RDP, screen.ILO4} {
		url := s.URL(screen.FrameName(k))
		if (url != "") != slices.Contains(builtWith, k) {
			t.Errorf("%s: %q", k, url)
		}
		if url != "" {
			if resp := get(s, url, nil); resp.Code != 200 {
				t.Errorf("%s: %d", url, resp.Code)
			}
		}
	}
}

// counted is a file system that counts what is read of it, and the largest piece.
type counted struct {
	fstest.MapFS
	read    map[string]int
	largest int
}

type countedFile struct {
	fs.File
	name string
	c    *counted
}

func (c *counted) Open(name string) (fs.File, error) {
	f, err := c.MapFS.Open(name)
	return countedFile{f, name, c}, err
}

func (f countedFile) Read(b []byte) (int, error) {
	n, err := f.File.Read(b)
	f.c.read[f.name] += n
	f.c.largest = max(f.c.largest, len(b))
	return n, err
}

func (c *counted) ReadFile(name string) ([]byte, error) {
	c.read[name] += 1 << 30 // whole: never
	return c.MapFS.ReadFile(name)
}

// setOf builds a set of src, a frame.html given if it has none.
func setOf(t *testing.T, src fstest.MapFS, kinds ...pack.Kind) (*screen.Set, *counted, map[string]pack.File) {
	t.Helper()
	if src["frame.html"] == nil {
		src["frame.html"] = &fstest.MapFile{Data: []byte("<!doctype html>\n<!--SCRIPTS-->\n")}
	}
	files, err := pack.Build(src, kinds)
	if err != nil {
		t.Fatal(err)
	}
	infos := map[string]screen.Info{}
	c := &counted{MapFS: fstest.MapFS{}, read: map[string]int{}}
	for name, f := range files {
		infos[name] = f.Info
		c.MapFS[name+".gz"] = &fstest.MapFile{Data: f.Packed}
	}
	return screen.New(infos, screen.Part{FS: c}), c, files
}

func text(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }

func get(h http.Handler, url string, change func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", url, nil)
	r.Host, r.TLS = "unit.example:443", &tls.ConnectionState{}
	r.Header.Set("Accept-Encoding", "gzip, br")
	if change != nil {
		change(r)
	}
	w := httptest.NewRecorder()
	w.Header().Set("X-Frame-Options", "DENY") // as the web UI may have set them for all its answers
	w.Header().Set("Content-Security-Policy", "default-src 'self'")
	h.ServeHTTP(w, r)
	return w
}

// TestServed: a file as it was, its headers exactly; nothing is read before it is asked for,
// and then in small pieces.
func TestServed(t *testing.T) {
	big := make([]byte, 200000)
	for i := range big {
		big[i] = byte(i * i >> 7)
	}
	s, c, files := setOf(t, fstest.MapFS{"port.js": text("port"), "draw.js": &fstest.MapFile{Data: big}, "x/viewer.wasm": text("\x00asm")},
		pack.Kind{Name: screen.VNC, Scripts: []string{"port.js", "draw.js"}}, pack.Kind{Name: screen.RDP, Scripts: []string{"port.js"}, Worker: []string{"draw.js"}, Others: []string{"x/viewer.wasm"}})
	if doc := string(files["frame-rdp.html"].Source); !strings.Contains(doc, `<template id="worker" data-files="../`+files["draw.js"].Hash+`/draw.js"></template>`) || strings.Contains(doc, "wasm") {
		t.Errorf("the document with a Worker:\n%s", doc)
	}
	if got := s.Kinds(); !slices.Equal(got, []string{"vnc", "rdp"}) {
		t.Errorf("kinds %q", got)
	}
	s.URL("draw.js")
	if len(c.read) != 0 {
		t.Errorf("read before anything was asked for: %v", c.read)
	}
	const common = "default-src 'none'; script-src https://unit.example:443/static/screen/%; style-src 'unsafe-inline'; img-src data: blob:; " +
		"webrtc 'block'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox allow-scripts"
	for name, f := range files {
		w := get(s, s.URL(name), nil)
		if w.Code != 200 || !bytes.Equal(unpacked(t, w.Body.Bytes()), f.Source) {
			t.Errorf("%s: %d", name, w.Code)
		}
		run := ""
		if name == "frame-rdp.html" {
			run = " 'wasm-unsafe-eval'; worker-src blob:"
		}
		want := http.Header{
			"Content-Security-Policy":      {strings.Replace(common, "%", run, 1)},
			"X-Content-Type-Options":       {"nosniff"},
			"Referrer-Policy":              {"no-referrer"},
			"X-Dns-Prefetch-Control":       {"off"},
			"Cross-Origin-Resource-Policy": {"cross-origin"},
			"Vary":                         {"Accept-Encoding"},
			"Cache-Control":                {"public, max-age=31536000, immutable"},
			"Etag":                         {`"` + f.Hash + `"`},
			"Content-Type":                 {f.Type},
			"Content-Encoding":             {"gzip"},
			"Content-Length":               {itoa(len(f.Packed))},
			"X-Frame-Options":              {"DENY"},
		}
		if strings.HasSuffix(name, ".html") {
			delete(want, "X-Frame-Options")
		}
		if !maps.EqualFunc(w.Header(), want, slices.Equal) {
			t.Errorf("%s: headers\n%v\nwant\n%v", name, w.Header(), want)
		}
	}
	if c.largest > 4096 || c.read["draw.js.gz"] != len(files["draw.js"].Packed) {
		t.Errorf("read %d bytes in pieces of up to %d", c.read["draw.js.gz"], c.largest)
	}
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + itoa(n%10)
}

// TestAddresses: a file's address changes with that file alone (and the document that names it).
func TestAddresses(t *testing.T) {
	k := pack.Kind{Name: screen.VNC, Scripts: []string{"port.js", "draw.js"}, Others: []string{"viewer.wasm"}}
	a, _, _ := setOf(t, fstest.MapFS{"port.js": text("1"), "draw.js": text("2"), "viewer.wasm": text("3")}, k)
	b, _, files := setOf(t, fstest.MapFS{"port.js": text("1b"), "draw.js": text("2"), "viewer.wasm": text("3")}, k)
	for name, same := range map[string]bool{"port.js": false, "draw.js": true, "viewer.wasm": true, "frame-vnc.html": false} {
		if (a.URL(name) == b.URL(name)) != same || a.URL(name) == "" {
			t.Errorf("%s: %s, then %s", name, a.URL(name), b.URL(name))
		}
	}
	doc := string(files["frame-vnc.html"].Source)
	i, j := strings.Index(doc, "../"+files["port.js"].Hash+"/port.js"), strings.Index(doc, "../"+files["draw.js"].Hash+"/draw.js")
	if i < 0 || j < i || strings.Contains(doc, "wasm") {
		t.Errorf("the document:\n%s", doc)
	}
	if a.URL("nothing.js") != "" {
		t.Error("an address for a file that is not there")
	}
}

// TestRefused: what is not one of the addresses, a Host that is not one, a browser without gzip.
func TestRefused(t *testing.T) {
	s, c, _ := setOf(t, fstest.MapFS{"port.js": text("1")}, pack.Kind{Name: screen.VNC, Scripts: []string{"port.js"}})
	url := s.URL("port.js")
	for _, p := range []string{"/static/screen/", "/static/screen/port.js", "/static/screen/0123/port.js", url + ".gz", url + "/", s.URL("frame-vnc.html") + "x",
		strings.Replace(url, "port.js", "frame-vnc.html", 1)} {
		if w := get(s, p, nil); w.Code != 404 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	for _, host := range []string{"", "a b", "a;script-src *", "a'", "a/b", "a\"", "ä", "a,b", strings.Repeat("a", 301)} {
		if w := get(s, url, func(r *http.Request) { r.Host = host }); w.Code != 400 {
			t.Errorf("Host %q: %d", host, w.Code)
		}
	}
	for host, from := range map[string]string{"10.0.0.1": "", "con-ng": "", "a_b.example": "", "unit.example:8443": "",
		// a policy cannot name an IPv6 address
		"[2001:db8::1]:8443": "'self'", "[::1]": "'self'", "[fe80::1]:443": "'self'"} {
		if from == "" {
			from = "https://" + host + "/static/screen/"
		}
		if w := get(s, url, func(r *http.Request) { r.Host = host }); w.Code != 200 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "; script-src "+from+"; ") {
			t.Errorf("Host %q: %d %s", host, w.Code, w.Header().Get("Content-Security-Policy"))
		}
	}
	for _, enc := range []string{"", "br", "gzip;q=0"} {
		w := get(s, url, func(r *http.Request) { r.Header.Set("Accept-Encoding", enc) })
		if w.Code != 406 || !strings.Contains(w.Body.String(), "gzip") || w.Header().Get("Cache-Control") != "" {
			t.Errorf("Accept-Encoding %q: %d %v", enc, w.Code, w.Header())
		}
	}
	tag := get(s, url, nil).Header().Get("ETag")
	n := c.read["port.js.gz"]
	w := get(s, url, func(r *http.Request) { r.Header.Set("If-None-Match", tag) })
	if w.Code != 304 || w.Body.Len() != 0 || c.read["port.js.gz"] != n {
		t.Errorf("the same again: %d, %d bytes read", w.Code, c.read["port.js.gz"]-n)
	}
}

// TestPace: the files wait for the screens' rate, piece by piece; ended by it, the answer is
// broken off, not taken for a whole file.
func TestPace(t *testing.T) {
	big := make([]byte, 20000)
	for i := range big {
		big[i] = byte(i * i >> 7)
	}
	s, _, files := setOf(t, fstest.MapFS{"draw.js": &fstest.MapFile{Data: big}}, pack.Kind{Name: screen.VNC, Scripts: []string{"draw.js"}})
	sum := 0
	s.Pace = func(_ context.Context, n int) error {
		if n > 4096 {
			t.Errorf("a piece of %d", n)
		}
		sum += n
		return nil
	}
	get(s, s.URL("draw.js"), nil)
	if sum != len(files["draw.js"].Packed) {
		t.Errorf("counted %d of %d", sum, len(files["draw.js"].Packed))
	}
	s.Pace = func(context.Context, int) error { return errors.New("gone") }
	defer func() {
		if recover() != http.ErrAbortHandler {
			t.Error("the answer ended as if it were whole")
		}
	}()
	get(s, s.URL("draw.js"), nil)
}

// TestPack: what cannot be made into a frame.
func TestPack(t *testing.T) {
	doc := text("<!--SCRIPTS-->")
	for what, c := range map[string]struct {
		src fstest.MapFS
		k   pack.Kind
	}{
		"a script that is not there": {fstest.MapFS{"frame.html": doc}, pack.Kind{Name: "vnc", Scripts: []string{"a.js"}}},
		"no place for the scripts":   {fstest.MapFS{"frame.html": text("x"), "a.js": text("1")}, pack.Kind{Name: "vnc", Scripts: []string{"a.js"}}},
		"no document":                {fstest.MapFS{"a.js": text("1")}, pack.Kind{Name: "vnc", Scripts: []string{"a.js"}}},
		"two of one name":            {fstest.MapFS{"frame.html": doc, "a.js": text("1"), "b/a.js": text("2")}, pack.Kind{Name: "vnc", Scripts: []string{"a.js", "b/a.js"}}},
		"a file of no known type":    {fstest.MapFS{"frame.html": doc, "a.exe": text("1")}, pack.Kind{Name: "vnc", Others: []string{"a.exe"}}},
	} {
		if _, err := pack.Build(c.src, []pack.Kind{c.k}); err == nil {
			t.Errorf("%s: made", what)
		}
	}
}

// TestThirdParty: the viewers' files are the ones named in SHA256SUMS, with their licences.
func TestThirdParty(t *testing.T) {
	const dir = "src/vendor/"
	for dir, named := range map[string][]string{dir: {"README.md", "SHA256SUMS", "ironrdp"}, dir + "ironrdp/": {"README.md", "SHA256SUMS"}} {
		sums, err := os.ReadFile(dir + "SHA256SUMS")
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(string(sums)) {
			f := strings.Fields(line)
			b, err := os.ReadFile(dir + f[1])
			if sum := sha256.Sum256(b); err != nil || hex.EncodeToString(sum[:]) != f[0] {
				t.Errorf("%s%s is another file (%v)", dir, f[1], err)
			}
			named = append(named, f[1])
		}
		there, _ := os.ReadDir(dir)
		for _, e := range there {
			if !slices.Contains(named, e.Name()) {
				t.Errorf("%s%s is not in SHA256SUMS", dir, e.Name())
			}
		}
	}
	// No cipher of noVNC's comes along, and it does not look for one that is not there.
	b, _ := os.ReadFile(dir + "novnc.js")
	for _, no := range []string{"RSA-PKCS1", "AES-EAX", "createDecipher"} {
		if bytes.Contains(b, []byte(no)) {
			t.Errorf("novnc.js has %s", no)
		}
	}
}
