// SPDX-License-Identifier: GPL-2.0-only

package assets

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write([]byte(s))
	zw.Close()
	return b.Bytes()
}

const appJS = "console.log('the page');\n"

func testSet(t *testing.T) *Set {
	page := fstest.MapFS{
		"app.js":    {Data: []byte(appJS)},
		"app.js.gz": {Data: gz(t, appJS)},
		"logo.svg":  {Data: []byte("<svg></svg>")}, // no copy: always as it is
		"LICENSE":   {Data: []byte("the licence text\n")},
		"dir/x.css": {Data: []byte("body{}")},
	}
	term := fstest.MapFS{"term.js": {Data: []byte("var T;")}}
	return New(Mount{Prefix: "/static/", FS: page}, Mount{Prefix: "/static/term/", FS: term})
}

func get(s *Set, target string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Add(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestVersion(t *testing.T) {
	a, b := testSet(t), testSet(t)
	if v := a.Version(); len(v) != 16 || strings.Trim(v, "0123456789abcdef") != "" || v != b.Version() {
		t.Fatalf("version %q (another set of the same files: %q)", v, b.Version())
	}
	if u := a.URL("/static/app.js"); u != "/static/app.js?v="+a.Version() {
		t.Errorf("URL: %q", u)
	}
	other := New(Mount{Prefix: "/static/", FS: fstest.MapFS{"app.js": {Data: []byte(appJS + "// changed\n")}}})
	same := New(Mount{Prefix: "/static/", FS: fstest.MapFS{"app.js": {Data: []byte(appJS)}}})
	if other.Version() == same.Version() {
		t.Error("a changed file keeps the version")
	}
}

// A request with the set's version is kept for a year; without it, or with another
// version, the browser must ask again each time (an upgrade never serves an old script).
func TestCacheControl(t *testing.T) {
	s := testSet(t)
	for target, want := range map[string]string{
		"/static/app.js?v=" + s.Version():        Immutable,
		"/static/term/term.js?v=" + s.Version():  Immutable,
		"/static/app.js":                         Revalidate,
		"/static/app.js?v=0123456789abcdef":      Revalidate,
		"/static/app.js?v=":                      Revalidate,
		"/static/app.js?v=" + s.Version() + "&x": Revalidate,
	} {
		w := get(s, target)
		if w.Code != 200 || w.Header().Get("Cache-Control") != want {
			t.Errorf("%s: %d, Cache-Control %q, want %q", target, w.Code, w.Header().Get("Cache-Control"), want)
		}
		if w.Header().Get("ETag") == "" || w.Header().Get("Vary") != "Accept-Encoding" {
			t.Errorf("%s: ETag %q, Vary %q", target, w.Header().Get("ETag"), w.Header().Get("Vary"))
		}
	}
	if Immutable != "public, max-age=31536000, immutable" {
		t.Error(Immutable)
	}
}

func TestGzipNegotiation(t *testing.T) {
	s := testSet(t)
	plain := get(s, "/static/app.js")
	if plain.Body.String() != appJS || plain.Header().Get("Content-Encoding") != "" ||
		plain.Header().Get("Content-Type") != "text/javascript; charset=utf-8" ||
		plain.Header().Get("Content-Length") != "25" {
		t.Errorf("without Accept-Encoding: %q %q %q %q", plain.Body.String(), plain.Header().Get("Content-Encoding"),
			plain.Header().Get("Content-Type"), plain.Header().Get("Content-Length"))
	}
	for _, ae := range []string{"gzip", "gzip, deflate, br, zstd", "br;q=1.0, gzip;q=0.8", "*", "x-gzip", "deflate, GZIP"} {
		w := get(s, "/static/app.js", "Accept-Encoding", ae)
		if w.Header().Get("Content-Encoding") != "gzip" || w.Header().Get("Vary") != "Accept-Encoding" {
			t.Errorf("%q: Content-Encoding %q", ae, w.Header().Get("Content-Encoding"))
			continue
		}
		zr, err := gzip.NewReader(w.Body)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(zr)
		if string(got) != appJS || w.Header().Get("Content-Type") != "text/javascript; charset=utf-8" {
			t.Errorf("%q: %q, %q", ae, got, w.Header().Get("Content-Type"))
		}
		if w.Header().Get("ETag") == plain.Header().Get("ETag") {
			t.Errorf("%q: the gzip copy has the plain file's ETag", ae)
		}
	}
	for _, ae := range []string{"", "br", "identity", "gzip;q=0", "*, gzip;q=0", "gzip; q=0.000", "deflate, *;q=0"} {
		w := get(s, "/static/app.js", "Accept-Encoding", ae)
		if w.Header().Get("Content-Encoding") != "" || w.Body.String() != appJS {
			t.Errorf("%q: Content-Encoding %q", ae, w.Header().Get("Content-Encoding"))
		}
	}
	// A file without a copy is sent as it is, whatever the browser accepts.
	if w := get(s, "/static/logo.svg", "Accept-Encoding", "gzip"); w.Header().Get("Content-Encoding") != "" ||
		w.Body.String() != "<svg></svg>" || w.Header().Get("Content-Type") != "image/svg+xml" {
		t.Errorf("logo.svg: %q %q", w.Header().Get("Content-Encoding"), w.Body.String())
	}
	if w := get(s, "/static/LICENSE"); w.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Errorf("LICENSE: %q", w.Header().Get("Content-Type"))
	}
}

func TestETag304(t *testing.T) {
	s := testSet(t)
	for _, ae := range []string{"", "gzip"} {
		first := get(s, "/static/app.js?v="+s.Version(), "Accept-Encoding", ae)
		etag := first.Header().Get("ETag")
		if !strings.HasPrefix(etag, `"`) || !strings.HasSuffix(etag, `"`) {
			t.Fatalf("ETag %q is not a strong one", etag)
		}
		for _, inm := range []string{etag, "W/" + etag, `"other", ` + etag, "*"} {
			w := get(s, "/static/app.js?v="+s.Version(), "Accept-Encoding", ae, "If-None-Match", inm)
			if w.Code != http.StatusNotModified || w.Body.Len() != 0 || w.Header().Get("ETag") != etag ||
				w.Header().Get("Cache-Control") != Immutable || w.Header().Get("Vary") != "Accept-Encoding" {
				t.Errorf("%q, If-None-Match %q: %d, %d bytes, %v", ae, inm, w.Code, w.Body.Len(), w.Header())
			}
		}
		if w := get(s, "/static/app.js", "Accept-Encoding", ae, "If-None-Match", `"other"`); w.Code != 200 {
			t.Errorf("%q, another ETag: %d", ae, w.Code)
		}
	}
	// The plain file's ETag does not stand for the gzip copy, nor the other way round.
	plain := get(s, "/static/app.js").Header().Get("ETag")
	if w := get(s, "/static/app.js", "Accept-Encoding", "gzip", "If-None-Match", plain); w.Code != 200 {
		t.Errorf("the plain ETag for the gzip copy: %d", w.Code)
	}
}

func TestOnlyFiles(t *testing.T) {
	s := testSet(t)
	for _, target := range []string{"/static/", "/static/dir", "/static/dir/", "/static/app.js.gz", "/static/nonesuch.js",
		"/static/term/", "/static/term/app.js", "/static/term.js"} {
		if w := get(s, target); w.Code != 404 {
			t.Errorf("%s: %d", target, w.Code)
		}
	}
	if w := get(s, "/static/dir/x.css"); w.Code != 200 || w.Body.String() != "body{}" {
		t.Errorf("dir/x.css: %d", w.Code)
	}
	r := httptest.NewRequest(http.MethodHead, "/static/app.js", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 || w.Body.Len() != 0 || w.Header().Get("Content-Length") != "25" {
		t.Errorf("HEAD: %d, %d bytes, length %q", w.Code, w.Body.Len(), w.Header().Get("Content-Length"))
	}
	r = httptest.NewRequest(http.MethodPost, "/static/app.js", nil)
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", w.Code)
	}
}

func TestStale(t *testing.T) {
	good := fstest.MapFS{"a.js": {Data: []byte("a")}, "a.js.gz": {Data: gz(t, "a")}, "README": {Data: []byte("r")}}
	if bad := Stale(good); len(bad) != 0 {
		t.Errorf("good: %v", bad)
	}
	bad := Stale(fstest.MapFS{
		"old.js": {Data: []byte("new")}, "old.js.gz": {Data: gz(t, "old")},
		"none.css":   {Data: []byte("x")},
		"orphan.gz":  {Data: gz(t, "x")},
		"broken.svg": {Data: []byte("x")}, "broken.svg.gz": {Data: []byte("not a gzip stream at all")},
	})
	want := []string{"broken.svg.gz: gzip: invalid header", "none.css: no gzip copy",
		"old.js.gz: not the file's contents (run go generate)", "orphan.gz: a copy of nothing"}
	if strings.Join(bad, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(bad, "\n"), strings.Join(want, "\n"))
	}
}

// The gzip copies are part of the version: a new copy of the same file is a new URL, so a
// browser never keeps an old copy under it. A copy that does not hold its file is not sent.
func TestGzipCopyInVersion(t *testing.T) {
	set := func(gzBody []byte) *Set {
		return New(Mount{Prefix: "/static/", FS: fstest.MapFS{"app.js": {Data: []byte(appJS)}, "app.js.gz": {Data: gzBody}}})
	}
	var other bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&other, gzip.BestSpeed)
	zw.Write([]byte(appJS))
	zw.Close()
	a, b := set(gz(t, appJS)), set(other.Bytes())
	if a.Version() == b.Version() {
		t.Error("another gzip copy of the same file keeps the version")
	}
	if ea, eb := get(a, "/static/app.js", "Accept-Encoding", "gzip").Header().Get("ETag"),
		get(b, "/static/app.js", "Accept-Encoding", "gzip").Header().Get("ETag"); ea == eb {
		t.Errorf("two different gzip copies have one ETag %s", ea)
	}
	stale := set(gz(t, "console.log('an older page');\n"))
	if stale.Version() == a.Version() {
		t.Error("a stale copy gives the good copy's version")
	}
	w := get(stale, "/static/app.js?v="+stale.Version(), "Accept-Encoding", "gzip")
	if w.Header().Get("Content-Encoding") != "" || w.Body.String() != appJS {
		t.Errorf("a stale copy was sent: %q %q", w.Header().Get("Content-Encoding"), w.Body.String())
	}
	if broken := set([]byte("not a gzip stream at all")); get(broken, "/static/app.js", "Accept-Encoding", "gzip").Body.String() != appJS {
		t.Error("a broken copy was sent")
	}
}

// failingOpen is a folder whose files can be listed and read whole (at load) but not opened
// to be sent.
type failingOpen struct{ fstest.MapFS }

func (f failingOpen) Open(name string) (fs.File, error) {
	if name == "." {
		return f.MapFS.Open(name)
	}
	return nil, errors.New("gone")
}

// An answer that fails is never kept: no immutable, no ETag.
func TestErrorNotCached(t *testing.T) {
	s := New(Mount{Prefix: "/static/", FS: failingOpen{fstest.MapFS{"app.js": {Data: []byte(appJS)}}}})
	w := get(s, "/static/app.js?v="+s.Version())
	if w.Code != http.StatusInternalServerError || w.Header().Get("Cache-Control") != "no-store" ||
		w.Header().Get("ETag") != "" || w.Header().Get("Content-Encoding") != "" {
		t.Errorf("%d %v", w.Code, w.Header())
	}
}

// A file of the page's folder under term/ is not served through the terminal's mount (its
// own folder wins), and no path leaves the mounts.
func TestMountsDoNotLeak(t *testing.T) {
	page := fstest.MapFS{"app.js": {Data: []byte(appJS)}, "term/x.js": {Data: []byte("page's")}}
	term := fstest.MapFS{"term.js": {Data: []byte("var T;")}}
	s := New(Mount{Prefix: "/static/", FS: page}, Mount{Prefix: "/static/term/", FS: term})
	for _, target := range []string{"/static/term/x.js", "/static/../app.js", "/static/%2e%2e/static/app.js",
		"/static/./app.js", "//static/app.js", "/static/term/../app.js", "/static/term/%2e%2e/app.js", "/static/app.js/"} {
		if w := get(s, target); w.Code != 404 {
			t.Errorf("%s: %d", target, w.Code)
		}
	}
	if w := get(s, "/static/term/term.js"); w.Code != 200 || w.Body.String() != "var T;" {
		t.Errorf("term.js: %d", w.Code)
	}
}
