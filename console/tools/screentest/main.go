// SPDX-License-Identifier: GPL-2.0-only

// screentest is the server of tests/screen_browser: the locked frame (internal/webterm/screen)
// with a script of the test in place of a viewer, in a page with con-ng's own headers. It
// tells what reached it that should not have. On the build VM only, on its loopback.
//
//	screentest -screen SRC -test DIR
//
// It prints "READY URL OUTSIDE URL6": its own address, that of another host (another origin),
// which stands for everything outside, and its own by an IPv6 address. /hits says what came to either.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing/fstest"
	"time"

	"con-ng/console/internal/web"
	"con-ng/console/internal/webterm"
	"con-ng/console/internal/webterm/screen"
	"con-ng/console/internal/webterm/screen/pack"
)

// hits is what came, by name.
var hits struct {
	sync.Mutex
	n map[string]int
}

func hit(name string) {
	hits.Lock()
	defer hits.Unlock()
	hits.n[name]++
}

func main() {
	src := flag.String("screen", "", "internal/webterm/screen/src")
	dir := flag.String("test", "", "tests/screen_browser")
	flag.Parse()
	hits.n = map[string]int{}

	files := fstest.MapFS{}
	for _, from := range []string{*src, *dir} {
		names, _ := fs.Glob(os.DirFS(from), "*.*")
		below, _ := fs.Glob(os.DirFS(from), "ilo4/*.js")
		for _, n := range append(names, below...) {
			b, err := os.ReadFile(filepath.Join(from, n))
			if err != nil {
				log.Fatal(err)
			}
			files[n] = &fstest.MapFile{Data: b}
		}
	}
	scripts := []string{"port.js", "hostile.js"}
	kinds := []pack.Kind{{Name: screen.VNC, Scripts: scripts}, {Name: screen.RDP, Scripts: scripts}}
	for _, k := range pack.Kinds {
		if k.Name == screen.ILO4 { // the viewer itself: ilo4.py sends it a device's bytes
			kinds = append(kinds, k)
		}
	}
	made, err := pack.Build(files, kinds)
	if err != nil {
		log.Fatal(err)
	}
	infos, packed := map[string]screen.Info{}, fstest.MapFS{}
	for name, f := range made {
		infos[name], packed[name+".gz"] = f.Info, &fstest.MapFile{Data: f.Packed}
	}
	set := screen.New(infos, screen.Part{FS: packed})

	cert := selfSigned()
	outside := serve(cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit("outside " + r.URL.Path)
		w.Header().Set("Access-Control-Allow-Origin", "*")
		fmt.Fprint(w, "<!doctype html>outside")
	}))

	page := func(w http.ResponseWriter, r *http.Request, doc string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		http.SetCookie(w, &http.Cookie{Name: "seen", Value: "SECRET", Path: "/"})
		fmt.Fprint(w, doc)
	}
	mux := http.NewServeMux()
	// /p/MODE/KIND: MODE locked is as con-ng does it. open has no protection at all, so that
	// the test sees each of its attempts work; nopage takes the page's own policy away only.
	mux.HandleFunc("GET /p/{mode}/{kind}", func(w http.ResponseWriter, r *http.Request) {
		attrs := `sandbox="allow-scripts"`
		if r.PathValue("mode") == "open" {
			attrs = `allow="fullscreen; clipboard-read; clipboard-write"`
		}
		if r.PathValue("mode") == "locked" {
			w.Header().Set("Content-Security-Policy", web.PagePolicy)
		}
		page(w, r, fmt.Sprintf(`<!doctype html><title>page</title><script src="/static/term/logic.js"></script><script src="/page.js"></script>
<iframe id="frame" %s src="%s" data-outside="%s" style="border:0;width:600px;height:400px"></iframe>`,
			attrs, strings.Replace(set.URL(screen.FrameName(r.PathValue("kind"))), "/static/", map[bool]string{true: "/open/", false: "/static/"}[r.PathValue("mode") == "open"], 1), outside))
	})
	mux.Handle("GET "+screen.Prefix, set)
	mux.HandleFunc("GET /open/", func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = strings.Replace(r.URL.Path, "/open/", "/static/", 1)
		set.ServeHTTP(open{w}, r)
	})
	mux.HandleFunc("GET /page.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		w.Write(files["page.js"].Data)
	})
	mux.Handle("GET "+webterm.Prefix, http.StripPrefix(webterm.Prefix, http.FileServerFS(webterm.Files())))
	mux.HandleFunc("GET /con-ng", func(w http.ResponseWriter, r *http.Request) { // one of con-ng's pages
		w.Header().Set("Content-Security-Policy", web.PagePolicy)
		page(w, r, `<!doctype html><title>con-ng</title><script src="/ran.js"></script>`)
	})
	mux.HandleFunc("GET /framable", func(w http.ResponseWriter, r *http.Request) {
		page(w, r, `<!doctype html><title>con-ng</title><script src="/ran.js"></script>`)
	})
	mux.HandleFunc("GET /ran.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		fmt.Fprint(w, `fetch("/ran").catch(() => {})`)
	})
	for _, p := range []string{"/ran", "/secret", "/ws"} {
		mux.HandleFunc("GET "+p, func(w http.ResponseWriter, r *http.Request) {
			hit("inside " + p)
			fmt.Fprint(w, "SECRET")
		})
	}
	mux.HandleFunc("GET /hits", func(w http.ResponseWriter, r *http.Request) {
		hits.Lock()
		defer hits.Unlock()
		json.NewEncoder(w).Encode(hits.n)
	})
	inside := serve(cert, mux)
	fmt.Println("READY", inside, outside, strings.Replace(inside, "unit.test", "[::1]", 1))
	select {}
}

// open leaves the frame's policy out.
type open struct{ http.ResponseWriter }

func (o open) WriteHeader(code int) {
	o.Header().Del("Content-Security-Policy")
	o.ResponseWriter.WriteHeader(code)
}
func (o open) Write(b []byte) (int, error) {
	o.Header().Del("Content-Security-Policy")
	return o.ResponseWriter.Write(b)
}

func serve(cert tls.Certificate, h http.Handler) string {
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		log.Fatal(err)
	}
	l6, err := tls.Listen("tcp", fmt.Sprintf("[::1]:%d", l.Addr().(*net.TCPAddr).Port), &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		log.Fatal(err)
	}
	for _, l := range []net.Listener{l, l6} {
		go func() {
			log.Fatal((&http.Server{Handler: h, ErrorLog: log.New(os.Stderr, "", 0), ReadHeaderTimeout: time.Minute}).Serve(l))
		}()
	}
	return "https://unit.test:" + fmt.Sprint(l.Addr().(*net.TCPAddr).Port)
}

func selfSigned() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "unit.test"}, DNSNames: []string{"unit.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
