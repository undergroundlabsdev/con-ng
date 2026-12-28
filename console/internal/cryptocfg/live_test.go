// SPDX-License-Identifier: GPL-2.0-only

package cryptocfg

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func dialWith(t *testing.T, url string, pool *httptest.Server, version uint16, curves ...tls.CurveID) (tls.ConnectionState, error) {
	t.Helper()
	cfg := pool.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	cfg.MinVersion, cfg.MaxVersion, cfg.CurvePreferences = version, version, curves
	c, err := tls.Dial("tcp", pool.Listener.Addr().String(), cfg)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer c.Close()
	return c.ConnectionState(), nil
}

// The web server's TLS follows the choice at once, at each new handshake, and a change made
// to the file (con-crypto) too.
func TestLiveTLS(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crypto.json")
	l, err := NewLive(path, 10*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	ts.TLS = &tls.Config{}
	ts.StartTLS()
	defer ts.Close()
	ts.TLS.GetConfigForClient = l.ForClient(ts.TLS.Clone(), nil)
	url := ts.URL

	if st, err := dialWith(t, url, ts, tls.VersionTLS13, tls.CurveP384); err != nil || st.CurveID != tls.CurveP384 {
		t.Fatalf("P-384 by default: %v %v", err, st.CurveID)
	}
	if _, err := dialWith(t, url, ts, tls.VersionTLS12, tls.CurveP384); err == nil {
		t.Fatal("TLS 1.2 taken by default")
	}
	if err := l.Set(Default().PostQuantumOnly()); err != nil {
		t.Fatal(err)
	}
	if _, err := dialWith(t, url, ts, tls.VersionTLS13, tls.CurveP384); err == nil {
		t.Fatal("P-384 taken in post-quantum only")
	}
	if st, err := dialWith(t, url, ts, tls.VersionTLS13, tls.SecP384r1MLKEM1024); err != nil || st.CurveID != tls.SecP384r1MLKEM1024 {
		t.Fatalf("ML-KEM-1024: %v %v", err, st.CurveID)
	}
	// The file changed under it (con-crypto default): taken within its check time.
	c := Default()
	c.TLS12 = true
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	if _, err := dialWith(t, url, ts, tls.VersionTLS12, tls.CurveP384); err != nil {
		t.Fatalf("TLS 1.2 after the file changed: %v", err)
	}
	if !l.Get().TLS12 {
		t.Fatal("Get")
	}
}

func TestLiveDamagedFileGivesDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crypto.json")
	os.WriteFile(path, []byte("{damaged"), 0o600)
	l, err := NewLive(path, time.Second)
	if err == nil || l == nil || !l.Get().Equal(Default()) {
		t.Fatalf("%v %v", l, err)
	}
}

// A file that could not be read when the service started is looked at again, though it has
// not changed since: the defaults have AES-128 on.
func TestLiveReadsAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crypto.json")
	c := Default()
	c.TLSCiphers = []string{"AES-256-GCM"}
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	os.Chmod(path, 0)
	l, err := NewLive(path, 0)
	if err == nil {
		t.Fatal("a file without rights was read")
	}
	os.Chmod(path, 0o600)
	if !l.Get().Equal(c) {
		t.Errorf("still %+v", l.Get())
	}
}

// serve is a TLS server with the choice of l, over real connections; dial connects with one
// version and suites. A TLS 1.3 client's suites are chosen by the patched Go too.
func serve(t *testing.T, l *Live) (dial func(version uint16, cache tls.ClientSessionCache, suites ...uint16) (tls.ConnectionState, error)) {
	t.Helper()
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	ts.TLS = &tls.Config{}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	ts.TLS.GetConfigForClient = l.ForClient(ts.TLS.Clone(), nil)
	return func(version uint16, cache tls.ClientSessionCache, suites ...uint16) (tls.ConnectionState, error) {
		cfg := ts.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		cfg.MinVersion, cfg.MaxVersion, cfg.CipherSuites, cfg.ClientSessionCache = version, version, suites, cache
		c, err := tls.Dial("tcp", ts.Listener.Addr().String(), cfg)
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer c.Close()
		// The tickets of TLS 1.3 come after the handshake: read once.
		c.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
		c.Read(make([]byte, 512))
		return c.ConnectionState(), nil
	}
}

// Go's own library ignores Config.CipherSuites for TLS 1.3: without this project's patch
// (br-external/board/con-ng/patches/go-src/0003) the switch would do nothing, and this test
// is what says so.
const patchHint = "is Go the patched one? make go-patched"

// With a cipher off, no connection has it, whatever the client offers, on TLS 1.3 and 1.2, a
// session from before included; with both on the server prefers AES-256.
func TestLiveTLSCiphers(t *testing.T) {
	const (
		a256, a128 = tls.TLS_AES_256_GCM_SHA384, tls.TLS_AES_128_GCM_SHA256
		r256, r128 = tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
		e256, e128 = tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
	)
	l, err := NewLive(filepath.Join(t.TempDir(), "crypto.json"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dial := serve(t, l)
	set := func(names ...string) {
		t.Helper()
		c := Default()
		c.TLS12, c.TLSCiphers = true, names
		if err := l.Set(c); err != nil {
			t.Fatal(err)
		}
	}
	gets := func(what string, want uint16, version uint16, cache tls.ClientSessionCache, suites ...uint16) {
		t.Helper()
		st, err := dial(version, cache, suites...)
		if want == 0 {
			if err == nil {
				t.Errorf("%s: %s taken (%s)", what, tls.CipherSuiteName(st.CipherSuite), patchHint)
			}
			return
		}
		if err != nil || st.CipherSuite != want {
			t.Errorf("%s: %v, %s, want %s (%s)", what, err, tls.CipherSuiteName(st.CipherSuite), tls.CipherSuiteName(want), patchHint)
		}
	}
	const v13, v12 = tls.VersionTLS13, tls.VersionTLS12

	set("AES-256-GCM", "AES-128-GCM")
	gets("both, 1.3, client prefers 128", a256, v13, nil, a128, a256)
	gets("both, 1.3, client has 128 alone", a128, v13, nil, a128)
	gets("both, 1.2, client has every suite", r256, v12, nil, e128, r128, e256, r256)
	gets("both, 1.2, client has 128 alone", r128, v12, nil, e128, r128)
	gets("both, 1.2, client has 256 for ECDSA only, the certificate is RSA", r128, v12, nil, e256, e128, r128)

	gets("both, 1.2, client has 256 for the certificate's kind only", r256, v12, nil, r256, r128, e128)

	// Sessions with AES-128 from before the change are not taken up again with it.
	c13, c12 := tls.NewLRUClientSessionCache(4), tls.NewLRUClientSessionCache(4)
	gets("a session, 1.3", a128, v13, c13, a128)
	gets("a session, 1.2", r128, v12, c12, r128)
	if st, err := dial(v12, c12, r128); err != nil || !st.DidResume {
		t.Errorf("the 1.2 session is not taken up while AES-128 is on: %v", err)
	}
	set("AES-256-GCM")
	gets("256, 1.3, the session from before", 0, v13, c13, a128)
	gets("256, 1.2, the session from before", 0, v12, c12, r128)
	gets("256, 1.2, the session from before, both offered", r256, v12, c12, r128, r256)
	gets("256, 1.3, client prefers 128", a256, v13, nil, a128, a256)
	gets("256, 1.3, client has 128 alone", 0, v13, nil, a128)
	gets("256, 1.2, client has both", r256, v12, nil, r128, r256)
	gets("256, 1.2, client has 128 alone", 0, v12, nil, e128, r128)

	set("AES-128-GCM")
	gets("128, 1.3, client has both", a128, v13, nil, a256, a128)
	gets("128, 1.3, client has 256 alone", 0, v13, nil, a256)
	gets("128, 1.2, client has both", r128, v12, nil, r256, r128)
	gets("128, 1.2, client has 256 alone", 0, v12, nil, e256, r256)
}

// What a client offered is told with its connection, no more of it than the catalog has.
func TestForClientNotesTheOffer(t *testing.T) {
	l, err := NewLive(filepath.Join(t.TempDir(), "crypto.json"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	var from net.Conn
	var got *Offer
	f := l.ForClient(&tls.Config{}, func(c net.Conn, o *Offer) { from, got = c, o })
	hello := &tls.ClientHelloInfo{Conn: a, SupportedCurves: []tls.CurveID{0x1a1a, tls.CurveP384, tls.X25519, tls.X25519MLKEM768, tls.CurveP384},
		CipherSuites: []uint16{0x2a2a, tls.TLS_AES_128_GCM_SHA256, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_AES_256_GCM_SHA384}}
	if _, err := f(hello); err != nil {
		t.Fatal(err)
	}
	if from != a || !slices.Equal(got.Groups, []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}) ||
		!slices.Equal(got.Suites, []uint16{tls.TLS_AES_256_GCM_SHA384, tls.TLS_AES_128_GCM_SHA256}) {
		t.Fatalf("%v", got)
	}
}
