// SPDX-License-Identifier: GPL-2.0-only

package cryptocfg

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	ts.TLS.GetConfigForClient = l.ForClient(ts.TLS.Clone())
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
