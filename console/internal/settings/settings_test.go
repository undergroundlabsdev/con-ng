// SPDX-License-Identifier: GPL-2.0-only

package settings

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/netcfg"
)

// state makes a state directory as the service keeps it: users, ports, network, notice.
func state(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	s, err := auth.OpenStore(filepath.Join(d, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Create("alice", "alice's password", auth.RoleAdmin, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	c := netcfg.Default()
	c.Hostname = "core-rack"
	c.Trial = "abc123"
	b, _ := json.Marshal(c)
	os.WriteFile(filepath.Join(d, "network.json"), b, 0o600)
	os.WriteFile(filepath.Join(d, "ports.json"), []byte(`{"ports":[{"n":1,"name":"switch","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":false}}]}`), 0o600)
	os.WriteFile(filepath.Join(d, "notice.txt"), []byte("Private.\n"), 0o600)
	os.WriteFile(filepath.Join(d, "crypto.json"), []byte(`{"tls12":false,"tls_groups":["SecP384r1MLKEM1024"],"ssh_kex":["mlkem768x25519-sha256"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-512-etm@openssh.com"]}`), 0o600)
	os.WriteFile(filepath.Join(d, "mothership-policy.json"), []byte(`{"ports":"watch","shell":"off"}`), 0o600)
	os.WriteFile(filepath.Join(d, "audit.log"), []byte("who did what\n"), 0o600)
	return d
}

func TestRoundTrip(t *testing.T) {
	d := state(t)
	var buf bytes.Buffer
	if err := Backup(d, "core-rack", time.Unix(1800000000, 0), &buf); err != nil {
		t.Fatal(err)
	}
	files, err := Read(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"users.json", "ports.json", "network.json", "notice.txt", "crypto.json", "mothership-policy.json"} {
		want, _ := os.ReadFile(filepath.Join(d, f))
		if !bytes.Equal(files[f], want) {
			t.Errorf("%s: not as kept", f)
		}
	}
	if _, ok := files["audit.log"]; ok {
		t.Error("the activity record is in the backup")
	}
	out, err := Prepare(files, 16, "fresh1")
	if err != nil {
		t.Fatal(err)
	}
	// the unit's policy for mothership is restored as it was kept
	if want, _ := os.ReadFile(filepath.Join(d, "mothership-policy.json")); !bytes.Equal(out["mothership-policy.json"], want) {
		t.Errorf("the policy to restore: %q, want %q", out["mothership-policy.json"], want)
	}
	var c netcfg.Config
	json.Unmarshal(out["network.json"], &c)
	if c.Hostname != "core-rack" || c.Trial != "fresh1" {
		t.Errorf("the network settings to restore: %+v (want the host name, on a trial of their own)", c)
	}
}

// tarOf makes an archive by hand, for what Backup never writes.
func tarOf(t *testing.T, entries ...[2]string) []byte {
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	w := tar.NewWriter(z)
	for _, e := range entries {
		typ := byte(tar.TypeReg)
		body := e[1]
		if strings.HasPrefix(body, "LINK:") {
			typ = tar.TypeSymlink
		}
		h := &tar.Header{Name: e[0], Mode: 0o600, Typeflag: typ}
		if typ == tar.TypeSymlink {
			h.Linkname = strings.TrimPrefix(body, "LINK:")
		} else {
			h.Size = int64(len(body))
		}
		w.WriteHeader(h)
		if typ == tar.TypeReg {
			w.Write([]byte(body))
		}
	}
	w.Close()
	z.Close()
	return buf.Bytes()
}

func TestReadRefuses(t *testing.T) {
	man := [2]string{Manifest, "con-ng settings 1\n"}
	for what, data := range map[string][]byte{
		"not gzip":            []byte("hello"),
		"no manifest":         tarOf(t, [2]string{"users.json", "{}"}),
		"an unknown file":     tarOf(t, man, [2]string{"etc/passwd", "x"}),
		"a path":              tarOf(t, man, [2]string{"../users.json", "{}"}),
		"a link":              tarOf(t, man, [2]string{"users.json", "LINK:/etc/shadow"}),
		"a file twice":        tarOf(t, man, [2]string{"notice.txt", "a"}, [2]string{"notice.txt", "b"}),
		"too big":             tarOf(t, man, [2]string{"notice.txt", strings.Repeat("a", MaxFile+1)}),
		"another format word": tarOf(t, [2]string{Manifest, "something else\n"}),
	} {
		if _, err := Read(bytes.NewReader(data)); err == nil {
			t.Errorf("%s: read", what)
		}
	}
}

// Every file is checked as the service would load it, before anything is written.
func TestPrepareRefuses(t *testing.T) {
	d := state(t)
	good := func() map[string][]byte {
		m := map[string][]byte{}
		for _, f := range []string{"users.json", "ports.json", "network.json", "notice.txt", "crypto.json", "mothership-policy.json"} {
			m[f], _ = os.ReadFile(filepath.Join(d, f))
		}
		return m
	}
	for what, change := range map[string]func(map[string][]byte){
		"users not JSON":         func(m map[string][]byte) { m["users.json"] = []byte("nope") },
		"a port beyond 16":       func(m map[string][]byte) { m["ports.json"] = []byte(`{"ports":[{"n":17}]}`) },
		"a bad host name":        func(m map[string][]byte) { m["network.json"] = []byte(`{"hostname":"-bad"}`) },
		"an escape in notice":    func(m map[string][]byte) { m["notice.txt"] = []byte("x\x1b[2J") },
		"an unknown algorithm":   func(m map[string][]byte) { m["crypto.json"] = []byte(`{"tls_groups":["X25519"]}`) },
		"a policy value unknown": func(m map[string][]byte) { m["mothership-policy.json"] = []byte(`{"ports":"all"}`) },
		"a policy key unknown":   func(m map[string][]byte) { m["mothership-policy.json"] = []byte(`{"reboot":"on"}`) },
		"an AAA CA that is not":  func(m map[string][]byte) { m["aaa-ca.pem"] = []byte("nope") },
		"an AAA client, no key":  func(m map[string][]byte) { m["aaa-client.pem"] = []byte("CERT") },
		"AAA over TLS, no files": func(m map[string][]byte) {
			m["aaa.json"] = []byte(`{"mode":"radius","transport":"tls","servers":["10.0.0.9:2083"]}`)
		},
		"a key without a cert": func(m map[string][]byte) { m["tls-key.pem"] = []byte("KEY") },
		"a cert that is junk":  func(m map[string][]byte) { m["tls-key.pem"] = []byte("KEY"); m["tls-cert.pem"] = []byte("CERT") },
		"nothing in it": func(m map[string][]byte) {
			for k := range m {
				delete(m, k)
			}
		},
	} {
		m := good()
		change(m)
		if _, err := Prepare(m, 16, "t"); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	if _, err := Prepare(good(), 16, "t"); err != nil {
		t.Errorf("good files: %v", err)
	}
}

// A backup whose outside password check uses TLS restores, its CA and the unit's key and
// certificate checked with it.
func TestPrepareAAAOverTLS(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "unit"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
	files := map[string][]byte{
		"aaa.json":       []byte(`{"mode":"tacacs","transport":"tls","servers":["10.0.0.9:6049"]}`),
		"aaa-ca.pem":     certPEM,
		"aaa-client.pem": append(append([]byte(nil), certPEM...), keyPEM...),
	}
	out, err := Prepare(files, 16, "t")
	if err != nil {
		t.Fatal(err)
	}
	for f := range files {
		if _, ok := out[f]; !ok {
			t.Errorf("%s not restored", f)
		}
	}
}
