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
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/netcfg"
	"con-ng/console/internal/panelcfg"
	"con-ng/console/internal/recoverycfg"
	"con-ng/console/internal/systems"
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
	out, err := Prepare(files, t.TempDir(), 16, "fresh1")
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

// A DHCP server in the network settings is restored in the files' form, which an older version
// reads without it (netcfg.FileJSON); an older bank's restore of the backup likewise.
func TestPrepareDHCPServer(t *testing.T) {
	in, err := netcfg.FileJSON(netcfg.Config{Hostname: "x", Eth0: netcfg.Iface{Mode: "dhcp"},
		Eth1: netcfg.Iface{Mode: "static", Address: "192.168.250.1/24", DHCPServer: &netcfg.DHCPRange{From: "192.168.250.100", To: "192.168.250.199"}}})
	if err != nil {
		t.Fatal(err)
	}
	out, err := Prepare(map[string][]byte{"network.json": in}, t.TempDir(), 16, "fresh1")
	if err != nil {
		t.Fatal(err)
	}
	var old netcfg.Config
	if err := json.Unmarshal(out["network.json"], &old); err != nil || old.Eth1.DHCPServer != nil || old.Trial != "fresh1" || !strings.Contains(string(out["network.json"]), "192.168.250.199") {
		t.Errorf("%v %s", err, out["network.json"])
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
		if _, err := Prepare(m, t.TempDir(), 16, "t"); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	if _, err := Prepare(good(), t.TempDir(), 16, "t"); err != nil {
		t.Errorf("good files: %v", err)
	}
}

// A backup whose outside password check uses TLS restores, its CA and the unit's key and
// certificate checked with it.
func TestPrepareAAAOverTLS(t *testing.T) {
	files := aaaTLS("10.0.0.9:6049")
	out, err := Prepare(files, t.TempDir(), 16, "t")
	if err != nil {
		t.Fatal(err)
	}
	for f := range files {
		if _, ok := out[f]; !ok {
			t.Errorf("%s not restored", f)
		}
	}
}

// aaaTLS is an outside check over TLS by server, with a CA and a certificate of its own.
func aaaTLS(server string) map[string][]byte {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "unit"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
	return map[string][]byte{
		"aaa.json":       []byte(`{"mode":"tacacs","transport":"tls","servers":["` + server + `"]}`),
		"aaa-ca.pem":     certPEM,
		"aaa-client.pem": append(append([]byte(nil), certPEM...), keyPEM...),
	}
}

// testKey is a throwaway key made for the tests (systems' testdata), and a piece of its
// base64 that only its private half has (the start of its private scalar).
func testKey(t *testing.T) (key, private string) {
	t.Helper()
	b, err := os.ReadFile("../systems/testdata/keys/throwaway-test-key-ecdsa-p384-pkcs8.pem")
	if err != nil {
		t.Fatal(err)
	}
	return string(b), strings.Split(string(b), "\n")[1][44:]
}

// withSystems adds two defined systems to a state directory, each with a password and the
// key store's key "lab".
func withSystems(t *testing.T, d string) {
	t.Helper()
	s, err := systems.Load(d)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := testKey(t)
	if _, err := s.ImportKey("lab", key, "alice"); err != nil {
		t.Fatal(err)
	}
	for _, def := range []systems.Def{
		{N: 101, Name: "core-sw", Host: "10.0.0.5", TCPPort: 22, Username: "netops", SSHOff: true, Key: "lab"},
		{N: 102, Name: "old-rtr", Host: "old-rtr.example", TCPPort: 2222, Username: "admin", SSHOff: true, Key: "lab",
			Algorithms: systems.Algos{Kex: []string{"diffie-hellman-group1-sha1"}, Ciphers: []string{"3des-cbc"}}},
	} {
		if err := s.Set(def, "alice"); err != nil {
			t.Fatal(err)
		}
		pw := "the-password-of-" + def.Name
		if err := s.SetPassword(def.N, &pw, nil); err != nil {
			t.Fatal(err)
		}
	}
}

// backup-no-secrets: the definitions are in the backup; the secrets file is not, nor any
// password or key, anywhere in the archive.
func TestBackupNoSecrets(t *testing.T) {
	d := state(t)
	withSystems(t, d)
	var buf bytes.Buffer
	if err := Backup(d, "core-rack", time.Unix(1800000000, 0), &buf); err != nil {
		t.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(z)
	var names []string
	var all bytes.Buffer
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		names = append(names, h.Name)
		io.Copy(&all, tr)
	}
	for _, f := range []string{systems.File, systems.KeysFile} {
		if !slices.Contains(names, f) {
			t.Errorf("no %s in %v", f, names)
		}
	}
	if slices.Contains(names, systems.SecretsFile) {
		t.Errorf("the secrets are in the backup: %v", names)
	}
	if !strings.Contains(all.String(), "ecdsa-sha2-nistp384 ") {
		t.Error("the keys' public halves are not in the backup")
	}
	_, private := testKey(t)
	for _, secret := range []string{"the-password-of-core-sw", "the-password-of-old-rtr", private, "PRIVATE KEY"} {
		if strings.Contains(all.String(), secret) {
			t.Errorf("%q is in the backup", secret)
		}
	}
	// Never one of the settings: a backup made by hand with the secrets in it is refused.
	if slices.Contains(Files, systems.SecretsFile) {
		t.Error("the secrets file is one of the settings")
	}
	if _, err := Read(bytes.NewReader(tarOf(t, [2]string{Manifest, "con-ng settings 1\n"}, [2]string{systems.SecretsFile, "{}"}))); err == nil {
		t.Error("an archive with the secrets file was read")
	}
}

// restore-needs-credentials: restored on another unit (or this one after its secrets were
// lost), the systems come back as defined, without secrets, each marked as needing its
// password or key; restored here, the unit's own secrets stay with the systems that remain.
func TestRestoreNeedsCredentials(t *testing.T) {
	d := state(t)
	withSystems(t, d)
	var buf bytes.Buffer
	if err := Backup(d, "core-rack", time.Unix(1800000000, 0), &buf); err != nil {
		t.Fatal(err)
	}
	files, err := Read(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Prepare(files, t.TempDir(), 16, "fresh1")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out[systems.File]; !ok {
		t.Fatalf("the systems are not restored: %v", len(out))
	}
	restore := func(into string) {
		for _, f := range Files {
			if data, ok := out[f]; ok {
				if err := os.WriteFile(filepath.Join(into, f), data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	other := t.TempDir()
	restore(other)
	s, err := systems.Load(other)
	if err != nil {
		t.Fatal(err)
	}
	views := s.Views()
	if len(views) != 2 || views[1].Name != "old-rtr" || views[1].Algorithms.Kex[0] != "diffie-hellman-group1-sha1" {
		t.Fatalf("restored: %+v", views)
	}
	shown, _ := json.Marshal(views)
	for _, v := range views {
		if !v.NeedsCredentials || v.PasswordSet || !v.KeyMissing || v.Key != "lab" {
			t.Errorf("system %d restored elsewhere: %s", v.N, shown)
		}
	}
	// The keys' names and public halves are restored, each without its private half.
	if k := s.Keys(); len(k) != 1 || k[0].Name != "lab" || k[0].Private || !strings.HasPrefix(k[0].Public, "ecdsa-sha2-nistp384 ") {
		t.Errorf("keys restored elsewhere: %+v", k)
	}
	if !strings.Contains(string(shown), `"needs_credentials":true`) {
		t.Errorf("shown as %s", shown)
	}
	// Restored where it was made: the secrets were never touched.
	restore(d)
	s, _ = systems.Load(d)
	for _, v := range s.Views() {
		if v.NeedsCredentials || !v.PasswordSet || v.KeyMissing {
			t.Errorf("system %d restored here lost its secret", v.N)
		}
	}
	if k := s.Keys(); len(k) != 1 || !k[0].Private {
		t.Errorf("keys restored here: %+v", k)
	}
}

// The setting systems for mothership is in the backup, and a restore checks it as the
// service reads it.
func TestSystemsSettingBackedUp(t *testing.T) {
	if !slices.Contains(Files, "mothership-systems.json") {
		t.Fatalf("not in the backup: %v", Files)
	}
	for _, v := range []string{"none", "watch", "use", "manage"} {
		body := []byte(`{"systems":"` + v + `"}` + "\n")
		out, err := Prepare(map[string][]byte{"mothership-systems.json": body}, t.TempDir(), 16, "t")
		if err != nil || !bytes.Equal(out["mothership-systems.json"], body) {
			t.Errorf("%s: %v %q", v, err, out["mothership-systems.json"])
		}
	}
	for what, body := range map[string]string{
		"not JSON":      "nope",
		"a bad value":   `{"systems":"all"}`,
		"a key unknown": `{"systems":"use","ports":"use"}`,
	} {
		if _, err := Prepare(map[string][]byte{"mothership-systems.json": []byte(body)}, t.TempDir(), 16, "t"); err == nil ||
			!strings.Contains(err.Error(), "the setting systems for mothership") {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestPrepareChecksSystems(t *testing.T) {
	for what, body := range map[string]string{
		"not JSON":          "nope",
		"a system 99":       `{"systems":[{"n":99,"name":"a","host":"h","tcp_port":22,"username":"u"}]}`,
		"ChaCha20 asked":    `{"systems":[{"n":101,"name":"a","host":"h","tcp_port":22,"username":"u","algorithms":{"ciphers":["chacha20-poly1305@openssh.com"]}}]}`,
		"a host as option":  `{"systems":[{"n":101,"name":"a","host":"-oProxyCommand=x","tcp_port":22,"username":"u"}]}`,
		"two with one name": `{"systems":[{"n":101,"name":"a","host":"h","tcp_port":22,"username":"u"},{"n":102,"name":"a","host":"h","tcp_port":22,"username":"u"}]}`,
	} {
		if _, err := Prepare(map[string][]byte{systems.File: []byte(body)}, t.TempDir(), 16, "t"); err == nil || !strings.Contains(err.Error(), "the systems") {
			t.Errorf("%s: %v", what, err)
		}
	}
	// The keys' file is checked as the service reads it, alone or with the definitions.
	for what, body := range map[string]string{
		"not JSON":   "nope",
		"a bad name": `{"keys":[{"name":"a b","type":"imported","public":"x","fingerprint":"y"}]}`,
		"not a key":  `{"keys":[{"name":"a","type":"imported","public":"ssh-rsa AAAA a","fingerprint":"y"}]}`,
	} {
		for _, files := range []map[string][]byte{{systems.KeysFile: []byte(body)},
			{systems.KeysFile: []byte(body), systems.File: []byte(`{"systems":[]}`)}} {
			if _, err := Prepare(files, t.TempDir(), 16, "t"); err == nil || !strings.Contains(err.Error(), "the systems") {
				t.Errorf("keys %s (%d files): %v", what, len(files), err)
			}
		}
	}
}

// The recovery TFTP setting is in the backup, and a restore checks it as the service
// reads it.
func TestRestoreRecoveryValidated(t *testing.T) {
	d := state(t)
	body := []byte(`{"enabled":true,"listen":["eth1"],"size_cap_mib":64,"slow_clients":true,"tftp_upload":false,"sftp_enabled":false}` + "\n")
	os.WriteFile(filepath.Join(d, recoverycfg.File), body, 0o600)
	var buf bytes.Buffer
	if err := Backup(d, "core-rack", time.Unix(1800000000, 0), &buf); err != nil {
		t.Fatal(err)
	}
	files, err := Read(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Prepare(files, t.TempDir(), 16, "t")
	if err != nil || !bytes.Equal(out[recoverycfg.File], body) {
		t.Fatalf("%v %q", err, out[recoverycfg.File])
	}
	files[recoverycfg.File] = []byte(`{"size_cap_mib": 5}`)
	if _, err := Prepare(files, t.TempDir(), 16, "t"); err == nil || !strings.Contains(err.Error(), "the recovery TFTP setting") {
		t.Errorf("a cap of 5: %v", err)
	}
}

// The front panel's restart is a line of the manifest, not a file: an older con-ng refuses a backup with
// a file it does not know, and reads the manifest's first line only.
func TestPanelRestartBackedUp(t *testing.T) {
	d := state(t)
	unit := t.TempDir()
	restored := func() string {
		t.Helper()
		var buf bytes.Buffer
		if err := Backup(d, "core-rack", time.Unix(1800000000, 0), &buf); err != nil {
			t.Fatal(err)
		}
		files, err := Read(bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		if _, there := files[panelcfg.RestartFile]; there {
			t.Error("a file in the backup")
		}
		p, err := Make(files, unit, 16, "t", Choices{}, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range p.files {
			if f.Name == panelcfg.RestartFile {
				return string(f.Data)
			}
		}
		return "none"
	}
	if got := restored(); got != "none" { // the unit's own stays
		t.Errorf("never set: %q", got)
	}
	for _, on := range []bool{false, true} {
		want := string(panelcfg.EncodeRestart(on))
		os.WriteFile(filepath.Join(d, panelcfg.RestartFile), []byte(want), 0o600)
		if got := restored(); got != want {
			t.Errorf("restart %v: %q", on, got)
		}
	}
	os.WriteFile(filepath.Join(d, panelcfg.RestartFile), []byte("damaged"), 0o600)
	if got := restored(); got != "none" {
		t.Errorf("damaged: %q", got)
	}
}

// The front panel's settings (owner, 2026-12-22) are in the backup, and a restore checks
// them as the panel reads them.
func TestFrontPanelSettingsBackedUp(t *testing.T) {
	if !slices.Contains(Files, "front-panel.json") {
		t.Fatalf("not in the backup: %v", Files)
	}
	d := state(t)
	body := []byte("{\n  \"factory_reset\": false,\n  \"reset_users\": true\n}\n")
	os.WriteFile(filepath.Join(d, "front-panel.json"), body, 0o600)
	var buf bytes.Buffer
	if err := Backup(d, "core-rack", time.Unix(1800000000, 0), &buf); err != nil {
		t.Fatal(err)
	}
	files, err := Read(bytes.NewReader(buf.Bytes()))
	if err != nil || !bytes.Equal(files["front-panel.json"], body) {
		t.Fatalf("read back: %v %q", err, files["front-panel.json"])
	}
	out, err := Prepare(files, t.TempDir(), 16, "t")
	if err != nil || !bytes.Equal(out["front-panel.json"], body) {
		t.Errorf("prepared: %v %q", err, out["front-panel.json"])
	}
	for what, bad := range map[string]string{
		"not JSON":        "nope",
		"a word, not yes": `{"factory_reset":"off","reset_users":true}`,
		"one missing":     `{"factory_reset":false}`,
		"a key unknown":   `{"factory_reset":false,"reset_users":true,"dhcp":false}`,
	} {
		if _, err := Prepare(map[string][]byte{"front-panel.json": []byte(bad)}, t.TempDir(), 16, "t"); err == nil ||
			!strings.Contains(err.Error(), "the front panel's settings") {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// The off-box backup's setting is in the backup and checked; its password, key and status
// never are, and the manifest says what else is left out.
func TestOffboxSettingBackedUp(t *testing.T) {
	d := state(t)
	body := []byte(`{"schedule":"off","at":"02:30","weekday":0,"method":"scp","host":"192.0.2.7","port":22,"user":"store","dir":"","host_key":"","keep":3}`)
	os.WriteFile(filepath.Join(d, "offbox-backup.json"), body, 0o600)
	os.WriteFile(filepath.Join(d, "offbox-backup-secret.json"), []byte(`{"password":"hush"}`), 0o600)
	os.WriteFile(filepath.Join(d, "offbox-backup-status.json"), []byte(`{}`), 0o600)
	var buf bytes.Buffer
	if err := Backup(d, "core-rack", time.Unix(1800000000, 0), &buf); err != nil {
		t.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := io.ReadAll(z)
	if bytes.Contains(plain, []byte("hush")) || !bytes.Contains(plain, []byte("\nleft out: the off-box backup's password and private key\n")) {
		t.Error("the backup holds the password, or does not say it leaves it out")
	}
	files, err := Read(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := Prepare(files, t.TempDir(), 16, "t"); err != nil || !bytes.Equal(out["offbox-backup.json"], body) {
		t.Errorf("%v %q", err, out["offbox-backup.json"])
	}
	files["offbox-backup.json"] = []byte(`{"schedule":"daily"}`)
	if _, err := Prepare(files, t.TempDir(), 16, "t"); err == nil || !strings.Contains(err.Error(), "the off-box backup's setting") {
		t.Errorf("a schedule without a server: %v", err)
	}
}

// The Opengear's service has its own copy of Files, in C, and refuses a backup that holds a
// file the copy lacks: one of an SLC's could then not be restored on it.
func TestFilesKnownToC(t *testing.T) {
	src, err := os.ReadFile("../../../console-c/src/settings.c")
	if err != nil {
		t.Skip("no console-c beside this tree")
	}
	_, list, _ := strings.Cut(string(src), "settings_files[SETTINGS_NFILES] = {")
	list, _, ok := strings.Cut(list, "};")
	if !ok {
		t.Fatal("console-c/src/settings.c: no list of the settings' files")
	}
	if !strings.Contains(list, `"recovery.json"`) {
		t.Skip("console-c's list is the one of before the recovery store")
	}
	var c []string
	for i, w := range strings.Split(list, `"`) {
		if i%2 == 1 {
			c = append(c, w)
		}
	}
	if !slices.Equal(c, Files) {
		t.Errorf("console-c/src/settings.c has the files\n%q, want settings.Files\n%q", c, Files)
	}
}

// A restore after which no administrator would be in force is refused, whether the users or
// the rule for the login server's rights come from the backup or are the unit's.
func TestRestoreKeepsAnAdministrator(t *testing.T) {
	users := func(names ...string) []byte { // "amy" an administrator, "-bob" a user
		var l []string
		for i, n := range names {
			role := "admin"
			if n[0] == '-' {
				n, role = n[1:], "user"
			}
			l = append(l, fmt.Sprintf(`{"name":%q,"hash":"$6$x$y","role":%q,"uid":%d}`, n, role, 2100+i))
		}
		return []byte(`{"users":[` + strings.Join(l, ",") + `]}`)
	}
	check := func(keeps string) []byte {
		return []byte(`{"mode":"tacacs","servers":["10.0.0.9:49"],"secret":"k","rights":{"on":true,"level":"use","ports":"all","except":["` + keeps + `"]}}`)
	}
	for _, c := range []struct {
		what         string
		unit, backup map[string][]byte
		ok           bool
	}{
		{what: "the users, with their rule", backup: map[string][]byte{"users.json": users("amy"), "aaa.json": check("amy")}, ok: true},
		{what: "a rule naming a user", backup: map[string][]byte{"users.json": users("amy", "-bob"), "aaa.json": check("bob")}},
		{what: "a rule naming nobody there", backup: map[string][]byte{"users.json": users("amy"), "aaa.json": check("zed")}},
		{what: "no administrator", backup: map[string][]byte{"users.json": users("-bob")}},
		{what: "users without the unit's named one", unit: map[string][]byte{"users.json": users("amy"), "aaa.json": check("amy")}, backup: map[string][]byte{"users.json": users("cid")}},
		{what: "a rule for another unit's users", unit: map[string][]byte{"users.json": users("amy")}, backup: map[string][]byte{"aaa.json": check("cid")}},
		{what: "a rule for this unit's", unit: map[string][]byte{"users.json": users("amy")}, backup: map[string][]byte{"aaa.json": check("amy")}, ok: true},
		{what: "something else, on a unit already so", unit: map[string][]byte{"users.json": users("-bob")}, backup: map[string][]byte{"notice.txt": []byte("hello\n")}, ok: true},
	} {
		dir := t.TempDir()
		for n, b := range c.unit {
			os.WriteFile(filepath.Join(dir, n), b, 0o600)
		}
		if _, err := Prepare(c.backup, dir, 16, "t"); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.what, err)
		}
	}
}

// A restore never lowers the counter of the users' uids: a user made after it must not get
// the uid of one made since the backup. All else in the file stays as it was in the backup.
func TestRestoreKeepsTheUIDCounter(t *testing.T) {
	backup := `{"users":[{"name":"amy","hash":"$6$x$y","role":"admin","uid":2000}],"next_uid":2001,"later":{"a":[1]}}`
	for _, c := range []struct {
		unit string
		next int
	}{
		{`{"users":[{"name":"amy","hash":"$6$x$y","role":"admin","uid":2000}],"next_uid":2007}`, 2007},
		{`{"users":[{"name":"amy","hash":"$6$x$y","role":"admin","uid":2009}]}`, 2010}, // from before the counter
		{`{"users":[],"next_uid":2000}`, 2001},
		{"", 2001},
		{"damaged", 2001},
	} {
		dir := t.TempDir()
		if c.unit != "" {
			os.WriteFile(filepath.Join(dir, "users.json"), []byte(c.unit), 0o600)
		}
		out, err := Prepare(map[string][]byte{"users.json": []byte(backup)}, dir, 16, "t")
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			Users []auth.User     `json:"users"`
			Next  int             `json:"next_uid"`
			Later json.RawMessage `json:"later"`
		}
		if err := json.Unmarshal(out["users.json"], &got); err != nil || got.Next != c.next || len(got.Users) != 1 || got.Users[0].UID != 2000 || len(got.Later) == 0 {
			t.Errorf("over %q: %v, %s", c.unit, err, out["users.json"])
		}
		if c.next == 2001 && string(out["users.json"]) != backup {
			t.Errorf("over %q: changed for nothing", c.unit)
		}
	}
}
