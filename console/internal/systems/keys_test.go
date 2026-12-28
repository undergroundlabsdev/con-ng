// SPDX-License-Identifier: GPL-2.0-only

package systems

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/audit"
)

// The keys in testdata/keys are throwaway keys made once with the workstation's ssh-keygen
// (and openssl, for an Ed25519 key in PKCS#8) for these tests alone; key-vectors.txt has
// their public lines and fingerprints as ssh-keygen gives them.

func testKey(t *testing.T, short string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "keys", "throwaway-test-key-"+short))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type vector struct{ file, line, fingerprint string }

func vectors(t *testing.T) []vector {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "key-vectors.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var out []vector
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || strings.HasPrefix(l, "#") {
			continue
		}
		if len(f) != 4 {
			t.Fatalf("key-vectors.txt: %q", l)
		}
		out = append(out, vector{f[0], f[1] + " " + f[2], f[3]})
	}
	return out
}

func testFingerprint(t *testing.T, short string) string {
	t.Helper()
	for _, v := range vectors(t) {
		if v.file == "throwaway-test-key-"+short {
			return v.fingerprint
		}
	}
	t.Fatalf("no vector for %s", short)
	return ""
}

// privatePieces are pieces of a PEM key's base64 (24 characters, every 12th on) that are not
// in its public half's base64: what only its private half shows.
func privatePieces(key string) []string {
	b, _ := pem.Decode([]byte(key))
	if b == nil {
		return nil
	}
	body := base64.StdEncoding.EncodeToString(b.Bytes)
	pub := ""
	if blob, err := parsePrivate(key); err == nil {
		// The public half's bytes in all three alignments of base64.
		for i := 0; i < 3; i++ {
			pub += " " + base64.StdEncoding.EncodeToString(append(make([]byte, i), blob...))
		}
	}
	var out []string
	for i := 0; i+24 <= len(body); i += 12 {
		if w := body[i : i+24]; !strings.Contains(pub, w) {
			out = append(out, w)
		}
	}
	return out
}

// privateBody is one of privatePieces.
func privateBody(key string) string {
	p := privatePieces(key)
	if len(p) == 0 {
		return "\x00no piece"
	}
	return p[len(p)/2]
}

// The public line and fingerprint, written by hand, are ssh-keygen's for every form the
// unit reads.
func TestKeyVectors(t *testing.T) {
	vs := vectors(t)
	if len(vs) < 10 {
		t.Fatalf("%d vectors", len(vs))
	}
	for _, v := range vs {
		data, err := os.ReadFile(filepath.Join("testdata", "keys", v.file))
		if err != nil {
			t.Fatal(err)
		}
		blob, err := parsePrivate(string(data))
		if err != nil {
			t.Errorf("%s: %v", v.file, err)
			continue
		}
		if got := publicLine(blob, "x"); got != v.line+" x" {
			t.Errorf("%s: public line\n%s\nwant\n%s x", v.file, got, v.line)
		}
		if got := keyFingerprint(blob); got != v.fingerprint {
			t.Errorf("%s: fingerprint %s, want %s", v.file, got, v.fingerprint)
		}
	}
}

// mpint: RFC 4253's examples.
func TestMpint(t *testing.T) {
	for _, c := range []struct {
		hex  string
		want []byte
	}{
		{"0", []byte{0, 0, 0, 0}},
		{"9a378f9b2e332a7", []byte{0, 0, 0, 8, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7}},
		{"80", []byte{0, 0, 0, 2, 0x00, 0x80}},
	} {
		x := new(big.Int)
		x.SetString(c.hex, 16)
		var b bytes.Buffer
		putMpint(&b, x)
		if !bytes.Equal(b.Bytes(), c.want) {
			t.Errorf("%s: % x, want % x", c.hex, b.Bytes(), c.want)
		}
	}
}

// Each type the unit makes (by ssh-keygen: here the stand-in, keygen_test.go): a PKCS#8
// private key whose public half is the line kept, of the type's curve or size.
func TestMakeKeyTypes(t *testing.T) {
	s, dir, lines := open(t)
	for _, typ := range MadeTypes {
		name := "k-" + typ
		job, err := s.MakeKey(name, typ, "alice")
		if err != nil || job.Name != name || job.Type != typ || job.Done || job.Started.IsZero() {
			t.Fatalf("%s: %+v %v", typ, job, err)
		}
		s.waitKeyJob()
		if j, ok := s.KeyJob(); !ok || !j.Done || j.Error != "" {
			t.Fatalf("%s: job %+v", typ, j)
		}
	}
	views := s.Keys()
	if len(views) != len(MadeTypes) {
		t.Fatalf("%d keys", len(views))
	}
	want := map[string]string{KeyECDSAP384: "ecdsa-sha2-nistp384", KeyECDSAP521: "ecdsa-sha2-nistp521",
		KeyRSA4096: "ssh-rsa", KeyRSA3072: "ssh-rsa", KeyRSA2048: "ssh-rsa"}
	for _, v := range views {
		if !v.Private || v.By != "alice" || v.Made.IsZero() || len(v.UsedBy) != 0 || !strings.HasPrefix(v.Fingerprint, "SHA256:") {
			t.Errorf("%+v", v)
		}
		f := strings.Fields(v.Public)
		if len(f) != 3 || f[0] != want[v.Type] || f[2] != v.Name {
			t.Errorf("%s: public %q", v.Name, v.Public)
		}
		_, p, _ := s.usableKey(v.Name)
		if !strings.HasPrefix(p.PEM, "-----BEGIN "+"PRIVATE KEY-----\n") {
			t.Errorf("%s: not PKCS#8: %.40q", v.Name, p.PEM)
		}
		blob, err := parsePrivate(p.PEM)
		if err != nil || publicLine(blob, v.Name) != v.Public || keyFingerprint(blob) != v.Fingerprint {
			t.Errorf("%s: the private half is not the public one's: %v", v.Name, err)
		}
		line := fmt.Sprintf("alice: key %s made (%s, %s) by alice", v.Name, v.Type, v.Fingerprint)
		if !strings.Contains(strings.Join(*lines, "\n"), line) {
			t.Errorf("no audit line %q in\n%s", line, strings.Join(*lines, "\n"))
		}
	}
	noPrivate(t, s, dir, *lines)
	// Loaded again: the same keys, with their private halves.
	s2, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := json.Marshal(s2.Keys()); string(got) != string(mustJSON(views)) {
		t.Errorf("after a load:\n%s\nwant\n%s", got, mustJSON(views))
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// noPrivate: the keys' private halves are in the secrets file alone: never in
// system-keys.json, systems.json, an audit line or the keys as the API shows them.
func noPrivate(t *testing.T, s *Store, dir string, lines []string) {
	t.Helper()
	s.mu.Lock()
	var bodies []string
	for _, p := range s.priv {
		bodies = append(bodies, privatePieces(p.PEM)...)
	}
	s.mu.Unlock()
	if len(bodies) == 0 {
		t.Fatal("no private halves to look for")
	}
	keys, _ := os.ReadFile(filepath.Join(dir, KeysFile))
	defs, _ := os.ReadFile(filepath.Join(dir, File))
	secrets, _ := os.ReadFile(filepath.Join(dir, SecretsFile))
	for what, text := range map[string]string{KeysFile: string(keys), File: string(defs), "audit": strings.Join(lines, "\n"),
		"Keys": string(mustJSON(s.Keys())), "Views": string(mustJSON(s.Views()))} {
		if strings.Contains(text, "PRIVATE KEY") {
			t.Errorf("%s holds a private key", what)
		}
		for _, b := range bodies {
			if strings.Contains(text, b) {
				t.Errorf("%s holds a private half: %q", what, b)
			}
		}
	}
	for _, b := range bodies {
		if !strings.Contains(strings.ReplaceAll(string(secrets), "\\n", ""), b) {
			t.Error("a private half is not in the secrets file")
		}
	}
	for _, f := range []string{KeysFile, SecretsFile} {
		if fi, err := os.Lstat(filepath.Join(dir, f)); err != nil || fi.Mode() != 0o600 {
			t.Errorf("%s: %v %v", f, fi, err)
		}
	}
}

func mustBlob(t *testing.T, line string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(strings.Fields(line)[1])
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// One job at a time; a second is refused with the job's text; a job's error is kept; the
// refusals of a request (name, type, taken, room) come before any job.
func TestMakeKeyRefusals(t *testing.T) {
	s, _, _ := open(t)
	gate := make(chan struct{})
	BeforeMakeKey = func() { <-gate }
	t.Cleanup(func() { BeforeMakeKey = nil })
	if _, err := s.MakeKey("one", KeyECDSAP384, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MakeKey("two", KeyECDSAP384, "alice"); err == nil || err.Error() != ErrKeyBusy {
		t.Errorf("a second job: %v", err)
	}
	if j, _ := s.KeyJob(); j.Done || j.Name != "one" {
		t.Errorf("running: %+v", j)
	}
	if _, err := s.ImportKey("ONE", testKey(t, "ecdsa-p384-pkcs8.pem"), "alice"); err == nil || err.Error() != "a key one is being made" {
		t.Errorf("a paste under the name being made: %v", err)
	}
	close(gate)
	s.waitKeyJob()
	BeforeMakeKey = nil
	for _, c := range []struct{ name, typ, want string }{
		{"", KeyECDSAP384, "the key's name: 1 to 32 letters"},
		{"a b", KeyECDSAP384, "the key's name: 1 to 32 letters"},
		{strings.Repeat("k", 33), KeyECDSAP384, "the key's name: 1 to 32 letters"},
		{"k", "ed25519", "the type: one of ecdsa-p384, ecdsa-p521, rsa-4096, rsa-3072, rsa-2048"},
		{"k", "ecdsa-p256", "the type: one of"},
		{"k", KeyImported, "the type: one of"},
		{"One", KeyECDSAP384, "there is already a key one"},
	} {
		if _, err := s.MakeKey(c.name, c.typ, "alice"); err == nil || !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("%q %q: %v", c.name, c.typ, err)
		}
	}
	for i := len(s.Keys()); i < MaxKeys; i++ {
		if _, err := s.MakeKey(fmt.Sprintf("k%d", i), KeyECDSAP384, "alice"); err != nil {
			t.Fatal(err)
		}
		s.waitKeyJob()
	}
	if _, err := s.MakeKey("seventeen", KeyECDSAP384, "alice"); err == nil || err.Error() != "the unit has 16 keys already: remove one first" {
		t.Errorf("a 17th: %v", err)
	}
	if _, err := s.ImportKey("seventeen", testKey(t, "ecdsa-p521-sec1.pem"), "alice"); err == nil || err.Error() != "the unit has 16 keys already: remove one first" {
		t.Errorf("a 17th pasted: %v", err)
	}
	// A job that fails says why, and keeps nothing.
	s2, dir2, _ := open(t)
	BeforeMakeKey = func() { os.Chmod(dir2, 0o500) }
	t.Cleanup(func() { os.Chmod(dir2, 0o700) })
	s2.MakeKey("k", KeyECDSAP384, "alice")
	s2.waitKeyJob()
	os.Chmod(dir2, 0o700)
	if j, _ := s2.KeyJob(); !j.Done || !strings.HasPrefix(j.Error, "the key was not made: ") || len(s2.Keys()) != 0 {
		t.Errorf("a failed job: %+v, %d keys", j, len(s2.Keys()))
	}
}

// A service that ends while a key is made writes nothing of it: the job is in memory only,
// and nothing is written before the key is whole.
func TestMakeKeyNothingHalfWritten(t *testing.T) {
	s, dir, _ := open(t)
	gate := make(chan struct{})
	BeforeMakeKey = func() { <-gate }
	t.Cleanup(func() { BeforeMakeKey = nil })
	s.MakeKey("k", KeyECDSAP384, "alice")
	for _, f := range []string{KeysFile, SecretsFile} {
		if _, err := os.Lstat(filepath.Join(dir, f)); err == nil {
			t.Errorf("%s written while the key is made", f)
		}
	}
	s2, err := Load(dir) // as the service started again finds it
	if err != nil || len(s2.Keys()) != 0 {
		t.Errorf("after a restart mid-job: %v %d keys", err, len(s2.Keys()))
	}
	if _, ok := s2.KeyJob(); ok {
		t.Error("a job after a restart")
	}
	close(gate)
	s.waitKeyJob()
}

// Each form a pasted key may have, and each refusal.
func TestImportKey(t *testing.T) {
	s, dir, lines := open(t)
	for _, v := range vectors(t) {
		short := strings.TrimPrefix(v.file, "throwaway-test-key-")
		name := strings.TrimSuffix(short, ".pem")
		k, err := s.ImportKey(name, testKey(t, short), "alice")
		if err != nil {
			t.Errorf("%s: %v", short, err)
			continue
		}
		if k.Type != KeyImported || k.Public != v.line+" "+name || k.Fingerprint != v.fingerprint || !k.Private {
			t.Errorf("%s: %+v", short, k)
		}
		if want := fmt.Sprintf("alice: key %s added (imported, %s)", name, v.fingerprint); (*lines)[len(*lines)-1] != want {
			t.Errorf("audit %q, want %q", (*lines)[len(*lines)-1], want)
		}
		if _, p, _ := s.usableKey(name); p.PEM != testKey(t, short) {
			t.Errorf("%s: not kept as pasted", short)
		}
	}
	noPrivate(t, s, dir, *lines)
	ec := testKey(t, "ecdsa-p384-pkcs8.pem")
	openssh := testKey(t, "ed25519-openssh")
	block, _ := pem.Decode([]byte(openssh))
	reblock := func(data []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: data}))
	}
	twoKeys := bytes.Clone(block.Bytes)
	binary.BigEndian.PutUint32(twoKeys[len("openssh-key-v1\x00")+8+8+4:], 2) // nkeys, after "none", "none", ""
	dss := opensshFile(t, "ssh-dss", []byte{0, 0, 0, 7, 's', 's', 'h', '-', 'd', 's', 's', 0, 0, 0, 1, 1})
	sk := opensshFile(t, "sk-ssh-ed25519@openssh.com", nil)
	for _, c := range []struct{ name, key, want string }{
		{"pp1", testKey(t, "ecdsa-p384-passphrase-openssh"), ErrKeyPassphrase},
		{"pp2", testKey(t, "ecdsa-p384-passphrase-sec1.pem"), ErrKeyPassphrase},
		{"pp3", testKey(t, "rsa-2048-passphrase-pkcs8.pem"), ErrKeyPassphrase},
		{"x", "not a key", "the key is not an SSH private key"},
		{"x", "", "the key is not an SSH private key"},
		{"x", ec + ec, "the key is not an SSH private key"},
		{"x", "junk\n" + ec, "the key is not an SSH private key"},
		{"x", ec + "junk", "the key is not an SSH private key"},
		{"x", strings.Replace(ec, "PRIVATE KEY", "PUBLIC KEY", 2), "the key is not an SSH private key"},
		{"x", strings.Repeat("x", MaxKey+1), "the key is too long (at most 16384 bytes)"},
		{"x", strings.Replace(ec, "PRIVATE KEY", "DSA PRIVATE KEY", 2), "the key is not an SSH private key"},
		{"x", reblock(block.Bytes[:60]), "the key is not a whole OpenSSH private key"},
		{"x", reblock(twoKeys), "the file holds more than one key: paste one"},
		{"x", reblock(dss), "the key is not of a kind the unit's client uses"},
		{"x", reblock(sk), "the key is not of a kind the unit's client uses"},
		{"x", strings.Replace(ec, "MIG2", "MIG3", 1), "the key could not be read"},
		{"a b", ec, "the key's name: 1 to 32 letters"},
		{"ECDSA-P384-PKCS8", ec, "there is already a key ecdsa-p384-pkcs8"},
		{"again", ec, "this key is on the unit already, as ecdsa-p384-pkcs8"},
	} {
		_, err := s.ImportKey(c.name, c.key, "alice")
		if err == nil || !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("%s %.30q: %v", c.name, c.key, err)
			continue
		}
		if len(c.key) > 80 && strings.Contains(err.Error(), privateBody(c.key)) {
			t.Errorf("the error quotes the key: %v", err)
		}
	}
}

// opensshFile is an unencrypted OpenSSH key file of one key of type typ with public half
// blob (nil: just the type).
func opensshFile(t *testing.T, typ string, blob []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	if blob == nil {
		putString(&b, []byte(typ))
		blob = bytes.Clone(b.Bytes())
		b.Reset()
	}
	b.WriteString("openssh-key-v1\x00")
	putString(&b, []byte("none"))
	putString(&b, []byte("none"))
	putString(&b, nil)
	b.Write([]byte{0, 0, 0, 1})
	putString(&b, blob)
	var priv bytes.Buffer
	priv.Write([]byte{1, 2, 3, 4, 1, 2, 3, 4})
	putString(&priv, []byte(typ))
	putString(&b, priv.Bytes())
	return b.Bytes()
}

// A system names its key; Set refuses one that is not here (but keeps one it already names);
// a key used is not removed (it says by which systems); Credentials gives its private half,
// or says the key is not on this unit.
func TestKeyUseAndRemove(t *testing.T) {
	s, dir, lines := open(t)
	key := testKey(t, "ecdsa-p384-pkcs8.pem")
	s.ImportKey("lab", key, "alice")
	d := good()
	d.Key = "nope"
	if err := s.Set(d, "alice"); err == nil || err.Error() != "the key nope is not on this unit: make it or paste it under Keys" {
		t.Errorf("a key not here: %v", err)
	}
	d.Key = "LAB"
	if err := s.Set(d, "alice"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Def(101); got.Key != "lab" {
		t.Errorf("the key is named %q, not by its own name", got.Key)
	}
	d3 := good()
	d3.N, d3.Name, d3.Key = 103, "edge", "lab"
	s.Set(d3, "alice")
	if (*lines)[len(*lines)-1] != "alice: system NET-C defined: edge, core-sw.example, netops, key lab" {
		t.Errorf("audit: %q", (*lines)[len(*lines)-1])
	}
	if k := s.Keys(); len(k) != 1 || fmt.Sprint(k[0].UsedBy) != "[101 103]" {
		t.Errorf("used by: %+v", k)
	}
	if err := s.RemoveKey("lab", "alice"); err == nil || err.Error() != "key lab is used by NET-A, NET-C" {
		t.Errorf("a key in use removed: %v", err)
	}
	if sec, ok, err := s.Credentials(101); !ok || err != nil || sec.Key != key || sec.Password != "" {
		t.Errorf("credentials: %v %v", ok, err)
	}
	// No longer used: removed, public half first, then its private half.
	d.Key, d3.Key = "", ""
	s.Set(d, "alice")
	s.Set(d3, "alice")
	if _, ok, _ := s.Credentials(101); ok {
		t.Error("credentials without a key or a password")
	}
	if err := s.RemoveKey("Lab", "alice"); err != nil {
		t.Fatal(err)
	}
	if (*lines)[len(*lines)-1] != "alice: key lab removed" {
		t.Errorf("audit: %q", (*lines)[len(*lines)-1])
	}
	if err := s.RemoveKey("lab", "alice"); err == nil || err.Error() != "there is no key lab" {
		t.Errorf("removed twice: %v", err)
	}
	secrets, _ := os.ReadFile(filepath.Join(dir, SecretsFile))
	if strings.Contains(string(secrets), privateBody(key)) {
		t.Error("the private half is still in the secrets file")
	}
	// A definition naming a key that is not here (systems.json restored, say) loads; its
	// connection is refused, saying so; its form may keep it.
	os.WriteFile(filepath.Join(dir, File), []byte(`{"systems":[{"n":101,"name":"core-sw","host":"h","tcp_port":22,"username":"u","ssh_off":true,"key":"gone"}]}`), 0o600)
	s2, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s2.Credentials(101); err == nil || err.Error() != "the key gone is not on this unit" {
		t.Errorf("credentials, the key not here: %v", err)
	}
	if v := s2.Views(); !v[0].KeyMissing || !v[0].NeedsCredentials {
		t.Errorf("view: %+v", v[0])
	}
	d2, _ := s2.Def(101)
	d2.Username = "other"
	if err := s2.Set(d2, "alice"); err != nil {
		t.Errorf("a definition that keeps the key it names: %v", err)
	}
}

// A restore brings system-keys.json without private halves: each key is marked as missing
// its private half until it is made again or pasted under its name; a private half on the
// unit pairs only with the public half that is its own.
func TestRestoreKeysWithoutPrivate(t *testing.T) {
	src, srcDir, _ := open(t)
	src.ImportKey("lab", testKey(t, "ecdsa-p384-pkcs8.pem"), "alice")
	src.ImportKey("old", testKey(t, "rsa-2048-pkcs1.pem"), "alice")
	d := good()
	d.Key = "lab"
	src.Set(d, "alice")
	backup := map[string][]byte{}
	for _, f := range []string{File, KeysFile} {
		backup[f], _ = os.ReadFile(filepath.Join(srcDir, f))
	}
	// Restored on another unit, whose secrets file has a private half named "old" that is
	// another key.
	dst, dstDir, _ := open(t)
	dst.ImportKey("old", testKey(t, "ecdsa-p521-sec1.pem"), "bob")
	for f, b := range backup {
		os.WriteFile(filepath.Join(dstDir, f), b, 0o600)
	}
	s, err := Load(dstDir)
	if err != nil {
		t.Fatal(err)
	}
	fakeKeygen(t, s)
	for _, k := range s.Keys() {
		if k.Private {
			t.Errorf("%s: a private half after the restore", k.Name)
		}
	}
	if v := s.Views(); !v[0].KeyMissing || !v[0].NeedsCredentials {
		t.Errorf("view: %+v", v[0])
	}
	if _, _, err := s.Credentials(101); err == nil || err.Error() != "the key lab is not on this unit" {
		t.Errorf("credentials: %v", err)
	}
	// Its form cannot choose a key without its private half.
	d3 := good()
	d3.N, d3.Name, d3.Key = 103, "edge", "old"
	if err := s.Set(d3, "alice"); err == nil {
		t.Error("a key without its private half chosen")
	}
	// Pasted again under its name: whole.
	if _, err := s.ImportKey("lab", testKey(t, "ecdsa-p384-pkcs8.pem"), "alice"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Credentials(101); err != nil {
		t.Errorf("after the paste: %v", err)
	}
	// Made again under its name: a new key, whole.
	if _, err := s.MakeKey("OLD", KeyECDSAP384, "alice"); err != nil {
		t.Fatal(err)
	}
	s.waitKeyJob()
	keys := s.Keys()
	if len(keys) != 2 || keys[1].Name != "OLD" || keys[1].Type != KeyECDSAP384 || !keys[1].Private {
		t.Errorf("made again: %+v", keys)
	}
}

// The one-time move: a key pasted into a system's secret (before the key store) becomes a
// named key NET-X-key (made unique), the definition names it, the secrets file loses the
// pasted field; once, with an audit line. A move cut short is finished, not repeated.
func TestMovePastedKeys(t *testing.T) {
	dir := t.TempDir()
	ec, rsaKey := testKey(t, "ecdsa-p384-openssh"), testKey(t, "rsa-2048-pkcs1.pem")
	defs := `{"systems":[
{"n":101,"name":"a","host":"h1","tcp_port":22,"username":"u","ssh_off":true},
{"n":102,"name":"b","host":"h2","tcp_port":22,"username":"u","ssh_off":true},
{"n":103,"name":"c","host":"h3","tcp_port":22,"username":"u","ssh_off":true},
{"n":104,"name":"d","host":"h4","tcp_port":22,"username":"u","ssh_off":true}]}`
	secrets := map[string]any{"systems": map[string]any{
		"101": map[string]any{"password": "pw", "key": ec, "host": "h1", "tcp_port": 22, "username": "u"},
		"102": map[string]any{"key": rsaKey, "host": "h2", "tcp_port": 22, "username": "u"},
		"103": map[string]any{"key": "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n", "host": "h3", "tcp_port": 22, "username": "u"},
		"104": map[string]any{"key": ec, "host": "elsewhere", "tcp_port": 22, "username": "u"},
	}}
	os.WriteFile(filepath.Join(dir, File), []byte(defs), 0o600)
	os.WriteFile(filepath.Join(dir, SecretsFile), mustJSON(secrets), 0o600)
	// A key NET-A-key is there already (another key): the moved one is NET-A-key-2.
	os.WriteFile(filepath.Join(dir, KeysFile), mustJSON(keysFile{Keys: []Key{keyOf(t, "NET-A-key", testKey(t, "ed25519-openssh"))}}), 0o600)
	var lines []string
	s, err := openPlain(dir, func(by, text string) { lines = append(lines, by+": "+text) })
	if err != nil {
		t.Fatal(err)
	}
	fpEC, fpRSA := testFingerprint(t, "ecdsa-p384-openssh"), testFingerprint(t, "rsa-2048-pkcs1.pem")
	want := []string{
		"-: system NET-A's saved key moved to the keys as NET-A-key-2 (imported, " + fpEC + ")",
		"-: system NET-B's saved key moved to the keys as NET-B-key (imported, " + fpRSA + ")",
		"-: system NET-C's saved key was not moved to the keys, and is removed: the key is not a whole OpenSSH private key",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("audit:\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	for n, k := range map[int]string{101: "NET-A-key-2", 102: "NET-B-key", 103: "", 104: ""} {
		if d, _ := s.Def(n); d.Key != k {
			t.Errorf("%d names %q, want %q", n, d.Key, k)
		}
	}
	if sec, ok, err := s.Credentials(101); !ok || err != nil || sec.Key != ec || sec.Password != "pw" {
		t.Errorf("101's credentials: %v %v", ok, err)
	}
	if sec, _, _ := s.Credentials(102); sec.Key != rsaKey {
		t.Error("102's key")
	}
	data, _ := os.ReadFile(filepath.Join(dir, SecretsFile))
	var f struct {
		Systems map[string]map[string]any `json:"systems"`
	}
	json.Unmarshal(data, &f)
	for n, sec := range f.Systems {
		if _, has := sec["key"]; has {
			t.Errorf("%s still has a pasted key", n)
		}
	}
	if strings.Contains(string(data), "AAAA\\n") {
		t.Error("the unreadable key is still in the file")
	}
	if _, kept := f.Systems["104"]; kept {
		t.Error("a secret saved for another host was kept") // as before the key store
	}
	noPrivate(t, s, dir, lines)
	// Once: opened again, nothing moves.
	lines = nil
	if _, err := openPlain(dir, func(by, text string) { lines = append(lines, text) }); err != nil || len(lines) != 0 {
		t.Errorf("opened again: %v %v", err, lines)
	}

	// Cut short after the public halves and the definitions: finished, the same key.
	dir2 := t.TempDir()
	os.WriteFile(filepath.Join(dir2, File), []byte(`{"systems":[{"n":101,"name":"a","host":"h1","tcp_port":22,"username":"u","ssh_off":true,"key":"NET-A-key"}]}`), 0o600)
	os.WriteFile(filepath.Join(dir2, KeysFile), mustJSON(keysFile{Keys: []Key{keyOf(t, "NET-A-key", ec)}}), 0o600)
	os.WriteFile(filepath.Join(dir2, SecretsFile), mustJSON(map[string]any{"systems": map[string]any{
		"101": map[string]any{"key": ec, "host": "h1", "tcp_port": 22, "username": "u"}}}), 0o600)
	s2, err := openPlain(dir2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if k := s2.Keys(); len(k) != 1 || k[0].Name != "NET-A-key" || !k[0].Private {
		t.Errorf("after a move cut short: %+v", k)
	}
	if d, _ := s2.Def(101); d.Key != "NET-A-key" {
		t.Errorf("names %q", d.Key)
	}
}

// keyOf is a key's public description from its private half.
func keyOf(t *testing.T, name, private string) Key {
	t.Helper()
	blob, err := parsePrivate(private)
	if err != nil {
		t.Fatal(err)
	}
	return Key{Name: name, Type: KeyImported, Public: publicLine(blob, name), Fingerprint: keyFingerprint(blob), By: "-"}
}

// system-keys.json is read as systems.json is: a file others may read, or one with a key
// that is not one, or more than MaxKeys, is refused; its private halves file is the secrets
// file, with its checks.
func TestKeysFileChecks(t *testing.T) {
	good := keyOf(t, "lab", testKey(t, "ecdsa-p384-pkcs8.pem"))
	for what, c := range map[string]struct {
		keys []Key
		mode os.FileMode
		want string
	}{
		"mode":        {[]Key{good}, 0o644, "can be read by others"},
		"name":        {[]Key{func() Key { k := good; k.Name = "a b"; return k }()}, 0o600, "the key's name"},
		"line":        {[]Key{func() Key { k := good; k.Public = "ssh-rsa AAAA lab"; return k }()}, 0o600, "not one SSH key"},
		"comment":     {[]Key{func() Key { k := good; k.Public = strings.Replace(k.Public, " lab", " other", 1); return k }()}, 0o600, "not TYPE KEY NAME"},
		"fingerprint": {[]Key{func() Key { k := good; k.Fingerprint = "SHA256:x"; return k }()}, 0o600, "its fingerprint"},
		"type":        {[]Key{func() Key { k := good; k.Type = KeyRSA4096; return k }()}, 0o600, "does not match its key"},
		"twice": {[]Key{good, func() Key {
			k := good
			k.Name = "LAB"
			k.Public = strings.Replace(k.Public, " lab", " LAB", 1)
			return k
		}()}, 0o600, "have one name"},
		"many": {func() []Key {
			var ks []Key
			for i := 0; i <= MaxKeys; i++ {
				k := good
				k.Name = fmt.Sprintf("k%d", i)
				k.Public = strings.Replace(k.Public, " lab", " "+k.Name, 1)
				ks = append(ks, k)
			}
			return ks
		}(), 0o600, "17 keys; at most 16"},
	} {
		dir := t.TempDir()
		p := filepath.Join(dir, KeysFile)
		os.WriteFile(p, mustJSON(keysFile{Keys: c.keys}), c.mode)
		os.Chmod(p, c.mode)
		if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", what, err)
		}
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, KeysFile), mustJSON(keysFile{Keys: []Key{good}}), 0o600)
	os.WriteFile(filepath.Join(dir, SecretsFile), []byte(`{"systems":{},"keys":{"lab":{"private_key":"","fingerprint":"x"}}}`), 0o600)
	if _, err := Load(dir); err == nil || strings.Contains(err.Error(), "PRIVATE") {
		t.Errorf("a bad private half: %v", err)
	}
}

// Every change of the keys calls the change hook; a refused one does not; a Broken store
// refuses them all.
func TestKeysOnChangeAndBroken(t *testing.T) {
	s, _, _ := open(t)
	calls := 0
	s.OnChange(func() { calls++; s.Keys() })
	s.ImportKey("a", testKey(t, "ecdsa-p384-pkcs8.pem"), "alice")
	s.ImportKey("b", "not a key", "alice")
	s.MakeKey("c", KeyRSA2048, "alice")
	s.waitKeyJob()
	s.RemoveKey("a", "alice")
	s.RemoveKey("a", "alice")
	if calls != 3 {
		t.Errorf("%d calls, want 3", calls)
	}
	why := errors.New("system-keys.json: damaged")
	b := Broken(why)
	_, e1 := b.MakeKey("x", KeyECDSAP384, "alice")
	_, e2 := b.ImportKey("x", testKey(t, "ecdsa-p384-pkcs8.pem"), "alice")
	e3 := b.RemoveKey("x", "alice")
	for _, err := range []error{e1, e2, e3} {
		if err == nil || !strings.Contains(err.Error(), why.Error()) {
			t.Errorf("Broken: %v", err)
		}
	}
	if len(b.Keys()) != 0 {
		t.Error("Broken has keys")
	}
}

// An OpenSSH-format key whose private section's public fields are not its public section's
// (a damaged or doctored file) is refused: Ed25519's pk, ECDSA's point, RSA's modulus.
func TestImportKeyHalvesDisagree(t *testing.T) {
	s, _, _ := open(t)
	for _, short := range []string{"ed25519-openssh", "ecdsa-p384-openssh", "rsa-2048-openssh"} {
		b, _ := pem.Decode([]byte(testKey(t, short)))
		blob, err := opensshPublic(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		// The last 16 bytes of the public half are its key's (pk, the point, the modulus);
		// the private section repeats them after the public section (its second copy; an
		// Ed25519 secret key holds a third): changed there alone.
		data := bytes.Clone(b.Bytes)
		needle := blob[len(blob)-16:]
		first := bytes.Index(data, needle)
		next := bytes.Index(data[first+1:], needle)
		if first < 0 || next < 0 {
			t.Fatalf("%s: the private section's copy not found", short)
		}
		data[first+1+next+3] ^= 0x01
		bad := string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: data}))
		if _, err := s.ImportKey("x", bad, "alice"); err == nil || err.Error() != "the key's two halves do not match: it is damaged" {
			t.Errorf("%s with halves that disagree: %v", short, err)
		}
	}
}

// A pasted key is kept from its BEGIN line on, with one line break at its end (OpenSSH reads
// its own form only from the BEGIN marker).
func TestImportKeyTrimmed(t *testing.T) {
	s, _, _ := open(t)
	key := testKey(t, "ed25519-openssh")
	if _, err := s.ImportKey("k", "\n  \t\n"+strings.TrimRight(key, "\n")+"\n\n \n", "alice"); err != nil {
		t.Fatal(err)
	}
	_, p, _ := s.usableKey("k")
	if !strings.HasPrefix(p.PEM, "-----BEGIN OPENSSH "+"PRIVATE KEY-----") || !strings.HasSuffix(p.PEM, "-----END OPENSSH PRIVATE KEY-----\n") {
		t.Errorf("kept as %q…%q", p.PEM[:20], p.PEM[len(p.PEM)-20:])
	}
}

// Open writes the secrets file again when it held a pasted key that is not moved (a secret
// no longer bound to its definition, dropped as before), so that its bytes do not stay on
// the disk; and when it held private halves that pair with no key of the list, each said in
// one audit line, never with private material.
func TestOpenCleansSecretsFile(t *testing.T) {
	dir := t.TempDir()
	ec := testKey(t, "ecdsa-p384-openssh")
	os.WriteFile(filepath.Join(dir, File), []byte(`{"systems":[{"n":104,"name":"d","host":"h4","tcp_port":22,"username":"u","ssh_off":true}]}`), 0o600)
	os.WriteFile(filepath.Join(dir, SecretsFile), mustJSON(map[string]any{"systems": map[string]any{
		"104": map[string]any{"key": ec, "host": "elsewhere", "tcp_port": 22, "username": "u"}}}), 0o600)
	var lines []string
	if _, err := openPlain(dir, func(by, text string) { lines = append(lines, text) }); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, SecretsFile))
	if strings.Contains(strings.ReplaceAll(string(data), "\\n", ""), privateBody(ec)) {
		t.Error("the dropped pasted key is still in the secrets file")
	}
	// Private halves with no key of theirs in the list (another key under the name; no name).
	dir2 := t.TempDir()
	lab, other := testKey(t, "ecdsa-p384-pkcs8.pem"), testKey(t, "ecdsa-p521-sec1.pem")
	os.WriteFile(filepath.Join(dir2, KeysFile), mustJSON(keysFile{Keys: []Key{keyOf(t, "lab", lab)}}), 0o600)
	os.WriteFile(filepath.Join(dir2, SecretsFile), mustJSON(map[string]any{"systems": map[string]any{}, "keys": map[string]any{
		"lab":  map[string]any{"private_key": other, "fingerprint": testFingerprint(t, "ecdsa-p521-sec1.pem")},
		"gone": map[string]any{"private_key": lab, "fingerprint": testFingerprint(t, "ecdsa-p384-pkcs8.pem")},
	}}), 0o600)
	lines = nil
	s, err := openPlain(dir2, func(by, text string) { lines = append(lines, by+": "+text) })
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"-: key gone: its private half no longer matches a key in the list and is removed",
		"-: key lab: its private half no longer matches a key in the list and is removed"}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("audit:\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	data, _ = os.ReadFile(filepath.Join(dir2, SecretsFile))
	for _, k := range []string{lab, other} {
		if strings.Contains(strings.ReplaceAll(string(data), "\\n", ""), privateBody(k)) {
			t.Error("an unpaired private half is still in the secrets file")
		}
	}
	if k := s.Keys(); len(k) != 1 || k[0].Private {
		t.Errorf("keys: %+v", k)
	}
	// Opened again: nothing more to say.
	lines = nil
	if _, err := openPlain(dir2, func(by, text string) { lines = append(lines, text) }); err != nil || len(lines) != 0 {
		t.Errorf("opened again: %v %v", err, lines)
	}
}

// The key being made holds its place among the 16 while it is made: with 15 keys and a job
// running, a paste is refused with the limit's text.
func TestKeyJobHoldsItsPlace(t *testing.T) {
	s, _, _ := open(t)
	for i := 0; i < MaxKeys-1; i++ {
		if _, err := s.MakeKey(fmt.Sprintf("k%d", i), KeyECDSAP384, "alice"); err != nil {
			t.Fatal(err)
		}
		s.waitKeyJob()
	}
	gate := make(chan struct{})
	BeforeMakeKey = func() { <-gate }
	t.Cleanup(func() { BeforeMakeKey = nil })
	if _, err := s.MakeKey("sixteenth", KeyECDSAP384, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportKey("pasted", testKey(t, "ecdsa-p521-sec1.pem"), "alice"); err == nil || err.Error() != "the unit has 16 keys already: remove one first" {
		t.Errorf("a paste while the 16th is made: %v", err)
	}
	close(gate)
	s.waitKeyJob()
	if j, _ := s.KeyJob(); j.Error != "" || len(s.Keys()) != MaxKeys {
		t.Errorf("the 16th: %+v, %d keys", j, len(s.Keys()))
	}
}

// openPlain is OpenMarked with the lines' texts alone (tests).
func openPlain(dir string, record func(by, text string)) (*Store, error) {
	return OpenMarked(dir, func(by, text string, _ audit.Mark) {
		if record != nil {
			record(by, text)
		}
	})
}
