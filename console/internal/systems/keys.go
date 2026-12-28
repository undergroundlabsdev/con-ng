// SPDX-License-Identifier: GPL-2.0-only

package systems

// The key store: named SSH keys the systems log in with (Settings › Systems › Keys), each
// made on the unit or pasted, and chosen by name in a system's definition (Def.Key).
//
// The public halves are kept in system-keys.json (in the settings backup: names and public
// keys survive a restore). The private halves are kept in the systems' secrets file
// (systems-secrets.json, "keys"), beside the passwords: 0600, the service's own, never in a
// backup, an answer, a log or an audit line, removed by a full factory reset; each with the
// fingerprint of its public half, so that a private half pairs only with the public key it
// belongs to (a restored system-keys.json that names another key under the same name finds
// its private half missing, and the key is not used).
//
// The keys the unit makes are made by the image's ssh-keygen (keygen.go), as PKCS#8 PEM
// ("PRIVATE KEY"), which the unit's OpenSSH client, built with OpenSSL, reads; the service
// reads them as it reads a pasted key, and writes their public lines by hand in SSH's wire
// form (RFC 4253 strings and mpints, RFC 5656 for the curves). A pasted key is kept as it was
// pasted, from its BEGIN line.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/safefile"
)

// KeysFile is the keys' public halves, in the service's state directory.
const KeysFile = "system-keys.json"

// MaxKeys is the most keys the unit keeps.
const MaxKeys = 16

// The keys' types: those the unit makes, and a pasted key's.
const (
	KeyECDSAP384 = "ecdsa-p384"
	KeyECDSAP521 = "ecdsa-p521"
	KeyRSA4096   = "rsa-4096"
	KeyRSA3072   = "rsa-3072"
	KeyRSA2048   = "rsa-2048"
	KeyImported  = "imported"
)

// MadeTypes are the types the unit makes, in the page's order (the first is its choice).
var MadeTypes = []string{KeyECDSAP384, KeyECDSAP521, KeyRSA4096, KeyRSA3072, KeyRSA2048}

// What the people are told.
const (
	ErrKeyBusy       = "a key is being made: try again when it is done"
	ErrKeyPassphrase = "a key with a passphrase cannot be used: the unit logs in unattended"
)

// Key is a named key's public description: never its private half.
type Key struct {
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	Public      string    `json:"public"`      // "ecdsa-sha2-nistp384 AAAA... NAME", as authorized_keys takes it
	Fingerprint string    `json:"fingerprint"` // OpenSSH's: "SHA256:..."
	Made        time.Time `json:"made"`
	By          string    `json:"by"`
}

// KeyView is a key as the API shows it.
type KeyView struct {
	Key
	Private bool  `json:"private"` // its private half is on this unit
	UsedBy  []int `json:"used_by"` // the systems that log in with it, by number
}

// KeyJob is the making of a key, off the request that asked for it: one at a time. A
// service that ends while one runs simply loses it (nothing is written before it is done).
type KeyJob struct {
	Name    string    `json:"name"`
	Type    string    `json:"type"`
	By      string    `json:"by"`
	Started time.Time `json:"started"`
	Done    bool      `json:"done"`
	Error   string    `json:"error,omitempty"`
}

// privateKey is a key's private half as the secrets file keeps it.
type privateKey struct {
	PEM         string `json:"private_key"`
	Fingerprint string `json:"fingerprint"` // its public half's: it pairs only with that
	why         string // of a lost one: why it cannot be read
}

type keysFile struct {
	Keys []Key `json:"keys"`
}

var keyNow = time.Now

// BeforeMakeKey, if set, is called by a job before it makes its key (tests only).
var BeforeMakeKey func()

// --- SSH's wire form, by hand ---

func putString(b *bytes.Buffer, s []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(s)))
	b.Write(n[:])
	b.Write(s)
}

// putMpint writes a non-negative number as RFC 4253's mpint: big-endian, no needless
// leading zero, one where the top bit is set (so that it is not read as negative); zero is
// the empty string.
func putMpint(b *bytes.Buffer, x *big.Int) {
	m := x.Bytes()
	if len(m) > 0 && m[0]&0x80 != 0 {
		m = append([]byte{0}, m...)
	}
	putString(b, m)
}

// wire reads SSH's wire form.
type wire struct {
	b   []byte
	bad bool
}

func (w *wire) uint32() uint32 {
	if len(w.b) < 4 {
		w.bad = true
		return 0
	}
	n := binary.BigEndian.Uint32(w.b)
	w.b = w.b[4:]
	return n
}

func (w *wire) string() []byte {
	n := w.uint32()
	if w.bad || uint64(n) > uint64(len(w.b)) {
		w.bad = true
		return nil
	}
	s := w.b[:n]
	w.b = w.b[n:]
	return s
}

// curveInfo is a curve by SSH's names for it.
type curveInfo struct {
	ssh, id string
	curve   elliptic.Curve
	point   int // an uncompressed point's length
}

var curves = []curveInfo{
	{"ecdsa-sha2-nistp256", "nistp256", elliptic.P256(), 65},
	{"ecdsa-sha2-nistp384", "nistp384", elliptic.P384(), 97},
	{"ecdsa-sha2-nistp521", "nistp521", elliptic.P521(), 133},
}

// publicBlob is a public key in SSH's wire form.
func publicBlob(pub any) ([]byte, error) {
	var b bytes.Buffer
	switch k := pub.(type) {
	case *rsa.PublicKey:
		putString(&b, []byte("ssh-rsa"))
		putMpint(&b, big.NewInt(int64(k.E)))
		putMpint(&b, k.N)
	case *ecdsa.PublicKey:
		for _, c := range curves {
			if k.Curve == c.curve {
				point, err := k.Bytes()
				if err != nil {
					return nil, errors.New("the key's public point is not valid")
				}
				putString(&b, []byte(c.ssh))
				putString(&b, []byte(c.id))
				putString(&b, point)
				return b.Bytes(), nil
			}
		}
		return nil, errNotUsable
	case ed25519.PublicKey:
		putString(&b, []byte("ssh-ed25519"))
		putString(&b, k)
	default:
		return nil, errNotUsable
	}
	return b.Bytes(), nil
}

var errNotUsable = errors.New("the key is not of a kind the unit's client uses: RSA, ECDSA P-256, P-384 or P-521, or Ed25519")

// blobType checks a public key in SSH's wire form, and gives its type.
func blobType(blob []byte) (string, error) {
	bad := errors.New("the key's public half is not one SSH key")
	w := &wire{b: blob}
	typ := string(w.string())
	switch typ {
	case "ssh-rsa":
		e, n := w.string(), w.string()
		if len(e) == 0 || len(n) == 0 || e[0]&0x80 != 0 || n[0]&0x80 != 0 {
			return "", bad
		}
	case "ssh-ed25519":
		if len(w.string()) != ed25519.PublicKeySize {
			return "", bad
		}
	default:
		i := slices.IndexFunc(curves, func(c curveInfo) bool { return c.ssh == typ })
		if i < 0 {
			if w.bad {
				return "", bad
			}
			return "", errNotUsable
		}
		c := curves[i]
		id, point := w.string(), w.string()
		if string(id) != c.id || len(point) != c.point {
			return "", bad
		}
		if _, err := ecdsa.ParseUncompressedPublicKey(c.curve, point); err != nil {
			return "", bad
		}
	}
	if w.bad || len(w.b) != 0 {
		return "", bad
	}
	return typ, nil
}

// keyFingerprint is OpenSSH's SHA-256 fingerprint of a public key in SSH's wire form.
func keyFingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// publicLine is the public key's line, as authorized_keys takes it, with the key's name.
func publicLine(blob []byte, name string) string {
	typ, _ := blobType(blob)
	return typ + " " + base64.StdEncoding.EncodeToString(blob) + " " + name
}

// --- private halves ---

// parsePrivate checks a pasted private key (one PEM block and nothing else; unencrypted;
// RSA, ECDSA P-256, P-384 or P-521, or Ed25519; in PKCS#8, the traditional PEM forms, or
// OpenSSH's own) and gives its public half in SSH's wire form. Its errors never quote it.
func parsePrivate(text string) ([]byte, error) {
	notKey := errors.New("the key is not an SSH private key: one key, in PEM, as ssh-keygen writes it")
	if len(text) > MaxKey {
		return nil, fmt.Errorf("the key is too long (at most %d bytes)", MaxKey)
	}
	at := strings.Index(text, "-----BEGIN")
	if at < 0 || strings.TrimSpace(text[:at]) != "" {
		return nil, notKey
	}
	b, rest := pem.Decode([]byte(text))
	if b == nil || !strings.HasSuffix(b.Type, "PRIVATE KEY") || len(bytes.TrimSpace(rest)) != 0 {
		return nil, notKey
	}
	if b.Type == "ENCRYPTED PRIVATE KEY" || b.Headers["Proc-Type"] != "" || b.Headers["DEK-Info"] != "" {
		return nil, errors.New(ErrKeyPassphrase)
	}
	unreadable := errors.New("the key could not be read: it is damaged, or not of a kind the unit's client uses (RSA, ECDSA P-256, P-384 or P-521, or Ed25519)")
	var pub any
	switch b.Type {
	case "OPENSSH PRIVATE KEY":
		return opensshPublic(b.Bytes)
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(b.Bytes)
		if err != nil {
			return nil, unreadable
		}
		pub = &k.PublicKey
	case "EC PRIVATE KEY":
		k, err := x509.ParseECPrivateKey(b.Bytes)
		if err != nil {
			return nil, unreadable
		}
		pub = &k.PublicKey
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
		if err != nil {
			return nil, unreadable
		}
		switch k := k.(type) {
		case *rsa.PrivateKey:
			pub = &k.PublicKey
		case *ecdsa.PrivateKey:
			pub = &k.PublicKey
		case ed25519.PrivateKey:
			pub = k.Public()
		default:
			return nil, errNotUsable
		}
	default:
		return nil, notKey
	}
	return publicBlob(pub)
}

// keyText is a pasted key as it is kept: from its BEGIN line on (OpenSSH reads its own form
// only from there), with one line break at its end.
func keyText(text string) string {
	if at := strings.Index(text, "-----BEGIN"); at > 0 {
		text = text[at:]
	}
	return strings.TrimRight(text, " \t\r\n") + "\n"
}

// opensshPublic reads the public half of a key in OpenSSH's own form (PROTOCOL.key): its
// unencrypted public section, checked against the private section's own key type.
func opensshPublic(data []byte) ([]byte, error) {
	const magic = "openssh-key-v1\x00"
	bad := errors.New("the key is not a whole OpenSSH private key")
	if !bytes.HasPrefix(data, []byte(magic)) {
		return nil, bad
	}
	w := &wire{b: data[len(magic):]}
	cipher, kdf, _ := string(w.string()), string(w.string()), w.string()
	n := w.uint32()
	if w.bad {
		return nil, bad
	}
	if cipher != "none" || kdf != "none" {
		return nil, errors.New(ErrKeyPassphrase)
	}
	if n != 1 {
		return nil, errors.New("the file holds more than one key: paste one")
	}
	blob := w.string()
	priv := &wire{b: w.string()}
	if w.bad || len(w.b) != 0 {
		return nil, bad
	}
	typ, err := blobType(blob)
	if err != nil {
		return nil, err
	}
	// The private section, unencrypted: two equal check numbers, then the key, of the
	// public half's type, its public fields first, in the clear: they must be the public
	// half's (Ed25519: pk; ECDSA: the curve and the point; RSA: n, then e).
	c1, c2 := priv.uint32(), priv.uint32()
	if priv.bad || c1 != c2 || string(priv.string()) != typ || priv.bad {
		return nil, bad
	}
	pub := &wire{b: blob}
	pub.string()
	var same bool
	switch typ {
	case "ssh-rsa":
		e, n := pub.string(), pub.string()
		pn, pe := priv.string(), priv.string()
		same = bytes.Equal(n, pn) && bytes.Equal(e, pe)
	case "ssh-ed25519":
		// pk, then the secret key, seed and pk: both copies the public half's.
		pk, ppk, sk := pub.string(), priv.string(), priv.string()
		same = bytes.Equal(pk, ppk) && len(sk) == 64 && bytes.Equal(sk[32:], pk)
	default:
		id, q := pub.string(), pub.string()
		same = bytes.Equal(id, priv.string()) && bytes.Equal(q, priv.string())
	}
	if !same || priv.bad {
		return nil, errors.New("the key's two halves do not match: it is damaged")
	}
	return slices.Clone(blob), nil
}

// --- names and the files ---

// checkKeyName: the ports' name rules.
func checkKeyName(name string) error {
	if name == "" || !portcfg.ValidName(name) {
		return fmt.Errorf("the key's name: 1 to 32 letters, digits, '.', '-' and '_' (not %q)", name)
	}
	return nil
}

// typeOfBlob is the key type a made key's public half must have.
var typeOfBlob = map[string]string{KeyECDSAP384: "ecdsa-sha2-nistp384", KeyECDSAP521: "ecdsa-sha2-nistp521",
	KeyRSA4096: "ssh-rsa", KeyRSA3072: "ssh-rsa", KeyRSA2048: "ssh-rsa"}

// checkKeyEntry checks one key's public description, as read or about to be written.
func checkKeyEntry(k Key) error {
	if err := checkKeyName(k.Name); err != nil {
		return err
	}
	f := strings.Fields(k.Public)
	if len(f) != 3 || f[2] != k.Name {
		return fmt.Errorf("key %s: its public line is not TYPE KEY NAME", k.Name)
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return fmt.Errorf("key %s: its public line is not base64", k.Name)
	}
	typ, err := blobType(blob)
	if err != nil || typ != f[0] {
		return fmt.Errorf("key %s: its public line is not one SSH key", k.Name)
	}
	if want, made := typeOfBlob[k.Type]; made && want != typ || !made && k.Type != KeyImported {
		return fmt.Errorf("key %s: type %q does not match its key (%s)", k.Name, k.Type, typ)
	}
	if k.Fingerprint != keyFingerprint(blob) {
		return fmt.Errorf("key %s: its fingerprint is not its key's", k.Name)
	}
	if len(k.By) > 64 || hasControl(k.By) {
		return fmt.Errorf("key %s: who made it is not a user name", k.Name)
	}
	return nil
}

func readKeys(path string) (map[string]Key, error) {
	keys := map[string]Key{}
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return keys, nil
	}
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s can be read by others (mode %04o); want 0600", path, fi.Mode().Perm())
	}
	data, err := safefile.Read(path)
	if err != nil {
		return nil, err
	}
	var f keysFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(f.Keys) > MaxKeys {
		return nil, fmt.Errorf("%s: %d keys; at most %d", path, len(f.Keys), MaxKeys)
	}
	for _, k := range f.Keys {
		if err := checkKeyEntry(k); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if o, ok := findKey(keys, k.Name); ok {
			return nil, fmt.Errorf("%s: keys %s and %s have one name", path, o.Name, k.Name)
		}
		keys[k.Name] = k
	}
	return keys, nil
}

// findKey is the key named name, the letter case aside.
func findKey(keys map[string]Key, name string) (Key, bool) {
	for n, k := range keys {
		if strings.EqualFold(n, name) {
			return k, true
		}
	}
	return Key{}, false
}

func (s *Store) writeKeys(keys map[string]Key) error {
	f := keysFile{Keys: slices.SortedFunc(maps.Values(keys), func(a, b Key) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return safefile.Write(filepath.Join(s.dir, KeysFile), append(data, '\n'), 0o600)
}

// pair keeps the private halves that belong to a key of keys: the same name and the
// fingerprint of its public half; dropped are the names of the others, sorted.
func pair(keys map[string]Key, priv map[string]privateKey) (map[string]privateKey, []string) {
	out := map[string]privateKey{}
	var dropped []string
	for n, p := range priv {
		if k, ok := keys[n]; ok && k.Fingerprint == p.Fingerprint {
			out[n] = p
		} else {
			dropped = append(dropped, n)
		}
	}
	slices.Sort(dropped)
	return out, dropped
}

// --- the store's keys ---

// usedBy is the systems whose definitions name key name, by number. Called with s.mu held.
func (s *Store) usedBy(name string) []int {
	var out []int
	for _, n := range sortedNumbers(s.defs) {
		if d := s.defs[n]; d.Key != "" && strings.EqualFold(d.Key, name) {
			out = append(out, n)
		}
	}
	return out
}

// Keys is the keys as the API shows them, by name.
func (s *Store) Keys() []KeyView {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]KeyView, 0, len(s.keys))
	for _, k := range s.keys {
		_, private := s.priv[k.Name]
		used := s.usedBy(k.Name)
		if used == nil {
			used = []int{}
		}
		out = append(out, KeyView{Key: k, Private: private, UsedBy: used})
	}
	slices.SortFunc(out, func(a, b KeyView) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out
}

// KeyJob is the key being made, or the last one made since the service started; false if
// none.
func (s *Store) KeyJob() (KeyJob, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.job == nil {
		return KeyJob{}, false
	}
	return *s.job, true
}

// usableKey is the key named name whose private half is here. Called with s.mu held.
func (s *Store) usableKey(name string) (Key, privateKey, bool) {
	k, ok := findKey(s.keys, name)
	if !ok {
		return Key{}, privateKey{}, false
	}
	p, ok := s.priv[k.Name]
	return k, p, ok
}

// KeyFingerprint is the fingerprint of key name if its private half is here; "" if not.
func (s *Store) KeyFingerprint(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k, _, ok := s.usableKey(name); ok {
		return k.Fingerprint
	}
	return ""
}

// keyFree says whether a key named name may be added (made or pasted): there is no such
// key, or only its public half (which the new key replaces), and it is not the name of the
// key being made; and whether there is room, the key being made holding its place. self is
// the job asking (nil for a paste or a request): it does not count against itself. Called
// with s.mu held.
func (s *Store) keyFree(name string, self *KeyJob) error {
	if err := checkKeyName(name); err != nil {
		return err
	}
	running := s.job != nil && !s.job.Done && s.job != self
	if running && strings.EqualFold(s.job.Name, name) {
		return fmt.Errorf("a key %s is being made", s.job.Name)
	}
	if strings.EqualFold(name, "job") {
		return errors.New(`the name "job" is kept for the key being made`)
	}
	old, had := findKey(s.keys, name)
	if had {
		if _, private := s.priv[old.Name]; private {
			return fmt.Errorf("there is already a key %s", old.Name)
		}
	}
	count := len(s.keys)
	if running {
		if _, replaces := findKey(s.keys, s.job.Name); !replaces {
			count++
		}
	}
	if !had && count >= MaxKeys {
		return fmt.Errorf("the unit has %d keys already: remove one first", MaxKeys)
	}
	return nil
}

// addKey keeps a key: its private half first (alone, never used until its public half is
// written), then its public half, replacing one of the same name without a private half.
// The definitions that named that one by another letter case are left as they are (a name
// is found without regard to case). self is the job keeping it (nil: a paste). Called with
// s.mu held.
func (s *Store) addKey(k Key, p privateKey, self *KeyJob) error {
	if err := s.keyFree(k.Name, self); err != nil {
		return err
	}
	keys := maps.Clone(s.keys)
	if old, had := findKey(keys, k.Name); had {
		delete(keys, old.Name)
	}
	keys[k.Name] = k
	priv := maps.Clone(s.priv)
	priv[k.Name] = p
	was := s.lostKeys
	s.lostKeys = maps.Clone(was) // (the new key takes the place of one that cannot be read)
	maps.DeleteFunc(s.lostKeys, func(n string, _ privateKey) bool { return strings.EqualFold(n, k.Name) })
	if err := s.writeSecrets(s.secrets, priv); err != nil {
		s.lostKeys = was
		return err
	}
	if self != nil {
		atJob("add")
	}
	if err := s.writeKeys(keys); err != nil {
		// The private half written alone is taken out again (best effort; if not, it pairs
		// with nothing, and Open says so when it removes it).
		s.lostKeys = was
		s.writeSecrets(s.secrets, s.priv)
		return err
	}
	s.keys, s.priv = keys, priv
	return nil
}

// MakeKey starts making a key named name of type typ (one of MadeTypes), off the caller's
// goroutine, and gives the job. A key of that name with only its public half (restored from
// a backup) is replaced; while a key is being made, another is refused (ErrKeyBusy).
func (s *Store) MakeKey(name, typ, by string) (KeyJob, error) {
	if err := s.refused(); err != nil {
		return KeyJob{}, err
	}
	if !slices.Contains(MadeTypes, typ) {
		return KeyJob{}, fmt.Errorf("the type: one of %s", strings.Join(MadeTypes, ", "))
	}
	if s.Keygen == "" || s.KeygenDir == "" {
		return KeyJob{}, errors.New("keys cannot be made on this unit")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.job != nil && !s.job.Done {
		return KeyJob{}, errors.New(ErrKeyBusy)
	}
	if err := s.keyFree(name, nil); err != nil {
		return KeyJob{}, err
	}
	job := &KeyJob{Name: name, Type: typ, By: by, Started: keyNow().UTC()}
	ctx, cancel := context.WithTimeout(context.Background(), KeygenTimeout)
	s.job, s.jobCancel, s.jobEnd = job, cancel, ""
	s.jobs.Add(1)
	go func() {
		defer s.jobs.Done()
		defer cancel()
		s.runJob(ctx, job, name, typ, by)
	}()
	return *job, nil
}

// jobFault, if set, is called at points of the key job (tests): "made" (the key made, not
// yet kept), "add" (between the private and the public half's writes), "audit", "changed".
var jobFault func(at string)

func atJob(at string) {
	if jobFault != nil {
		jobFault(at)
	}
}

// Texts of a job whose own code failed (the panic and its stack in the service's log).
const (
	errJobFault     = "the key was not made: see the unit's log"
	errJobFaultKept = "the key was made, but what follows it failed: see the unit's log"
)

// runJob makes the job's key and keeps it. Every section that holds s.mu releases it by
// defer, and a panic anywhere is recovered: written with its stack to the service's log,
// the job ended with a text; the store stays whole (addKey changes the store's maps only
// once both files are written, so a key is listed whole or not at all). Whether a cancel or
// the key won is decided under s.mu: a cancel that came before the key is kept is obeyed
// (nothing written); after, it is refused (CancelKeyJob).
func (s *Store) runJob(ctx context.Context, job *KeyJob, name, typ, by string) {
	kept, changing := false, false
	defer func() {
		r := recover()
		if r != nil && s.Logf != nil {
			s.Logf("the key job: an internal error, contained: %v\n%s", r, debug.Stack())
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		switch {
		case r != nil && (kept || changing):
			job.Done, job.Error = true, errJobFaultKept
		case r != nil:
			job.Done, job.Error = true, errJobFault
		}
		s.jobCancel = nil
	}()
	if BeforeMakeKey != nil {
		BeforeMakeKey()
	}
	pemText, blob, err := s.makeKey(ctx, typ)
	if err == nil {
		atJob("made")
	}
	func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if err == nil && s.jobEnd != "" {
			err = errors.New(s.jobEnd) // the cancel came first: nothing is kept
		}
		if err == nil {
			fp := keyFingerprint(blob)
			k := Key{Name: name, Type: typ, Public: publicLine(blob, name), Fingerprint: fp, Made: keyNow().UTC(), By: by}
			if err = s.addKey(k, privateKey{PEM: pemText, Fingerprint: fp}, job); err == nil {
				kept = true
				atJob("audit")
				s.audit(by, fmt.Sprintf("key %s made (%s, %s) by %s", name, typ, fp, by), audit.UnitOnly)
			}
		}
		job.Done = true
		switch {
		case err == nil:
		case s.jobEnd != "": // cancelled, or the service stopping
			job.Error = s.jobEnd
		case errors.Is(err, context.DeadlineExceeded):
			job.Error = ErrKeyTooLong
		default:
			job.Error = "the key was not made: " + err.Error()
		}
	}()
	if kept {
		changing = true
		atJob("changed")
		s.changed()
	}
}

// waitKeyJob waits for the key being made, if any (tests).
func (s *Store) waitKeyJob() { s.jobs.Wait() }

// ImportKey keeps a pasted private key as key name, of type imported. A key of that name
// with only its public half is replaced; a key already on the unit under another name is
// refused.
func (s *Store) ImportKey(name, private, by string) (KeyView, error) {
	if err := s.refused(); err != nil {
		return KeyView{}, err
	}
	if err := checkKeyName(name); err != nil {
		return KeyView{}, err
	}
	blob, err := parsePrivate(private)
	if err != nil {
		return KeyView{}, err
	}
	fp := keyFingerprint(blob)
	s.mu.Lock()
	for _, k := range s.keys {
		if k.Fingerprint == fp && !strings.EqualFold(k.Name, name) {
			s.mu.Unlock()
			return KeyView{}, fmt.Errorf("this key is on the unit already, as %s", k.Name)
		}
	}
	private = keyText(private)
	k := Key{Name: name, Type: KeyImported, Public: publicLine(blob, name), Fingerprint: fp, Made: keyNow().UTC(), By: by}
	if err := s.addKey(k, privateKey{PEM: private, Fingerprint: fp}, nil); err != nil {
		s.mu.Unlock()
		return KeyView{}, err
	}
	s.audit(by, fmt.Sprintf("key %s added (imported, %s)", name, fp), audit.UnitOnly)
	used := s.usedBy(name)
	if used == nil {
		used = []int{}
	}
	s.mu.Unlock()
	s.changed()
	return KeyView{Key: k, Private: true, UsedBy: used}, nil
}

// RemoveKey takes key name away, its public half first; refused while a system uses it.
func (s *Store) RemoveKey(name, by string) error {
	if err := s.refused(); err != nil {
		return err
	}
	s.mu.Lock()
	k, ok := findKey(s.keys, name)
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("there is no key %s", name)
	}
	if used := s.usedBy(k.Name); len(used) > 0 {
		s.mu.Unlock()
		labels := make([]string, len(used))
		for i, n := range used {
			labels[i] = portlabel.Label(n)
		}
		return fmt.Errorf("key %s is used by %s", k.Name, strings.Join(labels, ", "))
	}
	keys := maps.Clone(s.keys)
	delete(keys, k.Name)
	if err := s.writeKeys(keys); err != nil {
		s.mu.Unlock()
		return err
	}
	s.keys = keys
	s.audit(by, fmt.Sprintf("key %s removed", k.Name), audit.UnitOnly)
	var err error
	_, lost := s.lostKeys[k.Name]
	delete(s.lostKeys, k.Name)
	if _, had := s.priv[k.Name]; had || lost {
		priv := maps.Clone(s.priv)
		delete(priv, k.Name)
		s.priv = priv
		if werr := s.writeSecrets(s.secrets, priv); werr != nil {
			// Not used: a private half without its public half pairs with nothing, and the
			// next write of the secrets file leaves it out.
			err = fmt.Errorf("key %s removed, but the secrets file was not written again: %w", k.Name, werr)
		}
	}
	s.mu.Unlock()
	s.changed()
	return err
}

// Credentials is what system n's client logs in with: its password, and in Key the private
// half of the key its definition names. An error if the definition names a key that is not
// on this unit (or whose private half is not); false if it has neither a password nor a key.
func (s *Store) Credentials(n int) (Secret, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.defs[n]
	if !ok {
		return Secret{}, false, fmt.Errorf("there is no system %s", portlabel.Label(n))
	}
	sec := s.secrets[n]
	if d.IsScreen() && d.maySave() != nil {
		sec = Secret{} // con-ng did not save it for this login: what is in the file is not used
	}
	sec.Key = ""
	if d.Key != "" {
		k, p, ok := s.usableKey(d.Key)
		if !ok {
			if why := s.whyLost(n); why != "" {
				return Secret{}, false, fmt.Errorf("%w (%s): enter it again", ErrLoginLost, why)
			}
			return Secret{}, false, fmt.Errorf("the key %s is not on this unit", d.Key)
		}
		sec.Key = p.PEM
		sec.KeyType, _, _ = strings.Cut(k.Public, " ")
	}
	if why := s.whyLost(n); why != "" && sec.Key == "" {
		return Secret{}, false, fmt.Errorf("%w (%s): enter it again", ErrLoginLost, why)
	}
	return sec, sec.Password != "" || sec.Key != "", nil
}

// moveKeys moves the keys pasted into systems' secrets (before the key store) into the store,
// each as NET-X-key (made unique), and names it in the system's definition: once, the public
// halves first, then the definitions, then the secrets file with the private halves and
// without the pasted ones. A pasted key that is already in the store (a move cut short) is
// that key. A pasted key that cannot be read is dropped, and said. Called with s.mu held,
// before the store is in use. wrote: the secrets file was written again.
func (s *Store) moveKeys() (wrote bool, err error) {
	var ns []int
	for n, sec := range s.secrets {
		if sec.Key != "" {
			ns = append(ns, n)
		}
	}
	if len(ns) == 0 {
		return false, nil
	}
	slices.Sort(ns)
	keys, defs, priv := maps.Clone(s.keys), maps.Clone(s.defs), maps.Clone(s.priv)
	secrets := maps.Clone(s.secrets)
	var lines []string
	for _, n := range ns {
		sec := secrets[n]
		pasted := sec.Key
		sec.Key = ""
		if sec.Password == "" {
			delete(secrets, n)
		} else {
			secrets[n] = sec
		}
		blob, err := parsePrivate(pasted)
		if err != nil {
			lines = append(lines, fmt.Sprintf("system %s's saved key was not moved to the keys, and is removed: %v", portlabel.Label(n), err))
			continue
		}
		fp := keyFingerprint(blob)
		var k Key
		found := false
		for _, o := range keys {
			if o.Fingerprint == fp {
				k, found = o, true
				break
			}
		}
		if !found {
			if len(keys) >= MaxKeys {
				return false, fmt.Errorf("system %s's saved key cannot be moved to the keys: there are %d already", portlabel.Label(n), MaxKeys)
			}
			name := portlabel.Label(n) + "-key"
			for i := 2; ; i++ {
				if _, taken := findKey(keys, name); !taken {
					break
				}
				name = fmt.Sprintf("%s-key-%d", portlabel.Label(n), i)
			}
			k = Key{Name: name, Type: KeyImported, Public: publicLine(blob, name), Fingerprint: fp, Made: keyNow().UTC(), By: "-"}
			keys[name] = k
		}
		priv[k.Name] = privateKey{PEM: keyText(pasted), Fingerprint: fp}
		d := defs[n]
		d.Key = k.Name
		defs[n] = d
		lines = append(lines, fmt.Sprintf("system %s's saved key moved to the keys as %s (imported, %s)", portlabel.Label(n), k.Name, fp))
	}
	if err := s.writeKeys(keys); err != nil {
		return false, err
	}
	if err := s.writeDefs(defs); err != nil {
		return false, err
	}
	if err := s.writeSecrets(secrets, priv); err != nil {
		return false, err
	}
	s.keys, s.defs, s.priv, s.secrets = keys, defs, priv, secrets
	for _, l := range lines {
		s.audit("-", l, audit.UnitOnly) // the key store's: they name keys
	}
	return true, nil
}

// PublicLine is a public key (RSA, ECDSA or Ed25519) as authorized_keys takes it, with a
// comment.
func PublicLine(pub any, comment string) (string, error) {
	blob, err := publicBlob(pub)
	if err != nil {
		return "", err
	}
	return publicLine(blob, comment), nil
}

// Fingerprint is OpenSSH's SHA-256 fingerprint of a key given as "TYPE BASE64"; "none" for
// an empty one.
func Fingerprint(line string) string { return hostKeyFP(line) }
