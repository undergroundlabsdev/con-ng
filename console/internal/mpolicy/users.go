// SPDX-License-Identifier: GPL-2.0-only

package mpolicy

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/safefile"
)

// The switch "people from mothership may log in on this unit" (design: docs/superpowers/specs/
// 2026-12-25-pushed-users-design.md, 4, 7 and 8). No file is off. The file has more than the switch:
// the certificate of the mothership's CA, as an administrator compared it when he turned it on, by
// which alone each list is checked (the copy that comes from con-uplink's folder cannot be trusted
// for that), and the unit's key pair for the lists.
const (
	UsersFile  = masterkey.UsersKeyFile // mothership-users.json
	UsersBlock = "pushed-users.box"     // the last list, encrypted, as it came

	UsersOff      = "off"
	UsersOrdinary = "ordinary"       // nobody is more than an ordinary user
	UsersAdmins   = "administrators" // mothership's administrators are administrators here
)

const maxUsersFile = 64 << 10

// Users is the switch, on.
type Users struct {
	Level  string // UsersOrdinary or UsersAdmins
	CA     []byte // the certificate, DER
	Public []byte
	seed   string // base64, or sealed: package masterkey's text
}

type usersFile struct {
	Users  string `json:"users"`
	CA     []byte `json:"ca"`
	Public []byte `json:"public"`
	Seed   string `json:"seed"`
}

const sealedMark = "con-ng:"

// NewUsers is the switch at level, with a new pair, for the mothership that the unit in dir has joined.
func NewUsers(level string, cert, seed, public []byte) (*Users, error) {
	if level != UsersOrdinary && level != UsersAdmins {
		return nil, fmt.Errorf("the users from mothership: %s, %s or %s", UsersOff, UsersOrdinary, UsersAdmins)
	}
	if len(cert) == 0 || len(seed) == 0 || len(public) == 0 {
		return nil, errors.New("a key pair and the mothership's certificate are needed")
	}
	return &Users{Level: level, CA: cert, Public: public, seed: base64.StdEncoding.EncodeToString(seed)}, nil
}

// ErrUsersDamaged: the file is there, can be read, and is not one of these. It is as good as off.
var ErrUsersDamaged = errors.New("damaged")

// LoadUsers reads the switch; nil: it is off.
func LoadUsers(dir string) (*Users, error) {
	path := filepath.Join(dir, UsersFile)
	b, err := safefile.ReadMax(path, maxUsersFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var f usersFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w: %v", path, ErrUsersDamaged, err)
	}
	if f.Users == UsersOff { // a restore of the settings turned it off; package pushkeep removes the rest
		return nil, nil
	}
	if f.Users != UsersOrdinary && f.Users != UsersAdmins || len(f.CA) == 0 || len(f.Public) == 0 || f.Seed == "" {
		return nil, fmt.Errorf("%s: %w: not this setting", path, ErrUsersDamaged)
	}
	return &Users{Level: f.Users, CA: f.CA, Public: f.Public, seed: f.Seed}, nil
}

// SaveUsers writes the switch, whole or not at all, its key encrypted if the unit has a master key.
func SaveUsers(dir string, u *Users) error {
	return masterkey.Locked(dir, true, func() error { return u.put(dir) })
}

func (u *Users) put(dir string) error {
	if !u.Sealed() {
		if s, err := masterkey.SealText(masterkey.UsersKey, u.bind(), u.seed); err == nil {
			u.seed = s
		}
	}
	b, err := u.encode()
	if err != nil {
		return err
	}
	return masterkey.Put(filepath.Join(dir, UsersFile), b)
}

func (u *Users) encode() ([]byte, error) {
	b, err := json.Marshal(usersFile{Users: u.Level, CA: u.CA, Public: u.Public, Seed: u.seed})
	return append(b, '\n'), err
}

// LowerUsers is the file for a lower level, for a restore of the settings: UsersOff or UsersOrdinary,
// where dir has the switch at more. nil: it has not. A damaged file, as good as off, becomes off.
func LowerUsers(dir, level string) ([]byte, error) {
	u, err := LoadUsers(dir)
	if errors.Is(err, ErrUsersDamaged) {
		return []byte("{\"users\":\"off\"}\n"), nil
	}
	if err != nil || u == nil || UsersRank(u.Level) <= UsersRank(level) {
		return nil, err
	}
	if level == UsersOff {
		return []byte("{\"users\":\"off\"}\n"), nil
	}
	u.Level = level
	return u.encode()
}

// UsersRank orders the levels; a word that is none is as off.
func UsersRank(level string) int {
	return max(slices.Index([]string{UsersOff, UsersOrdinary, UsersAdmins}, level), 0)
}

// ChangeUsers changes the switch that is on in dir, if its key is still the one of was: it may have
// been turned off meanwhile, or off and on. It says whether that was so.
func ChangeUsers(dir string, was *Users, change func(u *Users) error) (still bool, err error) {
	err = masterkey.Locked(dir, true, func() error {
		u, err := LoadUsers(dir)
		if err != nil || u == nil || !bytes.Equal(u.Public, was.Public) {
			return err
		}
		still = true
		return change(u)
	})
	return still, err
}

// SetUsersLevel changes the level alone.
func SetUsersLevel(dir string, was *Users, level string) (bool, error) {
	if level != UsersOrdinary && level != UsersAdmins {
		return false, errors.New("not a level")
	}
	return ChangeUsers(dir, was, func(u *Users) error {
		u.Level = level
		return u.put(dir)
	})
}

// ReplaceUsers puts now in the place of was, whose key cannot be used any more, and removes the list
// that was for it.
func ReplaceUsers(dir string, was, now *Users) (bool, error) {
	return ChangeUsers(dir, was, func(*Users) error {
		if err := masterkey.Put(filepath.Join(dir, UsersBlock), nil); err != nil {
			return err
		}
		return now.put(dir)
	})
}

// SealUsers encrypts the key with the unit's master key, if there is one and it is not done yet (or
// done with an earlier one that can still be used). Nothing else depends on it: an image that does
// not know the switch does not read the file.
func SealUsers(dir string) error {
	u, err := LoadUsers(dir)
	if err != nil || u == nil || !masterkey.Better(u.seed) {
		return err
	}
	_, err = ChangeUsers(dir, u, func(u *Users) error {
		text, err := u.text()
		if err != nil {
			return err
		}
		if u.seed = text; u.seed == "" {
			return errors.New("no key")
		}
		return u.put(dir)
	})
	return err
}

// Sealed says whether the key is stored encrypted.
func (u *Users) Sealed() bool { return strings.HasPrefix(u.seed, sealedMark) }

func (u *Users) bind() []string { return []string{u.KeyHash()} }

func (u *Users) text() (string, error) {
	if !u.Sealed() {
		return u.seed, nil
	}
	return masterkey.OpenText(masterkey.UsersKey, u.bind(), u.seed)
}

// Seed is the private half of the pair. masterkey.ErrKeyUnread: it cannot be said now whether it can
// be read; any other error: never again.
func (u *Users) Seed() ([]byte, error) {
	t, err := u.text()
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(t)
	if err != nil || len(b) == 0 {
		return nil, masterkey.ErrDamaged
	}
	return b, nil
}

// KeyHash is the SHA-384 of the public key.
func (u *Users) KeyHash() string {
	h := sha512.Sum384(u.Public)
	return hex.EncodeToString(h[:])
}

// ShortKey is that hash as people compare it: its first 32 digits in groups of four.
func (u *Users) ShortKey() string {
	h := u.KeyHash()[:32]
	return strings.Join(slices.Collect(func(yield func(string) bool) {
		for i := 0; i < len(h); i += 4 {
			if !yield(h[i : i+4]) {
				return
			}
		}
	}), " ")
}

// ForgetUsers turns the switch off: the pair first, without which the list is worth nothing.
func ForgetUsers(dir string) (first error) {
	any := false
	for _, f := range []string{UsersFile, UsersBlock} {
		_, err := os.Lstat(filepath.Join(dir, f))
		any = any || !errors.Is(err, os.ErrNotExist)
	}
	if !any { // most units: nothing is written
		return nil
	}
	masterkey.Locked(dir, true, func() error {
		for _, f := range []string{UsersFile, UsersBlock} {
			if err := masterkey.Put(filepath.Join(dir, f), nil); err != nil && first == nil {
				first = err
			}
		}
		return nil
	})
	return first
}

// PresentCA is the CA's certificate (DER) of the mothership that the unit in dir has joined; nil for none.
func PresentCA(dir string) []byte {
	if _, err := os.Lstat(filepath.Join(dir, joinedFile)); err != nil {
		return nil
	}
	b, err := safefile.ReadMax(filepath.Join(dir, caFile), maxCA)
	if err != nil {
		return nil
	}
	p, _ := pem.Decode(b)
	if p == nil {
		return nil
	}
	return p.Bytes
}

// Joined says whether the unit has joined a mothership. One that cannot be told counts as yes.
func Joined(dir string) bool {
	_, err := os.Lstat(filepath.Join(dir, joinedFile))
	return !errors.Is(err, os.ErrNotExist)
}

// CAFingerprint is a CA's fingerprint as mothership shows it (ca.Fingerprint).
func CAFingerprint(der []byte) string {
	h := sha256.Sum256(der)
	s := hex.EncodeToString(h[:])
	parts := make([]string, 0, 16)
	for i := 0; i < len(s); i += 4 {
		parts = append(parts, s[i:i+4])
	}
	return strings.Join(parts, ":")
}

// SameFingerprint says whether a person's fingerprint is that of the certificate: case, colons and
// spaces do not matter.
func SameFingerprint(der []byte, typed string) bool {
	clean := func(s string) string { return strings.NewReplacer(":", "", " ", "").Replace(strings.ToLower(s)) }
	return len(der) > 0 && clean(typed) == clean(CAFingerprint(der))
}
