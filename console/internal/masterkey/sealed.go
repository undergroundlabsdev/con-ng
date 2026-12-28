// SPDX-License-Identifier: GPL-2.0-only

// Package masterkey is the unit's master key: its record in the board flash, the key derived
// from it for the console service, and the values sealed with that one. The design is
// docs/superpowers/specs/2026-12-24-master-key-design.md; the Opengear's C code (console-c/key)
// does the same, and both read the vectors in console-c/tests/fixtures/sealed.
package masterkey

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
)

// Number is a key's number: two bytes generation, six random ones. It is no secret.
type Number [8]byte

func (n Number) String() string { return hex.EncodeToString(n[:]) }

// Generation counts the unit's keys: each factory reset makes the next.
func (n Number) Generation() uint16 { return binary.BigEndian.Uint16(n[:]) }

// Key is a key and its number: the master key, which only root's con-key holds, or the one
// derived from it for the settings. It has no text form that shows it.
type Key struct {
	Number Number
	secret [32]byte
}

func (k Key) String() string   { return "key " + k.Number.String() }
func (k Key) GoString() string { return k.String() }

// Settings derives the console service's key from the master key k.
func (k Key) Settings() (Key, error) {
	b, err := hkdf.Key(sha512.New384, k.secret[:], []byte("con-ng master key 1"), "console settings "+k.Number.String(), 32)
	if err != nil {
		return Key{}, err
	}
	d := Key{Number: k.Number}
	copy(d.secret[:], b)
	return d, nil
}

const sealedPrefix = "con-ng:1:"

var (
	// ErrOtherKey: sealed with a key this unit does not have (another unit's, or one from
	// before a factory reset).
	ErrOtherKey = errors.New("encrypted with another key")
	// ErrDamaged: not a sealed value, changed, or moved from where it belongs.
	ErrDamaged = errors.New("the encrypted value is damaged, or belongs elsewhere")
	// ErrNoKey: the unit has no usable key.
	ErrNoKey = errors.New("the unit has no master key")
	// ErrKeyUnread: it cannot be said now whether the unit has one: that may pass, so nothing
	// may be taken for lost.
	ErrKeyUnread = errors.New("the unit's master key cannot be read now")
)

// Keys are the settings keys a unit can use: the first seals, all of them open.
type Keys []Key

func bound(n Number, kind string, bind []string) []byte {
	var b []byte
	for _, t := range append([]string{"con-ng sealed 1", n.String(), kind}, bind...) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(t)))
		b = append(b, t...)
	}
	return b
}

func (k Key) gcm() (cipher.AEAD, error) {
	c, err := aes.NewCipher(k.secret[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(c) // the nonce goes in front, as the format has it
}

// Seal encrypts plain with the first key, for this kind of value in this place.
func (ks Keys) Seal(kind string, bind []string, plain []byte) (string, error) {
	if len(ks) == 0 {
		return "", ErrNoKey
	}
	a, err := ks[0].gcm()
	if err != nil {
		return "", err
	}
	n := ks[0].Number
	return sealedPrefix + n.String() + ":" + base64.StdEncoding.EncodeToString(a.Seal(nil, nil, plain, bound(n, kind, bind))), nil
}

// parse takes a sealed value apart; ok is false for anything but one, whole.
func parse(sealed string) (n Number, body []byte, ok bool) {
	rest, found := strings.CutPrefix(sealed, sealedPrefix)
	num, text, colon := strings.Cut(rest, ":")
	if !found || !colon || len(num) != 16 || strings.ToLower(num) != num || strings.ContainsAny(text, "\r\n") {
		return n, nil, false
	}
	if _, err := hex.Decode(n[:], []byte(num)); err != nil {
		return n, nil, false
	}
	body, err := base64.StdEncoding.Strict().DecodeString(text)
	return n, body, err == nil && len(body) >= 12+16
}

// Open decrypts a sealed value of this kind and place: ErrOtherKey, or ErrDamaged, if it
// cannot.
func (ks Keys) Open(kind string, bind []string, sealed string) ([]byte, error) {
	n, body, ok := parse(sealed)
	if !ok {
		return nil, ErrDamaged
	}
	for _, k := range ks {
		if k.Number != n {
			continue
		}
		a, err := k.gcm()
		if err != nil {
			return nil, err
		}
		plain, err := a.Open(nil, nil, body, bound(n, kind, bind))
		if err != nil {
			return nil, ErrDamaged
		}
		return plain, nil
	}
	return nil, ErrOtherKey
}

// Encode is the keys as the file in /run holds them, the one that seals first.
func (ks Keys) Encode() []byte {
	var b []byte
	for _, k := range ks {
		b = append(append(b, k.Number[:]...), k.secret[:]...)
	}
	return b
}

// DecodeKeys reads what Encode wrote.
func DecodeKeys(b []byte) (Keys, error) {
	if len(b) == 0 || len(b)%40 != 0 {
		return nil, errors.New("the file with the settings key is damaged")
	}
	var ks Keys
	for ; len(b) > 0; b = b[40:] {
		var k Key
		copy(k.Number[:], b)
		copy(k.secret[:], b[8:])
		ks = append(ks, k)
	}
	return ks, nil
}

var named = regexp.MustCompile(`con-ng:1:([0-9a-f]{16}):`)

// Named lists the numbers of the keys that sealed something in b (a file's contents), each once.
func Named(b []byte) []Number {
	var out []Number
	seen := map[Number]bool{}
	for _, m := range named.FindAllSubmatch(b, -1) {
		var n Number
		hex.Decode(n[:], m[1]) //nolint:errcheck // the pattern has hex digits only
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}
