// SPDX-License-Identifier: GPL-2.0-only

// Package pushed has the users that mothership gives to a unit (its design:
// docs/superpowers/specs/2026-12-25-pushed-users-design.md): the block in which the list travels,
// encrypted for one unit and signed by mothership's CA (this file), and the list itself with the
// unit's checks (list.go).
package pushed

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sync/atomic"

	"con-ng/console/internal/mship/ca"
)

// Context is the ML-DSA context a block is signed under.
const Context = "con-ng users-db v1"

// The block, numbers big-endian: see section 4 of the design.
const (
	magic     = "con-ng users 1\x00\x00"
	keyAt     = 16
	genAt     = 64
	epochAt   = 72
	runAt     = 80
	posAt     = 96
	kemAt     = 104
	nonceAt   = kemAt + mlkem.CiphertextSize1024
	boxAt     = nonceAt + 12
	tagSize   = 16
	signature = 4627

	// Overhead is how much longer a block is than its list.
	Overhead = boxAt + tagSize + signature
	// MostList is the longest list any unit takes; a unit may take less (Limits).
	MostList = 512 << 10

	SeedSize   = mlkem.SeedSize
	PublicSize = mlkem.EncapsulationKeySize1024
)

// Header is where a list stands: which one is newer, and which run of mothership made it.
type Header struct {
	Generation, Epoch uint64
	Run               [16]byte
	Position          uint64
}

// Newer says whether h is newer than o: by generation, epoch and position. The run has no order.
func (h Header) Newer(o Header) bool {
	switch {
	case h.Generation != o.Generation:
		return h.Generation > o.Generation
	case h.Epoch != o.Epoch:
		return h.Epoch > o.Epoch
	}
	return h.Position > o.Position
}

// RunID is the run as mothership and the messages write it.
func (h Header) RunID() string { return hex.EncodeToString(h.Run[:]) }

// Why a block is refused. The texts are the answer mothership gets, the same on both makes.
var (
	ErrLength    = errors.New("not a list of users: its length")
	ErrForm      = errors.New("not a list of users that this version knows")
	ErrKey       = errors.New("made for another key")
	ErrOlder     = errors.New("older than the list in use")
	ErrSignature = errors.New("bad signature")
	ErrOpen      = errors.New("cannot be decrypted")
)

// NewPair makes a unit's key pair: the seed, which is the private half, and the public key.
func NewPair() (seed, public []byte, err error) {
	k, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, nil, err
	}
	return k.Bytes(), k.EncapsulationKey().Bytes(), nil
}

// KeyHash is the SHA-384 of a public key.
func KeyHash(public []byte) [48]byte { return sha512.Sum384(public) }

// Seal encrypts a list for the unit with this public key, and signs it.
func Seal(c *ca.CA, public []byte, h Header, list []byte) ([]byte, error) {
	if len(list) > MostList {
		return nil, fmt.Errorf("the list has %d bytes, at most %d go", len(list), MostList)
	}
	k, err := mlkem.NewEncapsulationKey1024(public)
	if err != nil {
		return nil, fmt.Errorf("the unit's key: %w", err)
	}
	secret, kem := k.Encapsulate()
	b := make([]byte, kemAt, len(list)+Overhead)
	copy(b, magic)
	hash := KeyHash(public)
	copy(b[keyAt:], hash[:])
	binary.BigEndian.PutUint64(b[genAt:], h.Generation)
	binary.BigEndian.PutUint64(b[epochAt:], h.Epoch)
	copy(b[runAt:], h.Run[:])
	binary.BigEndian.PutUint64(b[posAt:], h.Position)
	b = append(b, kem...)
	box, err := boxFor(secret, b)
	if err != nil {
		return nil, err
	}
	b = append(b, box.Seal(nil, nil, list, b)...) // the nonce in front, as the block has it
	sig, err := c.Sign(Context, b)
	if err != nil {
		return nil, err
	}
	if len(sig) != signature {
		return nil, fmt.Errorf("a signature of %d bytes", len(sig))
	}
	return append(b, sig...), nil
}

// boxFor is the cipher of one block: its key is bound to all that stands before the nonce.
func boxFor(secret, before []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha512.New384, secret, []byte(Context), string(before), 32)
	if err != nil {
		return nil, err
	}
	a, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(a)
}

// ReadHeader reads where a block stands. Nothing is checked but its form: it is for a block that
// the unit has stored itself, and to see whether one that comes is that same one.
func ReadHeader(block []byte) (Header, error) {
	var h Header
	if len(block) < Overhead || len(block) > MostList+Overhead {
		return h, ErrLength
	}
	if string(block[:keyAt]) != magic {
		return h, ErrForm
	}
	h.Generation = binary.BigEndian.Uint64(block[genAt:])
	h.Epoch = binary.BigEndian.Uint64(block[epochAt:])
	copy(h.Run[:], block[runAt:])
	h.Position = binary.BigEndian.Uint64(block[posAt:])
	return h, nil
}

// decrypted counts the blocks that came as far as being decrypted, for the tests.
var decrypted atomic.Int64

// Open checks and decrypts a block, in this order: length, form, the key it is for, that it is
// newer than the list in use, the signature, and only then what is inside. inUse nil: the unit's
// own stored block at a start, which is compared with nothing. The dates of the certificate are
// not looked at: the clock may be wrong.
func Open(cert *x509.Certificate, seed, block []byte, inUse *Header) ([]byte, error) {
	h, err := ReadHeader(block)
	if err != nil {
		return nil, err
	}
	k, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, fmt.Errorf("the unit's key: %w", err)
	}
	if hash := KeyHash(k.EncapsulationKey().Bytes()); !bytes.Equal(hash[:], block[keyAt:genAt]) {
		return nil, ErrKey
	}
	if inUse != nil && !h.Newer(*inUse) {
		return nil, ErrOlder
	}
	signed := block[:len(block)-signature]
	if ca.Verify(cert, Context, signed, block[len(signed):]) != nil {
		return nil, ErrSignature
	}
	decrypted.Add(1)
	secret, err := k.Decapsulate(block[kemAt:nonceAt])
	if err != nil {
		return nil, ErrOpen
	}
	box, err := boxFor(secret, block[:nonceAt])
	if err != nil {
		return nil, err
	}
	list, err := box.Open(nil, nil, signed[nonceAt:], block[:nonceAt])
	if err != nil {
		return nil, ErrOpen
	}
	return list, nil
}
