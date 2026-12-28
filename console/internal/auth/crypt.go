// SPDX-License-Identifier: GPL-2.0-only

// Package auth holds the console service's accounts: password hashes, the user store, web
// sessions and the limit on login attempts.
package auth

import (
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"errors"
	"strconv"
	"strings"
	"sync/atomic"
)

// Passwords are kept as SHA-512 crypt hashes ("$6$..."), the form the system's own account
// file uses, so that one hash serves the web login and, written out as a system account,
// OpenSSH. The algorithm is the one of the SHA-crypt specification (Drepper).

const (
	cryptAlphabet  = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	defaultRounds  = 5000
	minRounds      = 1000
	maxRounds      = 999999999
	ourRounds      = 2500 // for new hashes: about a second on the unit (60000 took 24 s there)
	maxSaltLen     = 16
	maxPasswordLen = 128 // SHA-crypt's cost grows with the square of the length: no more
)

var errBadHash = errors.New("not a SHA-512 crypt hash")

// HashPassword makes a new hash with a fresh salt.
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", errors.New("the password is empty")
	}
	if len(password) > maxPasswordLen {
		return "", errors.New("the password is too long")
	}
	raw := make([]byte, maxSaltLen)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	salt := make([]byte, maxSaltLen)
	for i, b := range raw {
		salt[i] = cryptAlphabet[b&63]
	}
	return crypt512(password, "$6$rounds="+strconv.Itoa(ourRounds)+"$"+string(salt))
}

// VerifyPassword says whether password is the one hash was made from. Anything that is not
// a well-formed SHA-512 crypt hash verifies nothing.
func VerifyPassword(hash, password string) bool {
	if password == "" || len(password) > maxPasswordLen {
		return false
	}
	parts := strings.Split(hash, "$")
	// "", "6", [rounds=N,] salt, digest
	if len(parts) < 4 || len(parts) > 5 || parts[0] != "" || parts[1] != "6" || len(parts[len(parts)-1]) != 86 {
		return false
	}
	got, err := crypt512(password, hash[:strings.LastIndex(hash, "$")])
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(hash)) == 1
}

// crypts counts the hashes computed, for the tests that a login costs one, whoever it is for.
var crypts atomic.Int64

// crypt512 computes the hash of password for a setting "$6$[rounds=N$]salt".
func crypt512(password, setting string) (string, error) {
	crypts.Add(1)
	if !strings.HasPrefix(setting, "$6$") {
		return "", errBadHash
	}
	rest := setting[3:]
	rounds, explicit := defaultRounds, false
	if strings.HasPrefix(rest, "rounds=") {
		end := strings.IndexByte(rest, '$')
		if end < 0 {
			return "", errBadHash
		}
		n, err := strconv.Atoi(rest[len("rounds="):end])
		if err != nil || n < 0 {
			return "", errBadHash
		}
		rounds, explicit = min(max(n, minRounds), maxRounds), true
		rest = rest[end+1:]
	}
	if i := strings.IndexByte(rest, '$'); i >= 0 {
		rest = rest[:i]
	}
	if len(rest) > maxSaltLen {
		rest = rest[:maxSaltLen]
	}
	for i := 0; i < len(rest); i++ {
		if !strings.ContainsRune(cryptAlphabet, rune(rest[i])) {
			return "", errBadHash
		}
	}
	if rest == "" {
		return "", errBadHash
	}
	key, salt := []byte(password), []byte(rest)

	// Digest B: key, salt, key.
	h := sha512.New()
	h.Write(key)
	h.Write(salt)
	h.Write(key)
	b := h.Sum(nil)

	// Digest A: key, salt, then B repeated to the key's length, then B or the key for
	// each bit of the key's length.
	h.Reset()
	h.Write(key)
	h.Write(salt)
	for n := len(key); n > 0; n -= 64 {
		h.Write(b[:min(n, 64)])
	}
	for n := len(key); n > 0; n >>= 1 {
		if n&1 != 0 {
			h.Write(b)
		} else {
			h.Write(key)
		}
	}
	a := h.Sum(nil)

	// P: the digest of the key repeated its own length of times, stretched to the key's
	// length. S: the same from the salt, repeated 16 + A[0] times.
	h.Reset()
	for range key {
		h.Write(key)
	}
	p := stretch(h.Sum(nil), len(key))
	h.Reset()
	for i := 0; i < 16+int(a[0]); i++ {
		h.Write(salt)
	}
	s := stretch(h.Sum(nil), len(salt))

	for i := 0; i < rounds; i++ {
		h.Reset()
		if i&1 != 0 {
			h.Write(p)
		} else {
			h.Write(a)
		}
		if i%3 != 0 {
			h.Write(s)
		}
		if i%7 != 0 {
			h.Write(p)
		}
		if i&1 != 0 {
			h.Write(a)
		} else {
			h.Write(p)
		}
		a = h.Sum(nil)
	}

	var out strings.Builder
	out.WriteString("$6$")
	if explicit {
		out.WriteString("rounds=" + strconv.Itoa(rounds) + "$")
	}
	out.Write(salt)
	out.WriteByte('$')
	// The digest's bytes are taken three at a time in this fixed order, 24 bits to four
	// characters, low bits first; the last byte alone gives two characters.
	order := [...][3]int{
		{0, 21, 42}, {22, 43, 1}, {44, 2, 23}, {3, 24, 45}, {25, 46, 4}, {47, 5, 26}, {6, 27, 48},
		{28, 49, 7}, {50, 8, 29}, {9, 30, 51}, {31, 52, 10}, {53, 11, 32}, {12, 33, 54}, {34, 55, 13},
		{56, 14, 35}, {15, 36, 57}, {37, 58, 16}, {59, 17, 38}, {18, 39, 60}, {40, 61, 19}, {62, 20, 41},
	}
	emit := func(v uint32, n int) {
		for ; n > 0; n-- {
			out.WriteByte(cryptAlphabet[v&63])
			v >>= 6
		}
	}
	for _, o := range order {
		emit(uint32(a[o[0]])<<16|uint32(a[o[1]])<<8|uint32(a[o[2]]), 4)
	}
	emit(uint32(a[63]), 2)
	return out.String(), nil
}

// stretch repeats digest to exactly n bytes.
func stretch(digest []byte, n int) []byte {
	out := make([]byte, 0, n)
	for len(out) < n {
		out = append(out, digest[:min(n-len(out), len(digest))]...)
	}
	return out
}
