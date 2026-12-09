// SPDX-License-Identifier: GPL-2.0-only

// Package totp implements RFC 6238 time-based one-time passwords
// (HMAC-SHA-1, 30 s steps, 6 digits), as authenticator apps expect.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	period     = 30
	digits     = 6
	secretSize = 20
)

// NewSecret returns a fresh random 20-byte secret.
func NewSecret() ([]byte, error) {
	s := make([]byte, secretSize)
	if _, err := rand.Read(s); err != nil {
		return nil, err
	}
	return s, nil
}

func step(t time.Time) int64 { return t.Unix() / period }

func codeAt(secret []byte, counter int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1000000)
}

// Code returns the code for the time step containing t.
func Code(secret []byte, t time.Time) string { return codeAt(secret, step(t)) }

// Verify checks code against the steps t-1, t and t+1, accepting only a step
// greater than last (the last accepted step), so a code is never accepted
// twice. It returns the accepted step, to be stored as the new last.
func Verify(secret []byte, code string, t time.Time, last int64) (int64, bool) {
	code = strings.Trim(code, " ")
	if len(code) != digits {
		return 0, false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return 0, false
		}
	}
	cur := step(t)
	found := int64(0)
	ok := false
	// Every step is computed and compared, whatever matches, so the time
	// taken does not depend on the code.
	for s := cur - 1; s <= cur+1; s++ {
		match := subtle.ConstantTimeCompare([]byte(code), []byte(codeAt(secret, s))) == 1
		if match && s > last && !ok {
			found, ok = s, true
		}
	}
	return found, ok
}

// label escapes a part of the URI's label: a colon in it would end it early.
func label(s string) string { return strings.ReplaceAll(url.PathEscape(s), ":", "%3A") }

// URI returns the otpauth provisioning URI for an authenticator app.
func URI(issuer, account string, secret []byte) string {
	sec := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30",
		label(issuer), label(account), sec, url.QueryEscape(issuer))
}
