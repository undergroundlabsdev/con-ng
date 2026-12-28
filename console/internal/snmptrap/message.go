// SPDX-License-Identifier: GPL-2.0-only

package snmptrap

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"hash"
)

// The BER forms an SNMP message is made of.
const (
	tagInteger   = 0x02
	tagOctets    = 0x04
	tagOID       = 0x06
	tagSequence  = 0x30
	tagUnsigned  = 0x42 // Gauge32, Unsigned32
	tagTimeTicks = 0x43
	tagTrapV2    = 0xa7
)

// tlv is one element: its tag, its length, the parts in order.
func tlv(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := []byte{tag}
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default: // a message is far under 64 KiB (see maxText)
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// number is a value from 0 to 2^32-1 under tag, in the fewest bytes.
func number(tag byte, v uint32) []byte {
	b := binary.BigEndian.AppendUint32([]byte{0}, v)
	for len(b) > 1 && b[0] == 0 && b[1] < 0x80 {
		b = b[1:]
	}
	return tlv(tag, b)
}

func octets(b []byte) []byte { return tlv(tagOctets, b) }

func oid(arcs ...uint32) []byte {
	b := []byte{byte(arcs[0]*40 + arcs[1])}
	for _, a := range arcs[2:] {
		var s []byte
		for s = []byte{byte(a & 0x7f)}; a >= 0x80; {
			a >>= 7
			s = append([]byte{byte(a&0x7f) | 0x80}, s...)
		}
		b = append(b, s...)
	}
	return tlv(tagOID, b)
}

// localize is RFC 3414's key from a password (A.2): the hash of a megabyte of the password
// repeated, then bound to one engine, so that the key is of no use for another.
func localize(newHash func() hash.Hash, password string, engine []byte) []byte {
	h := newHash()
	const total = 1 << 20
	block := make([]byte, 0, 4096+len(password))
	for len(block) < 4096 {
		block = append(block, password...)
	}
	left := total
	for left > 0 {
		n := min(left, len(block))
		h.Write(block[:n])
		left -= n
	}
	ku := h.Sum(nil)
	h = newHash()
	h.Write(ku)
	h.Write(engine)
	h.Write(ku)
	return h.Sum(nil)
}

// keyLen is a localized key's length (SHA-512's), macLen what of its HMAC goes in a message
// (usmHMAC384SHA512AuthProtocol, RFC 7860).
const (
	keyLen = 64
	macLen = 48
)

// keys are a user's two keys, localized to this unit's engine.
type keys struct{ auth, priv []byte }

func makeKeys(authPassword, privPassword string, engine []byte) keys {
	return keys{auth: localize(sha512.New, authPassword, engine), priv: localize(sha512.New, privPassword, engine)}
}

// encryptCFB is AES in CFB mode with 128-bit feedback, as RFC 3826 uses it for AES-128. The
// key is AES-256's: the first 32 bytes of the localized key. (SHA-512 gives 64, so neither
// of the two ways vendors stretch a short key is needed, and their AES-256s are the same.)
func encryptCFB(key, iv, plain []byte) []byte {
	b, err := aes.NewCipher(key[:32])
	if err != nil {
		panic(err) // the length is right
	}
	out := make([]byte, len(plain))
	prev := append([]byte(nil), iv...)
	pad := make([]byte, 16)
	for i := 0; i < len(plain); i += 16 {
		b.Encrypt(pad, prev)
		n := min(16, len(plain)-i)
		for j := 0; j < n; j++ {
			out[i+j] = plain[i+j] ^ pad[j]
		}
		if n == 16 {
			prev = out[i : i+16]
		}
	}
	return out
}

// header is what a message says of its sender.
type header struct {
	engine      []byte
	boots, time uint32
	user        string
	id          uint32 // the message's
	salt        uint64 // never the same twice for one boots and time
}

// seal makes the whole SNMPv3 message (RFC 3412, RFC 3414) for a PDU: encrypted, then
// authenticated.
func seal(h header, k keys, pdu []byte) []byte {
	salt := binary.BigEndian.AppendUint64(nil, h.salt)
	iv := binary.BigEndian.AppendUint32(nil, h.boots)
	iv = binary.BigEndian.AppendUint32(iv, h.time)
	iv = append(iv, salt...)
	scoped := tlv(tagSequence, octets(h.engine), octets(nil), pdu)
	data := octets(encryptCFB(k.priv, iv, scoped))
	saltField := octets(salt)
	security := tlv(tagSequence, octets(h.engine), number(tagInteger, h.boots), number(tagInteger, h.time),
		octets([]byte(h.user)), octets(make([]byte, macLen)), saltField)
	global := tlv(tagSequence, number(tagInteger, h.id), number(tagInteger, 65507),
		octets([]byte{0x03}), // authenticated and private; no report is wanted
		number(tagInteger, 3))
	msg := tlv(tagSequence, number(tagInteger, 3), global, octets(security), data)
	// The HMAC is over the whole message with zeros in its place, just before the salt.
	at := len(msg) - len(data) - len(saltField) - macLen
	m := hmac.New(sha512.New, k.auth)
	m.Write(msg)
	copy(msg[at:at+macLen], m.Sum(nil))
	return msg
}
