// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"con-ng/console/internal/auth"
)

const (
	dirKeysMax   = 16   // keys used of one person
	dirValuesMax = 32   // values of a field: more, and the entry cannot be used
	dirValueMax  = 4096 // bytes of a value of the key field
)

// DirectoryKeys sorts the values of the key field (design, section 4): the keys that work, each
// written anew as type and base64, and for each other value why it does not. A line with options
// is refused whole: without them "only from this address" would become "from anywhere". The
// twin is console-c/aaa/ldapkeys.c, held by testdata/ldap/keys.json.
func DirectoryKeys(values [][]byte) (keys, refused []string) {
	for _, v := range values {
		k, why := directoryKey(v)
		switch {
		case why != "":
			refused = append(refused, why)
		case slices.Contains(keys, k):
		case len(keys) == dirKeysMax:
			refused = append(refused, fmt.Sprintf("more than %d keys: this one is not used", dirKeysMax))
		default:
			keys = append(keys, k)
		}
	}
	return keys, refused
}

func directoryKey(v []byte) (key, why string) {
	const notKey = "this is not an SSH key"
	if len(v) > dirValueMax {
		return "", fmt.Sprintf("a value of %d bytes is too long (at most %d)", len(v), dirValueMax)
	}
	typ, blob := blobType(v), v // FreeIPA's field may hold the key's bytes alone
	if typ == "" {
		line := strings.Trim(string(v), " \t\r\n")
		for i := range len(line) {
			if line[i] < 0x20 && line[i] != '\t' || line[i] == 0x7f {
				return "", "the value holds a control character"
			}
		}
		f := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' })
		if len(f) == 0 {
			return "", notKey
		}
		if !keyType(f[0]) {
			if len(f) == 1 { // or its base64
				blob, _ = base64.StdEncoding.DecodeString(f[0])
				typ = blobType(blob)
			}
			if typ == "" {
				if slices.ContainsFunc(f[1:], keyType) {
					return "", "a key with options in front of it (such as from= or command=) is refused whole"
				}
				return "", notKey
			}
		} else {
			typ, blob = f[0], nil
			if len(f) > 1 {
				blob, _ = base64.StdEncoding.DecodeString(f[1])
			}
		}
	}
	if strings.HasSuffix(typ, "-cert-v01@openssh.com") {
		return "", "a certificate is not a key"
	}
	if !slices.Contains(auth.KeyTypes, typ) {
		return "", keyName(typ, blob) + ": this unit takes " + strings.Join(auth.KeyTypes, ", ") +
			" only. Make one with `ssh-keygen -t ed25519` and add it to your entry in the directory; the old one can stay there for other machines."
	}
	key = typ + " " + base64.StdEncoding.EncodeToString(blob)
	if _, err := auth.CleanKey(key); err != nil {
		return "", "the key itself is not an " + typ + " public key"
	}
	return key, ""
}

// keyType says whether s is the name of a type of SSH key.
func keyType(s string) bool {
	return slices.Contains([]string{"ssh-ed25519", "ssh-rsa", "ssh-dss", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
		"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"}, s) || strings.HasSuffix(s, "-cert-v01@openssh.com")
}

// blobType is the type a key in SSH's wire form names, "" if b is none.
func blobType(b []byte) string {
	if t, _, ok := sshString(b); ok && keyType(string(t)) {
		return string(t)
	}
	return ""
}

func sshString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 || uint64(binary.BigEndian.Uint32(b)) > uint64(len(b)-4) {
		return nil, nil, false
	}
	n := 4 + int(binary.BigEndian.Uint32(b))
	return b[4:n], b[n:], true
}

// keyName is a key that the unit does not take, for people.
func keyName(typ string, blob []byte) string {
	switch {
	case typ == "ssh-rsa":
		_, rest, ok := sshString(blob)
		if ok {
			_, rest, ok = sshString(rest)
		}
		if ok {
			if n, _, ok := sshString(rest); ok && len(bytes.TrimLeft(n, "\x00")) > 0 {
				return fmt.Sprintf("RSA key of %d bits", new(big.Int).SetBytes(n).BitLen())
			}
		}
		return "RSA key"
	case typ == "ssh-dss":
		return "DSA key"
	case strings.HasPrefix(typ, "ecdsa-sha2-nistp"):
		return "ECDSA P-" + strings.TrimPrefix(typ, "ecdsa-sha2-nistp") + " key"
	case strings.HasPrefix(typ, "sk-"):
		return "security key (" + typ + ")"
	}
	return typ + " key"
}
