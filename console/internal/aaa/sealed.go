// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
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

// The shared secret and the TLS key are kept sealed when that is wanted (package masterkey):
// the secret in the field secret_sealed, a key in a PEM block of its own type, with the sealed
// text on a line of its own. An image that does not know them finds a setting it cannot use,
// and leaves the file alone.

// bind is what the sealed secret belongs to: with another server it does not open.
func (c Config) bind() []string {
	return []string{c.Mode, c.Transport, strings.Join(c.Servers, ","), c.ServerName}
}

// ldapBind is the same for the search account's password.
func (c Config) ldapBind() []string {
	return []string{c.LDAP.Encryption, strings.Join(c.Servers, ","), c.ServerName, c.LDAP.Account, c.LDAP.CA}
}

// CASum names a CA (LDAPConfig.CA).
func CASum(caPEM []byte) string {
	if len(caPEM) == 0 {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(caPEM))
}

const whyOtherCA = "it was entered for another CA of the servers"

// besides checks c, a setting just read, against the CA beside it: with another one its password is
// not used, whether or not it would open.
func (c Config) besides(ca []byte) Config {
	if c.Mode != "ldap" || c.LDAP == nil || c.LDAP.Password == "" && c.LDAP.PasswordSealed == "" || c.LDAP.CA == CASum(ca) {
		return c
	}
	own := *c.LDAP
	if own.Password != "" {
		own.PasswordSealed = "-" // as one that does not open: there is one, but not for this CA
	}
	own.Password = ""
	c.LDAP, c.why, c.otherCA, c.unread = &own, whyOtherCA, true, nil
	return c
}

// LostError: the setting is whole, but the unit's master key does not open its secret or key.
type LostError struct{ what, why string }

func (e *LostError) Error() string {
	return fmt.Sprintf("the saved %s cannot be read (%s)", e.what, e.why)
}

// Lost is why the saved shared secret, or the search account's password, cannot be read, nil if it can or there is none.
func (c Config) Lost() error {
	if c.LDAP != nil {
		if c.LDAP.Password != "" || c.LDAP.PasswordSealed == "" {
			return nil
		}
		return &LostError{"password of the search account", c.why}
	}
	if c.Secret != "" || c.SecretSealed == "" {
		return nil
	}
	return &LostError{"shared secret of the login servers", c.why}
}

// KeepSecret gives c the secret of the setting before it, even one that cannot be read.
func (c *Config) KeepSecret(old Config) {
	if c.LDAP != nil {
		if old.LDAP != nil {
			own := *c.LDAP
			own.Password, own.PasswordSealed = old.LDAP.Password, old.LDAP.PasswordSealed
			c.LDAP, c.why, c.unread = &own, old.why, old.unread
		}
		return
	}
	if old.LDAP != nil {
		return
	}
	c.Secret, c.SecretSealed, c.why, c.unread = old.Secret, old.SecretSealed, old.why, old.unread
}

// KeepBind is KeepSecret for the search account's password: it goes only to whom it was entered for,
// so that nobody can have it sent to a server of his own. c.LDAP.CA is the CA it would be used with.
func (c *Config) KeepBind(old Config) error {
	if old.LDAP == nil || old.LDAP.Password == "" && old.LDAP.PasswordSealed == "" {
		return nil // there is none: Validate says so
	}
	if !slices.Equal(c.ldapBind(), old.ldapBind()) {
		return errors.New("enter the search account's password again: it is kept only for the servers, encryption, server name, CA and account it was entered for")
	}
	c.KeepSecret(old)
	return c.Lost()
}

// Unread is why nobody knows now whether the secret can be read, nil if that is known. The setting
// itself is as its file says; the secret cannot be kept with a change of it (it is sealed for this one).
func (c Config) Unread() error { return c.unread }

// IsUnread says whether err is that a file of the setting, or the unit's key, cannot be read just
// now, so that nobody knows what it says.
func IsUnread(err error) bool {
	var u *unreadError
	return errors.As(err, &u)
}

// needsSecret: the setting asks its servers with the shared secret. (LDAP goes on without its
// password: the keys that are kept count, and nobody is asked.)
func (c Config) needsSecret() bool { return c.Mode != "off" && c.Mode != "ldap" && c.Transport == "" }

// open makes c what it is with its secret opened, or as it is with why not. An error: nobody
// knows now whether it can be opened, so that nothing else may be taken for it.
func (c Config) open() (Config, error) {
	if c.Secret != "" { // in clear: written later, by an image that does not know the other
		c.SecretSealed = ""
	}
	if c.SecretSealed != "" {
		s, err := masterkey.OpenText("aaa-secret", c.bind(), c.SecretSealed)
		if errors.Is(err, masterkey.ErrKeyUnread) {
			return c, &unreadError{err}
		} else if err != nil {
			c.why = masterkey.Why(err)
		} else {
			c.Secret, c.SecretSealed = s, ""
		}
	}
	if c.LDAP == nil {
		return c, nil
	}
	own := *c.LDAP
	c.LDAP = &own
	if own.Password != "" {
		own.PasswordSealed = ""
	}
	if own.PasswordSealed != "" {
		s, err := masterkey.OpenText("ldap-bind", c.ldapBind(), own.PasswordSealed)
		if errors.Is(err, masterkey.ErrKeyUnread) {
			return c, &unreadError{err}
		} else if err != nil {
			c.why = masterkey.Why(err)
		} else {
			own.Password, own.PasswordSealed = s, ""
		}
	}
	return c, nil
}

// decode reads what Encode wrote, and checks it; a lost secret is no error here.
func decode(data []byte) (Config, error) {
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return Config{}, err
	}
	if c.Mode == "" {
		c.Mode = "off"
	}
	c, err := c.known().open()
	if err != nil && c.needsSecret() {
		return Config{}, err
	} else if err != nil { // who decides a login is known all the same
		c.why, c.unread = masterkey.Why(errors.Unwrap(err)), err
	}
	v := c
	if c.Lost() != nil {
		if v.LDAP != nil {
			own := *v.LDAP
			own.Password, own.PasswordSealed = "-", ""
			v.LDAP = &own
		} else {
			v.Secret, v.SecretSealed = "-", ""
		}
	}
	if err := v.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// LoadKept is LoadPlain for whoever goes on with a setting whose secret cannot be read (Lost).
func LoadKept(path string) (c Config, err error) {
	var data []byte
	err = masterkey.Locked(filepath.Dir(path), false, func() (err error) {
		data, err = safefile.Read(path)
		return err
	})
	if err != nil && absent(path) {
		return Config{Mode: "off"}, nil
	}
	if err != nil {
		return Config{}, &unreadError{err}
	}
	if c, err = decode(data); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	if c.Mode == "ldap" { // (one that cannot be read just now is none to ask with: ldapCA)
		if ca, err := safefile.Read(filepath.Join(filepath.Dir(path), CAFile)); err == nil || absent(filepath.Join(filepath.Dir(path), CAFile)) {
			c = c.besides(ca)
		}
	}
	return c, nil
}

// Encode is the setting as its file has it, the secret in the form wanted.
func Encode(c Config) ([]byte, error) {
	if c.Mode != "ldap" {
		c.LDAP = nil
	}
	c, err := c.open()
	if err != nil {
		return nil, err
	}
	if c.Secret != "" && masterkey.Wanted() {
		s, err := masterkey.SealText("aaa-secret", c.bind(), c.Secret)
		if err != nil {
			return nil, fmt.Errorf("the shared secret could not be encrypted: %w", err)
		}
		c.Secret, c.SecretSealed = "", s
	}
	if c.LDAP != nil && c.LDAP.Password != "" && masterkey.Wanted() { // (open made it our own)
		s, err := masterkey.SealText("ldap-bind", c.ldapBind(), c.LDAP.Password)
		if err != nil {
			return nil, fmt.Errorf("the search account's password could not be encrypted: %w", err)
		}
		c.LDAP.Password, c.LDAP.PasswordSealed = "", s
	}
	data, err := json.MarshalIndent(c, "", "  ")
	return append(data, '\n'), err
}

const (
	sealedBegin = "-----BEGIN CON-NG SEALED KEY-----\n"
	sealedEnd   = "-----END CON-NG SEALED KEY-----\n"
)

// bindPEM is what a file's private key belongs to: its first certificate, or none yet.
func bindPEM(b []byte) []string {
	for {
		var blk *pem.Block
		if blk, b = pem.Decode(b); blk == nil {
			return []string{"pending"}
		}
		if blk.Type == "CERTIFICATE" {
			return []string{base64.StdEncoding.EncodeToString(blk.Bytes)}
		}
	}
}

// openPEM is a file with its private key in clear; a LostError, with the file as it is, if the
// key does not open.
func openPEM(b []byte) ([]byte, error) {
	before, rest, found := strings.Cut(string(b), sealedBegin)
	if !found {
		return b, nil
	}
	text, after, _ := strings.Cut(rest, "\n")
	after = strings.TrimPrefix(after, sealedEnd)
	if keyOnly([]byte(before+after)) != nil { // (in clear too: the later one)
		return []byte(before + after), nil
	}
	key, err := masterkey.OpenText("aaa-client-key", bindPEM([]byte(before+after)), text)
	if errors.Is(err, masterkey.ErrKeyUnread) {
		return b, &unreadError{err}
	}
	if err != nil {
		return b, &LostError{"private key for the login servers", masterkey.Why(err)}
	}
	return []byte(before + key + after), nil
}

// wantPEM is a file in the form wanted; one whose key does not open stays as it is, with the
// LostError.
func wantPEM(b []byte) ([]byte, error) {
	b, err := openPEM(b)
	key := keyOnly(b)
	if err != nil || key == nil || !masterkey.Wanted() {
		return b, err
	}
	var out []byte
	for rest := b; ; {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		if !strings.HasSuffix(blk.Type, "PRIVATE KEY") {
			out = append(out, pem.EncodeToMemory(blk)...)
		}
	}
	s, err := masterkey.SealText("aaa-client-key", bindPEM(b), string(key))
	if err != nil {
		return nil, fmt.Errorf("the private key could not be encrypted: %w", err)
	}
	return []byte(string(out) + sealedBegin + s + "\n" + sealedEnd), nil
}

// readPEM reads one of the TLS files with its key in clear (openPEM).
func readPEM(path string) (b []byte, err error) {
	err = masterkey.Locked(filepath.Dir(path), false, func() (err error) {
		b, err = safefile.Read(path)
		return err
	})
	if err != nil {
		return nil, err
	}
	return openPEM(b)
}

// writePrivate writes one of the TLS files, root's alone, whole or not at all, with its key in
// the form wanted.
func writePrivate(path string, data []byte) error {
	return masterkey.Locked(filepath.Dir(path), true, func() error {
		b, err := wantPEM(data)
		if err != nil {
			return err
		}
		return masterkey.Put(path, b)
	})
}

// IsLost says whether err is a secret or key that the unit's master key does not open.
func IsLost(err error) bool {
	l := (*LostError)(nil)
	return errors.As(err, &l)
}

// CheckClient checks a ClientFile from a backup and gives it in the form wanted. One whose key
// this unit cannot open is kept as it is (LostIn says so).
func CheckClient(data []byte) ([]byte, error) {
	out, err := wantPEM(data)
	if IsLost(err) {
		if in := infoOf(data); in.Cert == "" {
			return nil, errors.New("no certificate in it")
		}
		return data, nil
	}
	if err != nil {
		return nil, err
	}
	if both, err := openPEM(out); err != nil {
		return nil, err
	} else if _, err := tls.X509KeyPair(both, both); err != nil {
		return nil, err
	}
	return out, nil
}

// LostIn is what of a setting's files (nil: not there) this unit cannot use, for people.
func LostIn(setting, ca, client []byte) (lost []string) {
	if c, err := decode(setting); setting != nil && err == nil {
		if err := c.besides(ca).Lost(); err != nil {
			lost = append(lost, err.Error())
		}
	}
	if _, err := openPEM(client); IsLost(err) {
		lost = append(lost, err.Error())
	}
	return lost
}

// asWanted says whether a secret, in clear or sealed, is in the form wanted (or there is none).
func asWanted(clear, sealed string) bool {
	return clear == "" && (masterkey.Wanted() || sealed == "") || clear != "" && sealed == "" && !masterkey.Wanted()
}

// Reform writes the files of the setting in dir again in the form wanted, those that are not in
// it. A damaged one is left alone.
func Reform(dir string) error {
	return masterkey.Locked(dir, true, func() error {
		for _, name := range []string{File, ClientFile, PendingKeyFile} {
			path := filepath.Join(dir, name)
			b, err := safefile.Read(path)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			out := b
			if name == File {
				var c Config
				if json.Unmarshal(b, &c) != nil || asWanted(c.Secret, c.SecretSealed) && (c.LDAP == nil || asWanted(c.LDAP.Password, c.LDAP.PasswordSealed)) {
					continue
				}
				out, err = Encode(c)
			} else if masterkey.Wanted() && keyOnly(b) == nil || !masterkey.Wanted() && !bytes.Contains(b, []byte(sealedBegin)) {
				continue // sealed again it would only have another nonce
			} else if out, err = wantPEM(b); IsLost(err) {
				continue
			}
			if err != nil {
				return err
			}
			if string(out) == string(b) {
				continue
			}
			if err := masterkey.Put(path, out); err != nil {
				return err
			}
		}
		return nil
	})
}

// Unread is what of the setting in dir the unit cannot open, for people.
func Unread(dir string) []string {
	setting, _ := safefile.Read(filepath.Join(dir, File))
	client, _ := safefile.Read(filepath.Join(dir, ClientFile))
	ca, _ := safefile.Read(filepath.Join(dir, CAFile))
	return LostIn(setting, ca, client)
}
