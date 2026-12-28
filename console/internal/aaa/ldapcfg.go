// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"errors"
	"fmt"
	"strings"
)

// The kinds of directory: each has its own way of saying that an account is disabled.
const (
	KindAD       = "ad"       // Active Directory
	KindIPA      = "ipa"      // FreeIPA
	KindOpenLDAP = "openldap" // OpenLDAP, 389 Directory Server
)

// LDAPConfig is what LDAP needs beside the servers, their name and the time to wait
// (Config's). The design is docs/superpowers/specs/2026-12-25-ldap-design.md, section 1. Its
// twin is console-c/aaa/ldapcfg.c, with the same texts, held by testdata/ldap/config.json.
type LDAPConfig struct {
	Kind       string `json:"kind"`       // KindAD, KindIPA, KindOpenLDAP
	Encryption string `json:"encryption"` // "ldaps" or "starttls": there is no third
	Account    string `json:"account"`    // the search account's full name
	Password   string `json:"password"`   // its password
	// PasswordSealed is the password as the file has it while the unit seals its secrets, and in a
	// setting that was read only if it could not be opened (as Config.SecretSealed).
	PasswordSealed string `json:"password_sealed,omitempty"`

	// CA is the CASum of the CA the password was entered with. With another one the password counts as
	// lost, so that a restored CA file cannot lead it to somebody else's server.
	CA string `json:"ca_sha256,omitempty"`

	Base      string `json:"base"`       // where the users are
	Filter    string `json:"filter"`     // ParseFilter's
	Group     string `json:"group"`      // the full name of a group the user must be in; "": none
	Keys      bool   `json:"keys"`       // look up SSH keys
	KeyField  string `json:"key_field"`  // the field with them
	KeepHours int    `json:"keep_hours"` // how long keys work without a server
}

// LDAPPreset is the ready-made setting of a kind; the account, its password and the base are
// the site's own.
func LDAPPreset(kind string) LDAPConfig {
	c := LDAPConfig{Kind: kind, Encryption: "ldaps", KeyField: "sshPublicKey", KeepHours: 24}
	switch kind {
	case KindAD:
		c.Filter = "(&(objectCategory=person)(objectClass=user)(sAMAccountName={user}))"
	case KindIPA:
		c.Filter = "(&(objectClass=posixAccount)(uid={user}))"
		c.KeyField = "ipaSshPubKey"
	case KindOpenLDAP:
		c.Filter = "(&(objectClass=inetOrgPerson)(uid={user}))"
	}
	return c
}

const (
	ldapNameMax = 512 // bytes of a full name (DN) or a base
	ldapPassMax = 128
	ldapKeepMax = 168
)

func oneLine(s string, most int) bool {
	return len(s) <= most && !strings.ContainsAny(s, "\r\n\x00")
}

// Validate says whether the setting can be used.
func (c *LDAPConfig) Validate() error {
	switch c.Kind {
	case KindAD, KindIPA, KindOpenLDAP:
	default:
		return errors.New("the kind of directory: ad, ipa or openldap")
	}
	if c.Encryption != "ldaps" && c.Encryption != "starttls" {
		return errors.New("the encryption: ldaps or starttls (there is no unencrypted LDAP here)")
	}
	if c.Account == "" || !oneLine(c.Account, ldapNameMax) {
		return errors.New("the search account: its full name, 1 to 512 bytes on one line")
	}
	if c.Password == "" || len(c.Password) > ldapPassMax {
		return errors.New("the search account's password: 1 to 128 bytes")
	}
	if c.Base == "" || !oneLine(c.Base, ldapNameMax) {
		return errors.New("the search base: 1 to 512 bytes on one line")
	}
	if _, err := ParseFilter(c.Filter); err != nil {
		return fmt.Errorf("the user filter: %w", err)
	}
	if !oneLine(c.Group, ldapNameMax) {
		return errors.New("the group: its full name, at most 512 bytes on one line")
	}
	if (c.Keys || c.KeyField != "") && !fieldName(c.KeyField) {
		return errors.New("the field with the keys: a field's name, such as sshPublicKey")
	}
	if c.KeepHours < 0 || c.KeepHours > ldapKeepMax {
		return errors.New("the keys work without a server for 0 to 168 hours")
	}
	return nil
}
