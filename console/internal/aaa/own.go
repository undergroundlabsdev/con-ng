// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"encoding/json"
	"path/filepath"
	"slices"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/safefile"
)

// LDAPOn says whether this image has LDAP and the administrator who always logs in with the
// unit's own password (the build tag "ldap"). Without it a file's "ldap" and "own" are what they
// are to every image before: an unknown mode, and nothing. Tests set it.
var LDAPOn = ldapBuilt

// known is c without what this image does not have.
func (c Config) known() Config {
	if !LDAPOn {
		c.LDAP, c.Own = nil, nil
	}
	if c.Mode != "ldap" {
		c.LDAP = nil
	}
	return c
}

// FromRequest is c as somebody may have sent it: without what this image does not have, and without
// secrets in the form that only the unit's own file has.
func (c Config) FromRequest() Config {
	c = c.known()
	c.SecretSealed = ""
	if c.LDAP != nil {
		own := *c.LDAP
		own.PasswordSealed = ""
		c.LDAP = &own
	}
	return c
}

// Own is the one administrator whom no server is asked about: the unit's own password decides,
// whatever a directory says (design, section 3). The uid holds the choice to this very person.
type Own struct {
	Name string `json:"name"`
	UID  int    `json:"uid"`
}

// OwnVoid says why the choice does not hold (the servers then decide for him as for everybody);
// "": it does, or nobody is chosen.
func (c Config) OwnVoid(users *auth.Store) string {
	if c.Own == nil {
		return ""
	}
	u, ok := users.Stored(c.Own.Name)
	switch {
	case !ok:
		return "the unit has no such user any more"
	case u.UID != c.Own.UID:
		return "this is another user with the same name"
	case u.Role != auth.RoleAdmin:
		return "no longer an administrator"
	case u.MustChange:
		return "the password must be changed first"
	}
	return ""
}

// own says whether name is the one chosen, and the choice holds.
func (c Config) own(users *auth.Store, name string) bool {
	return c.Own != nil && c.Own.Name == name && c.OwnVoid(users) == ""
}

// chosen is the setting at path with nothing but the choice, which is known also while the unit's
// key, and so a secret in the setting, cannot be read. He is there for just this.
func chosen(path string) (c Config) {
	var data []byte
	if !LDAPOn || masterkey.Locked(filepath.Dir(path), false, func() (err error) {
		data, err = safefile.Read(path)
		return err
	}) != nil {
		return c
	}
	var file struct {
		Own *Own `json:"own"`
	}
	if json.Unmarshal(data, &file) == nil {
		c.Own = file.Own
	}
	return c
}

// RuleIn is Rule with him among those who keep the unit's own rights.
func (c Config) RuleIn(users *auth.Store) *auth.Rule {
	r := c.Rule()
	if r == nil || c.Own == nil || slices.Contains(r.Except, c.Own.Name) || c.OwnVoid(users) != "" {
		return r
	}
	n := *r
	n.Except = append(slices.Clone(r.Except), c.Own.Name)
	return &n
}

// OwnError: the choice cannot be saved.
type OwnError struct{ Name, Why string }

func (e *OwnError) Error() string {
	return clean(e.Name) + " cannot always log in with the unit's own password: " + e.Why
}

// checkOwn is OwnVoid for a setting to be saved. A factory password known to everybody is looked
// for as well: it could stand there without the order to change it.
func (c Config) checkOwn(users *auth.Store) error {
	if c.Own == nil {
		return nil
	}
	why := c.OwnVoid(users)
	if u, _ := users.Stored(c.Own.Name); why == "" && auth.VerifyPassword(u.Hash, auth.DefaultPassword) {
		why = "it is the factory password"
	}
	if why != "" {
		return &OwnError{c.Own.Name, why}
	}
	return nil
}

// DropOwn takes the choice out of the setting at path, for a unit without users ("reset users"): the
// uids begin anew, and the new admin would come into it. The rest stays as it stands in the file,
// with a secret that this unit cannot read, and on an image that does not know the choice too.
func DropOwn(path string) error {
	if absent(path) {
		return nil
	}
	return masterkey.Locked(filepath.Dir(path), true, func() error {
		data, err := safefile.Read(path)
		if err != nil {
			return err
		}
		if data, had := WithoutOwn(data); had {
			return masterkey.Put(path, data)
		}
		return nil
	})
}

// WithoutOwn is the setting's file without the choice, and whether there was one. A damaged file
// has none.
func WithoutOwn(data []byte) (without []byte, had bool) {
	var c map[string]json.RawMessage
	if json.Unmarshal(data, &c) != nil || c["own"] == nil {
		return data, false
	}
	delete(c, "own")
	without, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return data, false
	}
	return append(without, '\n'), true
}
