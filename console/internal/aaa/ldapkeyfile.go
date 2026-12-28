// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"

	"con-ng/console/internal/safefile"
)

// The SSH keys from a directory that are in force, on their way to sshd: the service writes them,
// in memory, and "con-consoled accounts" (root) adds them to the users' key files (design, section
// 4). The reader trusts nothing the service's account could have put there.

// LDAPKeysFile is the file's name beside the attach socket.
const LDAPKeysFile = "ldap-keys.json"

const ldapKeysMax = 512 << 10

var keysName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,63}$`)

type keysPerson struct {
	Name string   `json:"name"`
	ID   string   `json:"id"`
	Keys []string `json:"keys"`
}

type keysData struct {
	People []*keysPerson `json:"people"`
}

// WriteLDAPKeys writes the file if its content is another. Somebody with a name that cannot be is
// left out (LDAP.LeftOut has him). If it cannot be written and the old one has a key that nobody
// should have any more, the old one goes: that works on a full disk too.
func WriteLDAPKeys(path string, people []PersonKeys) error {
	err := writeLDAPKeys(path, people)
	if err == nil || absent(path) {
		return err
	}
	old, bad := ReadLDAPKeys(path)
	for who, keys := range old.by {
		i := slices.IndexFunc(people, func(p PersonKeys) bool { return p.Name == who[0] && p.ID == who[1] })
		for _, key := range keys {
			if i < 0 || !slices.Contains(people[i].Keys, key) {
				bad = errors.New("withdrawn")
			}
		}
	}
	if bad != nil {
		if gone := safefile.Remove(path); gone != nil {
			return errors.Join(err, gone)
		}
		return fmt.Errorf("%w; nobody has keys from LDAP until it can be", err)
	}
	return err
}

func writeLDAPKeys(path string, people []PersonKeys) error {
	d := keysData{People: []*keysPerson{}}
	for _, p := range people {
		if !keysName.MatchString(p.Name) {
			continue
		}
		d.People = append(d.People, &keysPerson{p.Name, p.ID, p.Keys})
	}
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if len(b) > ldapKeysMax {
		return errors.New("too many keys")
	}
	if old, err := safefile.ReadMax(path, ldapKeysMax); err == nil && bytes.Equal(old, b) {
		return nil
	}
	return safefile.Write(path, b, 0o600)
}

// LDAPKeys are the keys read from the file.
type LDAPKeys struct{ by map[[2]string][]string }

// ReadLDAPKeys reads the file; a missing one has no keys, a damaged one gives an error and none.
func ReadLDAPKeys(path string) (LDAPKeys, error) {
	b, err := safefile.ReadMax(path, ldapKeysMax)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		return LDAPKeys{}, err
	}
	var d keysData
	if err := json.Unmarshal(b, &d); err != nil {
		return LDAPKeys{}, fmt.Errorf("%s: %w", path, err)
	}
	k := LDAPKeys{map[[2]string][]string{}}
	ids := map[string]bool{}
	for _, p := range d.People {
		if p == nil || !personID(p.ID) || ids[p.ID] || len(p.Keys) > dirKeysMax {
			return LDAPKeys{}, fmt.Errorf("%s: a person who cannot be", path)
		}
		ids[p.ID] = true
		for _, key := range p.Keys {
			if again, why := directoryKey([]byte(key)); why != "" || again != key {
				return LDAPKeys{}, fmt.Errorf("%s: something that is no key", path)
			}
		}
		if keysName.MatchString(p.Name) { // else he alone has none
			k.by[[2]string{p.Name, p.ID}] = p.Keys
		}
	}
	return k, nil
}

// For are the keys of the user with this name who is this very person: never those of an account of
// the unit's own.
func (k LDAPKeys) For(name, id string) []string {
	if name == "root" || name == "recovery" || id == LocalID(0) {
		return nil
	}
	return k.by[[2]string{name, id}]
}
