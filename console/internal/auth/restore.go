// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"encoding/json"
	"errors"
	"maps"
)

// What a restore of the settings (package settings) needs of the accounts: the users of a
// file that is not in use, the same file with other rights on the systems, and a store that
// goes on with what it has until the service starts again on what was restored.

// UsersIn is the users in data, an accounts file's text, by name.
func UsersIn(data []byte) (map[string]User, error) {
	list, _, err := parseStore("users.json", data)
	return list, err
}

// UsersAt is the users in the accounts file at path, as a store would read it.
func UsersAt(path string) (map[string]User, error) {
	list, _, _, err := readStore(path)
	return list, err
}

// WithSystems is data, an accounts file's text, with the grants of gives each user in place
// of those on systems it has; all else, fields of a later release too, stays as it is.
// changed says whether that makes a difference (data is given back if not).
func WithSystems(data []byte, of func(User) map[string]string) (out []byte, changed bool, err error) {
	list, err := UsersIn(data)
	if err != nil {
		return nil, false, err
	}
	all := map[string]json.RawMessage{}
	var users []map[string]json.RawMessage
	if err := json.Unmarshal(data, &all); err != nil {
		return nil, false, err
	}
	if len(list) == 0 {
		return data, false, nil
	}
	if err := json.Unmarshal(all["users"], &users); err != nil {
		return nil, false, err
	}
	for _, u := range users {
		var name string
		if err := json.Unmarshal(u["name"], &name); err != nil {
			return nil, false, err
		}
		has := list[name]
		g := of(has)
		if maps.Equal(g, has.Systems) {
			continue
		}
		changed = true
		delete(u, "systems")
		if len(g) > 0 {
			if u["systems"], err = json.Marshal(g); err != nil {
				return nil, false, err
			}
		}
	}
	if !changed {
		return data, false, nil
	}
	if all["users"], err = json.Marshal(users); err != nil {
		return nil, false, err
	}
	out, err = json.MarshalIndent(all, "", "  ")
	return append(out, '\n'), true, err
}

// ErrRestored refuses a change after a restore.
var ErrRestored = errors.New("the settings were restored: the service is starting again")

// Frozen says whether the settings were restored and the service is about to start again: what
// asks the store for a right to something new is to be refused then (ErrRestored).
func (s *Store) Frozen() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.frozen
}

// Freeze (on) has the store go on with the users and rights it has, whatever is written to
// its files, and refuse every change: a restore writes the files, whose rights go with ports
// that this run of the service does not have. Off, it reads the files anew.
func (s *Store) Freeze(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.frozen, s.seen = on, fileStamp{}
	s.refresh()
}
