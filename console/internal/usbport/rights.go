// SPDX-License-Identifier: GPL-2.0-only

package usbport

import (
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/portlabel"
)

// The rights on the USB consoles, kept with them (auth.USBRights): a port that is forgotten
// takes its rights along, and a new one has none.

var _ auth.USBRights = (*Manager)(nil)

// RightsOf is a user's rights, by number.
func (m *Manager) RightsOf(name string, uid int) map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return rightsOf(m.defs, name, uid)
}

func rightsOf(defs []Def, name string, uid int) map[string]string {
	var out map[string]string
	for _, d := range defs {
		for _, r := range d.Rights {
			if r.User == name && r.UID == uid {
				if out == nil {
					out = map[string]string{}
				}
				out[strconv.Itoa(d.N)] = r.Level
			}
		}
	}
	return out
}

// SetRights makes grants all the rights a user has.
func (m *Manager) SetRights(name string, uid int, grants map[string]string) error {
	if err := m.Err(); err != nil {
		return fmt.Errorf("the USB consoles could not be loaded: %w", err)
	}
	m.set.Lock()
	defer m.set.Unlock()
	defs := m.Defs()
	for i := range defs {
		d := &defs[i]
		rs := slices.DeleteFunc(slices.Clone(d.Rights), func(r Right) bool { return r.User == name })
		if l, ok := grants[strconv.Itoa(d.N)]; ok {
			rs = append(rs, Right{User: name, UID: uid, Level: l})
			slices.SortFunc(rs, func(a, b Right) int { return strings.Compare(a.User, b.User) })
		}
		d.Rights = rs
	}
	if len(rightsOf(defs, name, uid)) != len(grants) {
		for k := range grants {
			n, _ := strconv.Atoi(k)
			if !slices.ContainsFunc(defs, func(d Def) bool { return d.N == n }) {
				return fmt.Errorf("there is no USB console %s", portlabel.Label(n))
			}
		}
	}
	if err := checkAll(defs); err != nil {
		return err
	}
	if err := m.save(defs); err != nil {
		return fmt.Errorf("the rights on the USB consoles were not kept: %w", err)
	}
	m.setDefs(defs)
	return nil
}

func (m *Manager) setDefs(defs []Def) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.defs = defs
}

// KeepRights takes away the rights of whom keep does not name. They are gone from now on; if
// they cannot be taken out of the file, that is the error, and it is written later.
func (m *Manager) KeepRights(keep func(name string, uid int) bool) error {
	if m.Err() != nil {
		return nil // nobody has any
	}
	m.set.Lock()
	defer m.set.Unlock()
	defs, changed := kept(m.Defs(), keep)
	if !changed {
		return nil
	}
	m.setDefs(defs)
	return m.save(defs)
}

// kept is defs with the rights of those keep names, and whether that is a change.
func kept(defs []Def, keep func(name string, uid int) bool) (out []Def, changed bool) {
	out = slices.Clone(defs)
	for i := range out {
		rs := slices.DeleteFunc(slices.Clone(out[i].Rights), func(r Right) bool { return !keep(r.User, r.UID) })
		if len(rs) != len(out[i].Rights) {
			out[i].Rights, changed = rs, true
		}
	}
	return out, changed
}

// gone takes away the rights of who is no user any more: a command changed the accounts.
// Called with m.set held, so that who was just made a user, and then given a right, is seen.
func (m *Manager) gone() (changed bool) {
	defs := m.Defs()
	if m.Users == nil || !slices.ContainsFunc(defs, func(d Def) bool { return len(d.Rights) > 0 }) {
		return false
	}
	uids := m.Users()
	defs, changed = kept(defs, func(name string, uid int) bool { return uids[name] == uid })
	if changed {
		m.setDefs(defs)
	}
	return changed
}

// KeepRightsIn is KeepRights for the file in dir, by write, with no service running on it. A
// file that cannot be read gives nobody a right, and is left alone.
func KeepRightsIn(dir string, keep func(name string, uid int) bool, write func(path string, data []byte) error) error {
	defs, err := Load(dir)
	if err != nil {
		return nil
	}
	defs, changed := kept(defs, keep)
	if !changed {
		return nil
	}
	data, err := Encode(defs)
	if err != nil {
		return err
	}
	return write(filepath.Join(dir, File), data)
}
