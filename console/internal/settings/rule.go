// SPDX-License-Identifier: GPL-2.0-only

package settings

import (
	"encoding/json"
	"path/filepath"
	"slices"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/portlabel"
)

// rule makes up the numbers in the login servers' rule (aaa.json) that are not serial ports:
// what a login server may give rights on is a right too, and follows the choices like one.
type rule struct {
	unit, backup     *aaa.Config // nil: none, or not to be read
	units, backups   map[int]bool
	unitOn, backupOn bool
	over             bool         // the backup's level is no higher: numbers of the unit's may come over
	start, end       map[int]bool // the unit's until the new devices are there, and what holds then
}

// ruleOf reads the rule of the unit and, if it has an aaa.json, of the backup (files, checked).
func ruleOf(files map[string][]byte, dir string) *rule {
	r := &rule{}
	numbers := func(c *aaa.Config) (map[int]bool, bool) {
		out := map[int]bool{}
		if c == nil || c.Rights == nil {
			return out, false
		}
		ns, _ := auth.ParsePorts(c.Rights.Ports)
		for _, n := range ns {
			out[n] = true
		}
		return out, c.Rule() != nil
	}
	if c, err := aaa.LoadKept(filepath.Join(dir, aaa.File)); err == nil {
		r.unit = &c
	}
	if data, ok := files[aaa.File]; ok {
		c := aaa.Config{}
		if json.Unmarshal(data, &c) == nil {
			r.backup = &c
		}
	}
	r.units, r.unitOn = numbers(r.unit)
	r.backups, r.backupOn = numbers(r.backup)
	r.over = r.unitOn && r.backup != nil && r.backup.Rights != nil && r.backup.Rights.NoMoreThan(*r.unit.Rights)
	r.start = map[int]bool{}
	r.end = map[int]bool{}
	base := r.units
	if r.backup != nil {
		base = r.backups
	}
	for n := 1; n <= auth.MaxPorts; n++ {
		r.start[n], r.end[n] = r.units[n], base[n]
	}
	return r
}

// gives says whether the backup's rule gives a right at n.
func (r *rule) gives(n int) bool { return r.backupOn && r.backups[n] }

// part makes up the numbers first to last, whose devices t has. lost are those that the unit's
// rule gave on a device that stays, and the rule after the restore does not, though nobody asked
// for the backup's.
func (r *rule) part(t table, first, last int) (lost []int) {
	for n := first; n <= last; n++ {
		_, here := t.now[n]
		stays := !slices.Contains(t.changed(), n)
		r.start[n] = r.units[n] && stays
		has, its := r.start[n], false
		if r.backup != nil {
			has = has && r.over
			if its = t.rights && (t.settings || t.same(n)); its {
				has = r.backups[n] && !t.strange(n)
			}
		}
		r.end[n] = has
		if r.unitOn && r.units[n] && here && stays && !its && !(has && (r.backup == nil || r.backupOn)) {
			lost = append(lost, n)
		}
	}
	return lost
}

// checkOn is the backup's aaa.json without its rule for rights, if it has an outside check: to be
// there, with its CA and certificate, before the backup's users. Their own passwords would count
// until then (in the service if it is cut short, and in pam_slc while the service is away): with no
// check on the unit, and with the unit's own servers and a CA that is not theirs.
// nil: the backup has none.
func (r *rule) checkOn() ([]byte, error) {
	if r.backup == nil || r.backup.Mode == "off" || r.backup.Mode == "" {
		return nil, nil
	}
	c := *r.backup
	c.Rights = nil // it may give them on devices that are not there yet
	return aaa.Encode(c)
}

// files are aaa.json until the new devices are there, nil if it can stay, and as it is to be,
// nil if out (the backup's) or the unit's is it.
func (r *rule) files() (start, end []byte, err error) {
	differs := func(a, b map[int]bool) bool {
		for n := range portlabel.LastUSB + 1 {
			if a[n] != b[n] {
				return true
			}
		}
		return false
	}
	with := func(c aaa.Config, ns map[int]bool) ([]byte, error) {
		var list []int
		for n := range portlabel.LastUSB + 1 {
			if ns[n] {
				list = append(list, n)
			}
		}
		rights := *c.Rights
		rights.Ports = auth.PortsText(list)
		c.Rights = &rights
		return aaa.Encode(c)
	}
	if r.unit != nil && r.unit.Rights != nil && differs(r.start, r.units) {
		if start, err = with(*r.unit, r.start); err != nil {
			return nil, nil, err
		}
	}
	if r.backup != nil && r.backup.Rights != nil && differs(r.end, r.backups) {
		end, err = with(*r.backup, r.end)
	}
	return start, end, err
}
