// SPDX-License-Identifier: GPL-2.0-only

package userdb

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/pushed"
)

// Level is what somebody with this level on a unit's branch is on the unit itself; "" is nobody
// there. This is the only place that says so.
func Level(l rights.Level) string {
	switch l {
	case rights.Viewer:
		return pushed.Viewer
	case rights.Operator:
		return pushed.Operator
	case rights.Admin:
		return pushed.Admin
	}
	return ""
}

// Look is what the units' lists are made of, read from the database once for all of them and used
// without holding it. Lists, keys, epochs and the position are of the same moment.
type Look struct {
	Seq, Generation uint64
	Run             string // the one that goes on; "": not written yet, and no list may be made

	name   string // mothership's
	runs   []store.UsersRun
	tree   rights.Tree
	people []person
	units  map[string]Unit
}

type person struct {
	pushed.User // without the level
	groups      []string
	size        int // of the entry, without the level
}

// Unit is a unit as the database has it.
type Unit struct {
	Name, Branch string
	Key          string // the hash of the key accepted for it
	Epoch        uint64
}

// See looks at the database. Somebody without a number, or with the name of one of a unit's own
// accounts, is in no list.
func See(v *store.View) *Look {
	m := v.Meta()
	k := &Look{Seq: v.Seq(), Generation: m.Generation, Run: v.Run(), runs: m.UsersRuns, tree: rights.NewTree(v), units: map[string]Unit{}}
	for _, s := range v.Motherships() {
		if s.Role == "primary" {
			k.name = s.Name
		}
	}
	for _, d := range v.Devices() {
		k.units[d.ID] = Unit{Name: d.Name, Branch: d.Branch, Key: d.UsersKey, Epoch: d.UsersEpoch}
	}
	for _, u := range v.Users() {
		if u.Number == 0 || auth.ReservedName(u.Name) {
			continue
		}
		p := person{User: pushed.User{ID: u.ID, Number: int(u.Number), Name: u.Name, Keys: u.Keys}, groups: u.Groups}
		if SendsHash(u) {
			p.Hash = u.Hash
		}
		p.size = pushed.Size(p.User)
		k.people = append(k.people, p)
	}
	slices.SortFunc(k.people, func(a, b person) int { return cmp.Compare(a.Number, b.Number) })
	return k
}

// Unit is the unit with this id, if there is one.
func (k *Look) Unit(id string) (Unit, bool) { u, ok := k.units[id]; return u, ok }

// MadeAt is a list's time as it is written.
func MadeAt(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// List is the list for a unit, without the time it was made: everybody who has a right there, by
// number. If the unit takes fewer, left is how many are not in it: first those who have neither a
// hash nor a key, then those of the lowest level, of them those with the highest numbers.
func (k *Look) List(unit string, most pushed.Limits) (l pushed.List, left int) {
	l = pushed.List{Mothership: k.name, Users: []pushed.User{}}
	at, ok := k.units[unit]
	if !ok {
		return l, 0
	}
	type one struct {
		pushed.User
		size, rank int
	}
	var all []one
	for _, p := range k.people {
		level := k.tree.Level(p.groups, at.Branch)
		word := Level(level)
		if word == "" {
			continue
		}
		o := one{p.User, p.size + len(word), int(level)}
		o.Level = word
		if p.Hash == "" && len(p.Keys) == 0 {
			o.rank -= 100
		}
		all = append(all, o)
	}
	slices.SortStableFunc(all, func(a, b one) int { return b.rank - a.rank })
	size := pushed.EmptySize(l)
	for _, o := range all {
		size += o.size + 1 // and a comma, which the first has not
		if len(l.Users) == most.Users || size-1 > most.Bytes {
			break
		}
		l.Users = append(l.Users, o.User)
	}
	slices.SortFunc(l.Users, func(a, b pushed.User) int { return cmp.Compare(a.Number, b.Number) })
	return l, len(all) - len(l.Users)
}

// Hold is why a unit, whose list differs from what it would get, is sent nothing until a person
// has looked.
type Hold int

const (
	Free         Hold = iota
	Restored          // its list is one that this database never made: a copy was put back
	NewerPrimary      // its list is of a higher generation
	Broken            // it reports an epoch after which there is no Send: switch off and on, there
)

// lastEpoch is the highest reported epoch that Send goes past.
const lastEpoch = 1 << 62

// Held looks at the list that a unit reports. The report is con-uplink's word: a false one only
// holds the unit it is about.
func (k *Look) Held(unit string, h link.UsersHave) Hold {
	epoch := k.units[unit].Epoch
	switch {
	case h.Generation > k.Generation:
		return NewerPrimary
	case h.Epoch > lastEpoch:
		return Broken
	case h.Epoch > epoch, h.Epoch == epoch && !k.made(h.Run, h.Position):
		return Restored
	}
	return Free
}

// made says whether a list of this run and position can be this database's: the run is one of its
// own, and had not ended before it.
func (k *Look) made(run string, position uint64) bool {
	for i, r := range k.runs {
		if r.ID != run {
			continue
		}
		end := k.Seq
		if i+1 < len(k.runs) {
			end = k.runs[i+1].Start - 1
		}
		return position <= end
	}
	return false
}

// CanSend says whether a person can have a unit that reports this list sent another, on a database of
// this generation.
func CanSend(generation uint64, reported link.UsersHave) bool {
	return reported.Generation <= generation && reported.Epoch <= lastEpoch
}

// SendAnyway is a person's word that a held unit gets its list all the same: the unit's epoch
// goes past the reported one, so that the next list is newer. It stays with the unit, so what was
// decided is not asked again.
func SendAnyway(tx *store.Tx, unit string, reported link.UsersHave) error {
	d, ok := tx.Device(unit)
	switch {
	case !ok:
		return errors.New("the unit does not exist")
	case reported.Generation > tx.Meta().Generation:
		return fmt.Errorf("%s has the list of a newer primary: this one cannot replace it", d.Name)
	case reported.Epoch > lastEpoch:
		return fmt.Errorf("%s reports a list that cannot be replaced: turn the switch off and on on this unit", d.Name)
	case reported.Epoch < d.UsersEpoch:
		return fmt.Errorf("%s is sent its list already", d.Name)
	}
	d.UsersEpoch = reported.Epoch + 1
	return tx.Put(d)
}
