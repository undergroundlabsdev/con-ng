// SPDX-License-Identifier: GPL-2.0-only

// Package userdb has what mothership's users are for its units (the design:
// docs/superpowers/specs/2026-12-25-pushed-users-design.md): whose password may be sent, the SSH
// keys, and the numbers that become uids there.
package userdb

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/pushed"
)

// MinPassword is the shortest new password on mothership, in characters, and the shortest whose
// hash is sent to units: whoever breaks into a unit wholly can try passwords against it.
const MinPassword = 14

// LongEnough says whether a password has MinPassword characters. Bytes that are no character count
// for nothing.
func LongEnough(password string) bool {
	return utf8.RuneCountInString(strings.ToValidUTF8(password, "")) >= MinPassword
}

// SendsHash says whether a user's password hash may go to units: that of a long password, which
// need not be changed first.
func SendsHash(u store.User) bool { return u.Hash != "" && u.LongPassword && !u.MustChange }

// OnUnits says why a user cannot log in on units, or not in every way, one thing in each line; nothing
// for one who can. none: neither with a password nor with a key.
func OnUnits(u store.User) (why []string, none bool) {
	if auth.ReservedName(u.Name) {
		return []string{"not on units: " + u.Name + " is one of a unit's own accounts"}, true
	}
	switch {
	case u.MustChange:
		why = append(why, "password not on units: it must be changed here first")
	case !SendsHash(u):
		why = append(why, fmt.Sprintf("password not on units: shorter than %d characters, or not used here since units take it", MinPassword))
	}
	if len(u.Keys) == 0 {
		why = append(why, "no SSH key")
	}
	return why, !SendsHash(u) && len(u.Keys) == 0
}

// CleanKeys reads SSH public keys, one in a line, by the units' rule. A key's comment is not kept:
// the change log has all that is kept, and goes to every copy of the database.
func CleanKeys(text string) ([]string, error) {
	var keys []string
	n := 0
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		n++
		if len(line) > pushed.MostKey {
			return nil, fmt.Errorf("Key %d is longer than %d bytes.", n, pushed.MostKey)
		}
		k, err := auth.CleanKey(line)
		if err != nil {
			return nil, fmt.Errorf("Key %d: %v.", n, err)
		}
		k = auth.KeyOnly(k)
		if !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	if len(keys) > pushed.MostKeys {
		return nil, fmt.Errorf("%d keys: at most %d.", len(keys), pushed.MostKeys)
	}
	return keys, nil
}

// Number gives a user its number, if it has none, inside the change that stores the user: the next
// one that nobody has, so that a number comes again only after all the others. It changes the
// counter; the caller stores the user.
func Number(tx *store.Tx, u *store.User) error {
	if u.Number != 0 {
		return nil
	}
	return number(tx, taken(&tx.View), u)
}

func taken(v *store.View) map[uint16]bool {
	t := map[uint16]bool{}
	for _, u := range v.Users() {
		t[u.Number] = true
	}
	return t
}

func number(tx *store.Tx, taken map[uint16]bool, u *store.User) error {
	m := tx.Meta()
	n := int(m.NextUserNumber)
	for i := 0; i < pushed.MostNumber; i++ {
		if n < 1 || n > pushed.MostNumber {
			n = 1
		}
		if !taken[uint16(n)] {
			u.Number = uint16(n)
			taken[u.Number] = true
			m.NextUserNumber = uint16(n%pushed.MostNumber + 1)
			return tx.Put(m)
		}
		n++
	}
	return errors.New("every user number is taken")
}

// NumberAll gives numbers to the users that have none, by their ids, in one change: those from
// before there were numbers, and those that an older program made.
func NumberAll(db *store.DB) error {
	need := false
	db.View(func(v *store.View) {
		for _, u := range v.Users() {
			need = need || u.Number == 0
		}
	})
	if !need {
		return nil
	}
	return db.Update("mothership", func(tx *store.Tx) error {
		ids := []string{}
		for _, u := range tx.Users() {
			if u.Number == 0 {
				ids = append(ids, u.ID)
			}
		}
		slices.Sort(ids)
		t := taken(&tx.View)
		for _, id := range ids {
			u, _ := tx.User(id)
			if err := number(tx, t, &u); err != nil {
				return err
			}
			if err := tx.Put(u); err != nil {
				return err
			}
		}
		return nil
	})
}
