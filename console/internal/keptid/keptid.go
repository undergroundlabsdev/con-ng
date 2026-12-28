// SPDX-License-Identifier: GPL-2.0-only

// Package keptid is the ids of what mothership shows beside the serial ports: the defined
// systems and the USB consoles. An id says to a mothership that this is the one it knows: a
// number is given to another device later, an id never. It is random and gives no right.
//
// The ids are in the owner's file (systems.json, usb-consoles.json), and a second time in a file
// of their own: a con-ng from before them, in the other bank, drops them from the first whenever
// it changes it. There each has a mark of what it belongs to, by which that is found again.
// (docs/superpowers/specs/2026-12-24-mothership-round-design.md, 6 and 14)
package keptid

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"strconv"

	"con-ng/console/internal/safefile"
	"con-ng/console/internal/unitid"
)

// Kept is an id as the second file has it: the number, the id, and its Mark.
type Kept struct {
	N    int    `json:"n"`
	ID   string `json:"id"`
	Mark string `json:"is"`
}

// Item is one whose id is looked for. Mark is "" where the unit has no id of its own.
type Item struct {
	N        int
	ID, Mark string
}

// Valid says whether id is one as they are made: 32 hex digits, in lower case.
func Valid(id string) bool { return unitid.Valid(id) != "" }

// Mark is what facts say, for who knows unit (the unit's own id); none can be read in it.
func Mark(unit string, facts ...string) string {
	h := hmac.New(sha512.New384, []byte(unit))
	for _, s := range facts {
		h.Write([]byte(strconv.Itoa(len(s)) + ":" + s))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Take gives each of items its id, and says whether one is another than before. One has its
// own, if that can be used; else that of kept with its Mark; else a new one. In a restore kept
// comes first (what is still the same on this unit is the one mothership knows, whatever the
// backup says), and one without any is left so: it has a new one when the service starts. No
// two have one id.
func Take(items []Item, kept []Kept, restore bool) (changed bool) {
	got, used := make([]string, len(items)), map[string]bool{}
	take := func(i int, id string) {
		if got[i] == "" && Valid(id) && !used[id] {
			got[i], used[id] = id, true
		}
	}
	own := func() {
		for i, it := range items {
			take(i, it.ID)
		}
	}
	marked := func() {
		for _, k := range kept {
			for i, it := range items {
				if it.N == k.N && it.Mark != "" && hmac.Equal([]byte(k.Mark), []byte(it.Mark)) {
					take(i, k.ID)
				}
			}
		}
	}
	if restore {
		marked()
		own()
	} else {
		own()
		marked()
	}
	for i := range items {
		if got[i] == "" && !restore {
			got[i] = unitid.New()
		}
		if items[i].ID != got[i] {
			items[i].ID, changed = got[i], true
		}
	}
	return changed
}

// Read is what the file at path has under member; none, if it is missing or not as it is
// written. is says which numbers may be in it.
func Read(path, member string, is func(n int) bool) []Kept {
	data, err := safefile.Read(path)
	if err != nil {
		return nil
	}
	var f map[string][]Kept
	if json.Unmarshal(data, &f) != nil {
		return nil
	}
	ns, ids := map[int]bool{}, map[string]bool{}
	for _, k := range f[member] {
		if !is(k.N) || !Valid(k.ID) || ns[k.N] || ids[k.ID] {
			return nil
		}
		ns[k.N], ids[k.ID] = true, true
	}
	return f[member]
}

// Write has the file at path say what items do, if it does not. Without marks there is nothing
// to write.
func Write(path, member string, items []Item) error {
	kept := []Kept{}
	for _, it := range items {
		if Valid(it.ID) && it.Mark != "" {
			kept = append(kept, Kept(it))
		}
	}
	data, err := json.Marshal(map[string][]Kept{member: kept})
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if now, err := safefile.Read(path); err == nil && bytes.Equal(now, data) {
		return nil
	}
	return safefile.Write(path, data, 0o600)
}
