// SPDX-License-Identifier: GPL-2.0-only

package systems

import (
	"path/filepath"
	"strconv"

	"con-ng/console/internal/keptid"
	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/unitid"
)

// A system's id (Def.ID) says to a mothership that this is the system it knows (package keptid).
// It is made when a system is defined, and stays through every change of it.

// IDsFile keeps the ids a second time. It is not in a backup, which has the ids in File.
const IDsFile = "systems-ids.json"

const idsMember = "systems"

// KeptID is an id as IDsFile has it.
type KeptID = keptid.Kept

// ValidID says whether id is one as they are made.
func ValidID(id string) bool { return keptid.Valid(id) }

// Mark is what the system is, for who knows unit (the unit's own id): its number, host, TCP
// port and protocol.
func Mark(unit string, d Def) string {
	return keptid.Mark(unit, strconv.Itoa(d.N), d.Host, strconv.Itoa(d.TCPPort), d.Proto())
}

// items is defs, by number, with their marks; unit "": there are none.
func items(defs map[int]Def, unit string) []keptid.Item {
	out := make([]keptid.Item, 0, len(defs))
	for _, n := range sortedNumbers(defs) {
		it := keptid.Item{N: n, ID: defs[n].ID}
		if unit != "" {
			it.Mark = Mark(unit, defs[n])
		}
		out = append(out, it)
	}
	return out
}

// TakeIDs gives each of defs its id (keptid.Take), and says whether one is another than before.
func TakeIDs(defs map[int]Def, kept []KeptID, unit string, restore bool) (changed bool) {
	all := items(defs, unit)
	changed = keptid.Take(all, kept, restore)
	for _, it := range all {
		d := defs[it.N]
		d.ID = it.ID
		defs[it.N] = d
	}
	return changed
}

func readIDs(dir string) []KeptID {
	return keptid.Read(filepath.Join(dir, IDsFile), idsMember, portlabel.IsSystem)
}

// writeIDs has dir's IDsFile say what defs do. Without the unit's id there are no marks, and
// nothing to write.
func writeIDs(dir string, defs map[int]Def) error {
	unit := unitid.Of(dir)
	if unit == "" {
		return nil
	}
	return keptid.Write(filepath.Join(dir, IDsFile), idsMember, items(defs, unit))
}

// takeIDs gives the systems loaded their ids, and has both files say so. What cannot be written
// is said (Said) and holds all the same. Called with s.mu held.
func (s *Store) takeIDs() {
	had := map[int]string{}
	for n, d := range s.defs {
		had[n] = d.ID
	}
	if TakeIDs(s.defs, readIDs(s.dir), unitid.Of(s.dir), false) {
		for _, n := range sortedNumbers(s.defs) {
			if had[n] != "" && had[n] != s.defs[n].ID {
				s.Said = append(s.Said, "system "+portlabel.Label(n)+" had an id that cannot be used, and has a new one: a mothership takes it for another system")
			}
		}
		if err := s.putDefs(s.defs); err != nil {
			s.Said = append(s.Said, "the systems' ids could not be written: "+err.Error())
			return // in the other file alone they would be of systems that do not have them
		}
	}
	if err := writeIDs(s.dir, s.defs); err != nil {
		s.Said = append(s.Said, "the second copy of the systems' ids could not be written: "+err.Error())
	}
}

// RestoredIDs is data, a backup's File with the systems defs, as it is restored to dir: a system
// that is there now, and is the same, keeps the id it has there.
func RestoredIDs(data []byte, defs []Def, dir string) ([]byte, error) {
	all := make(map[int]Def, len(defs))
	for _, d := range defs {
		all[d.N] = d
	}
	if !TakeIDs(all, readIDs(dir), unitid.Of(dir), true) {
		return data, nil
	}
	return encodeDefs(all)
}
