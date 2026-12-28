// SPDX-License-Identifier: GPL-2.0-only

package usbport

import (
	"os"
	"path/filepath"
	"strconv"

	"con-ng/console/internal/keptid"
	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/unitid"
)

// A port's id (Def.MID) says to a mothership that this is the USB console it knows (package
// keptid). It follows the adapter and not the number: it stays when the adapter is pulled and
// plugged in again, in another socket too where its serial number tells it, and through new
// settings; a port that is given to another adapter has a new one (Assign), and so has a number
// that is set up again. It is not in the unit's API.

// IDsFile keeps the ids a second time. It is not in a backup, which has the ids in File.
const IDsFile = "usb-consoles-ids.json"

const idsMember = "ports"

// Mark is what the port is, for who knows unit (the unit's own id): its number, how it knows
// its adapter, and what tells that one; the socket only where the port knows it by that.
func Mark(unit string, d Def) string {
	path := ""
	if d.By == BySocket {
		path = d.ID.Path
	}
	return keptid.Mark(unit, strconv.Itoa(d.N), d.By, d.ID.Vendor, d.ID.Product, d.ID.Serial, d.ID.Iface, path)
}

// items is defs with their marks; unit "": there are none.
func items(defs []Def, unit string) []keptid.Item {
	out := make([]keptid.Item, len(defs))
	for i, d := range defs {
		out[i] = keptid.Item{N: d.N, ID: d.MID}
		if unit != "" {
			out[i].Mark = Mark(unit, d)
		}
	}
	return out
}

// takeIDs gives each of defs its id, by dir's second copy where it has none that can be used,
// and says whether one is another than before.
func takeIDs(dir string, defs []Def, restore bool) (changed bool) {
	if len(defs) == 0 {
		return false
	}
	all := items(defs, unitid.Of(dir))
	changed = keptid.Take(all, keptid.Read(filepath.Join(dir, IDsFile), idsMember, portlabel.IsUSB), restore)
	for i := range all {
		defs[i].MID = all[i].ID
	}
	return changed
}

// RestoredIDs has defs, a backup's, with the ids they are restored to dir with: a port that is
// there now, and is the same, keeps the id it has there; one without any has a new one when the
// service starts.
func RestoredIDs(dir string, defs []Def) { takeIDs(dir, defs, true) }

// writeIDs has dir's IDsFile say what defs do. There is none before there is a port, and none
// without the unit's own id.
func writeIDs(dir string, defs []Def) error {
	path, unit := filepath.Join(dir, IDsFile), unitid.Of(dir)
	if unit == "" {
		return nil
	}
	if len(defs) == 0 {
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			return nil
		}
	}
	return keptid.Write(path, idsMember, items(defs, unit))
}

// Known is the ids of all the ports there are, plugged in or not. ok is false while the list is
// not sure: the ports are not loaded, their file cannot be used, or a restore is writing it.
func (m *Manager) Known() (ids []string, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.looked == nil || m.broken != nil || m.frozen {
		return nil, false
	}
	ids = make([]string, len(m.defs))
	for i, d := range m.defs {
		ids[i] = d.MID
	}
	return ids, true
}

// Reach is for a mothership's person at port n, known there by id: false unless that is the one
// it is now, plugged in and open. left is closed when its adapter leaves the port.
func (m *Manager) Reach(n int, id string) (left <-chan struct{}, ok bool) {
	m.mu.Lock()
	c := m.consoles[n]
	m.mu.Unlock()
	if c == nil || c.hub.State() != "open" { // not under mu: a hub waits for it
		return nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.def(n)
	a, there := m.adapterOf(n)
	if !ok || m.consoles[n] != c || id == "" || d.MID != id || d.Off || !there || a.unsteady {
		return nil, false
	}
	if c.left == nil {
		c.left = make(chan struct{})
	}
	return c.left, true
}

// keepIDs has both files say the ids that Start found or made. What cannot be written holds all
// the same, and is tried again.
func (m *Manager) keepIDs(defs []Def, made bool) {
	m.set.Lock()
	defer m.set.Unlock()
	var err error
	if made {
		err = m.save(defs)
	} else {
		err = writeIDs(m.State, defs)
	}
	if err != nil {
		m.logf("the USB consoles' ids could not be written: %v", err)
	}
}
