// SPDX-License-Identifier: GPL-2.0-only

package events

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	unit "con-ng/console/internal/events"
	"con-ng/console/internal/safefile"
)

// maxOpen is the most open alerts kept for one port of one device; the oldest is dropped
// when another comes (about the unit itself, port 0, the oldest that a later one repeats, if
// there is one), and the number dropped is kept.
const maxOpen = 50

// reopenedText is the text of the unit's "port reopened" alert: it stays in the history but
// opens nothing.
const reopenedText = "port reopened"

// tempAlertText begins the unit's alert of a critical temperature, and no other text of a
// unit's: every version that sends events has it so (con-consoled's temp.go, which must keep
// it). An alert has no other mark of its kind, on the link or in open.json.
const tempAlertText = "the board's temperature is "

func isTempAlert(a *OpenAlert) bool {
	return !a.Own && a.Port == 0 && strings.HasPrefix(a.Text, tempAlertText)
}

// sameKind says whether alert b says again what a did.
func sameKind(a, b *OpenAlert) bool {
	return a.Own == b.Own && a.Cause == b.Cause && (a.Text == b.Text || (isTempAlert(a) && isTempAlert(b)))
}

// OpenAlert is an alert nobody has acknowledged. Run is the unit's run that raised it, ""
// for mothership's own; Cause (own alerts only) names why, for CloseKind.
type OpenAlert struct {
	ID     uint64    `json:"id"`
	Device string    `json:"device"`
	Run    string    `json:"run,omitempty"`
	Port   int       `json:"port"`
	Time   time.Time `json:"time"`
	Text   string    `json:"text"`
	Seq    uint64    `json:"seq,omitempty"`
	Own    bool      `json:"own,omitempty"`
	Cause  string    `json:"cause,omitempty"`
	// USB is the id of the USB console it is of (Port 201-216); "" there: which is not known (a
	// unit that told none, or an older mothership has written the file since).
	USB string `json:"usb,omitempty"`
}

type droppedCount struct {
	Device string `json:"device"`
	Port   int    `json:"port"`
	Count  int    `json:"count"`
}

// openFile is open.json: the alerts, the dropped counts, and the number of the last event
// whose effect on them is in.
type openFile struct {
	Applied uint64         `json:"applied"`
	Alerts  []OpenAlert    `json:"alerts"`
	Dropped []droppedCount `json:"dropped,omitempty"`
}

type portKey struct {
	dev  string
	port int
}

func (s *Store) loadOpen() error {
	b, err := safefile.Read(filepath.Join(s.dir, "open.json"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var f openFile
	if err := json.Unmarshal(b, &f); err != nil {
		return fmt.Errorf("open.json: %w", err)
	}
	s.applied = f.Applied
	for _, a := range f.Alerts {
		a := a
		s.open[a.ID] = &a
	}
	for _, d := range f.Dropped {
		s.dropped[portKey{d.Device, d.Port}] = d.Count
	}
	return nil
}

func (s *Store) saveOpenLocked() error {
	f := openFile{Applied: s.applied, Alerts: []OpenAlert{}}
	for _, a := range s.open {
		f.Alerts = append(f.Alerts, *a)
	}
	sort.Slice(f.Alerts, func(i, j int) bool { return f.Alerts[i].ID < f.Alerts[j].ID })
	for k, n := range s.dropped {
		f.Dropped = append(f.Dropped, droppedCount{k.dev, k.port, n})
	}
	sort.Slice(f.Dropped, func(i, j int) bool {
		a, b := f.Dropped[i], f.Dropped[j]
		return a.Device < b.Device || (a.Device == b.Device && a.Port < b.Port)
	})
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return safefile.Write(filepath.Join(s.dir, "open.json"), b, 0o600)
}

// applyLocked takes an event's effect on the open alerts, once: an event numbered at or
// below what open.json already holds is skipped.
func (s *Store) applyLocked(st Stored) {
	if st.ID <= s.applied {
		return
	}
	s.applied = st.ID
	switch {
	case st.Kind == unit.Alert && st.Open:
		s.addLocked(OpenAlert{ID: st.ID, Device: st.Device, Port: st.Port, Time: st.Time, Text: st.Text, Own: true, Cause: st.Cause})
	case st.Run == "":
		// mothership's own, other than an alert: nothing to do.
	case st.Kind == unit.Alert && st.Text != reopenedText:
		s.addLocked(OpenAlert{ID: st.ID, Device: st.Device, Run: st.Run, Port: st.Port, Time: st.Time, Text: st.Text, Seq: st.Seq, USB: st.USB})
	case st.Kind == unit.Ack && st.Port == 0:
		// No unit sends it: what a unit says of itself is acknowledged on mothership only.
	case st.Kind == unit.Ack:
		s.closeUnitAckLocked(st.Device, st.Run, st.Port, st.USB, st.Count)
	case st.Kind == unit.Temp && st.Level != "crit":
		// The board is under its critical limit: the temperature's alerts are over, and no other.
		for _, a := range s.portAlertsLocked(st.Device, 0) {
			if isTempAlert(a) {
				delete(s.open, a.ID)
			}
		}
		s.fixDroppedLocked(st.Device, 0)
	}
}

// portAlertsLocked is a port's open alerts, oldest first.
func (s *Store) portAlertsLocked(dev string, port int) []*OpenAlert {
	var r []*OpenAlert
	for _, a := range s.open {
		if a.Device == dev && a.Port == port {
			r = append(r, a)
		}
	}
	sort.Slice(r, func(i, j int) bool { return r[i].ID < r[j].ID })
	return r
}

// fixDroppedLocked forgets a port's dropped count once no alert of it is open.
func (s *Store) fixDroppedLocked(dev string, port int) {
	if len(s.portAlertsLocked(dev, port)) == 0 {
		delete(s.dropped, portKey{dev, port})
	}
}

func (s *Store) addLocked(a OpenAlert) {
	s.open[a.ID] = &a
	for l := s.portAlertsLocked(a.Device, a.Port); len(l) > maxOpen; {
		i := 0
		if a.Port == 0 { // a serial port's go strictly by age: a unit's ack counts the oldest
			i = max(oldestRepeated(l), 0)
		}
		delete(s.open, l[i].ID)
		l = append(l[:i], l[i+1:]...)
		s.dropped[portKey{a.Device, a.Port}]++
	}
}

// oldestRepeated is the first of l (oldest first) that a later one repeats, or -1: one fault
// told again and again does not push off an alert of another kind.
func oldestRepeated(l []*OpenAlert) int {
	for i, a := range l {
		for _, b := range l[i+1:] {
			if sameKind(a, b) {
				return i
			}
		}
	}
	return -1
}

// closeUnitAckLocked closes the oldest count alerts of a port (a USB console's: of its id usb)
// that the unit's run raised.
func (s *Store) closeUnitAckLocked(dev, run string, port int, usb string, count int) {
	for _, a := range s.portAlertsLocked(dev, port) {
		if count <= 0 {
			break
		}
		if !a.Own && a.Run == run && a.USB == usb {
			delete(s.open, a.ID)
			count--
		}
	}
	s.fixDroppedLocked(dev, port)
}

// CloseUnitAck closes the oldest count open alerts of the device's port that came from the
// unit's run: what the unit's own ack event does (Put calls it for one). Alerts of an older
// run, and mothership's own, stay.
func (s *Store) CloseUnitAck(device, run string, port, count int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeUnitAckLocked(device, run, port, "", count)
	return s.saveLocked()
}

// OpenAlerts lists every open alert, newest first.
func (s *Store) OpenAlerts() []OpenAlert {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := make([]OpenAlert, 0, len(s.open))
	for _, a := range s.open {
		r = append(r, *a)
	}
	sort.Slice(r, func(i, j int) bool { return r[i].ID > r[j].ID })
	return r
}

// Dropped is how many of a port's oldest open alerts were dropped for the cap of 50.
func (s *Store) Dropped(device string, port int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropped[portKey{device, port}]
}

// Close closes the open alerts with these ids that belong to the device's port (others are
// ignored), as an acknowledgement by the named person on mothership, and says in the
// history that it did. It returns how many it closed.
func (s *Store) Close(device string, port int, ids []uint64, by string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var hit []uint64
	for _, id := range ids {
		if a := s.open[id]; a != nil && a.Device == device && a.Port == port {
			hit = append(hit, id)
		}
	}
	if len(hit) == 0 {
		return 0, nil
	}
	text := fmt.Sprintf("acknowledged %d alerts on mothership", len(hit))
	if len(hit) == 1 {
		text = "acknowledged 1 alert on mothership"
	}
	st := s.newStored(device, "", unit.Event{Kind: unit.Ack, Port: port, User: by, Text: text, Count: len(hit)})
	if err := s.appendLocked(&st); err != nil {
		return 0, err
	}
	for _, id := range hit {
		delete(s.open, id)
	}
	s.fixDroppedLocked(device, port)
	s.applied = st.ID
	return len(hit), s.saveLocked()
}

// CloseKind closes the open alerts of mothership's own on the device's port that were made
// with this cause (offline, for one), and says how many.
func (s *Store) CloseKind(device string, port int, cause string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, a := range s.portAlertsLocked(device, port) {
		if a.Own && a.Cause == cause {
			delete(s.open, a.ID)
			n++
		}
	}
	if n == 0 {
		return 0, nil
	}
	s.fixDroppedLocked(device, port)
	return n, s.saveLocked()
}

// RemoveDevice forgets a device: its open alerts and its cursor. Its lines stay in the day
// files until they age out; nobody is shown them.
func (s *Store) RemoveDevice(device string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, a := range s.open {
		if a.Device == device {
			delete(s.open, id)
		}
	}
	for k := range s.dropped {
		if k.dev == device {
			delete(s.dropped, k)
		}
	}
	delete(s.cursors, device)
	return s.saveLocked()
}
