// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"errors"
	"maps"
	"strconv"

	"con-ng/console/internal/portlabel"
)

// The rights on the USB consoles are kept with these, in a file of their own (package
// usbport): they go with the ports. To everybody else they are a user's grants like those of the systems (User.Systems); only the store
// knows that they come from elsewhere. One in the accounts file, which an archive may have,
// is ignored when it is read and never written.

// USBRights is where they are kept (*usbport.Manager). RightsOf is called with the store's
// mu held and must not ask the store anything; the others are called without it.
type USBRights interface {
	// RightsOf is a user's grants, by number ("201"): those given to that name with that uid.
	RightsOf(name string, uid int) map[string]string
	// SetRights makes grants all the user has.
	SetRights(name string, uid int, grants map[string]string) error
	// KeepRights takes away, for good, the rights of whom keep does not name.
	KeepRights(keep func(name string, uid int) bool) error
}

// SetUSB says where the rights on the USB consoles are kept. Called before the store is used
// by more than one.
func (s *Store) SetUSB(r USBRights) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.usb = r
}

// isUSB says whether k is a USB console's number as the files write it.
func isUSB(k string) bool {
	n, err := strconv.Atoi(k)
	return err == nil && portlabel.IsUSB(n)
}

// withoutUSB is grants (left as they are) without those of USB consoles; nil for none.
func withoutUSB(grants map[string]string) map[string]string {
	g := maps.Clone(grants)
	maps.DeleteFunc(g, func(k, _ string) bool { return isUSB(k) })
	if len(g) == 0 {
		return nil
	}
	return g
}

// withUSB is u, as the accounts file has it, with the rights on the USB consoles. Called with
// mu held.
func (s *Store) withUSB(u User) User {
	if s.usb == nil {
		return u
	}
	g := s.usb.RightsOf(u.Name, u.UID)
	if len(g) == 0 {
		return u
	}
	all := maps.Clone(u.Systems)
	if all == nil {
		all = map[string]string{}
	}
	maps.Copy(all, g)
	u.Systems = all
	return u
}

// setUSB gives a user those of grants that are USB consoles', and no others; back undoes it.
// Called with the accounts' lock held, without mu.
func (s *Store) setUSB(name string, grants map[string]string) (back func(), err error) {
	want := maps.Clone(grants)
	maps.DeleteFunc(want, func(k, _ string) bool { return !isUSB(k) })
	back = func() {}
	if s.usb == nil {
		if len(want) > 0 {
			return nil, errors.New("this unit has no USB consoles")
		}
		return back, nil
	}
	uid, ok := s.UIDs()[name]
	if !ok {
		return back, nil // the caller finds out
	}
	was := s.usb.RightsOf(name, uid)
	if maps.Equal(was, want) {
		return back, nil
	}
	if err := s.usb.SetRights(name, uid, want); err != nil {
		return nil, err
	}
	return func() { s.usb.SetRights(name, uid, was) }, nil
}

// dropUSB takes the rights of a user who was removed away. A file that cannot be written now
// is written later (usbport.Manager), and until then the uid, which nobody gets again, makes
// them nobody's.
func (s *Store) dropUSB(name string) {
	if s.usb != nil {
		s.usb.KeepRights(func(n string, _ int) bool { return n != name })
	}
}

// UIDs is the users' uids, by name.
func (s *Store) UIDs() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	out := make(map[string]int, len(s.list))
	for n, u := range s.list {
		out[n] = u.UID
	}
	return out
}
