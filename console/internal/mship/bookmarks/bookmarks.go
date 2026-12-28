// SPDX-License-Identifier: GPL-2.0-only

// Package bookmarks is a person's bookmarks of ports (mothership layout design, point 4):
// each person keeps a set of (device, port) pairs, at most 256, in the order they were made.
// A bookmark grants nothing: it is shown only while the person may see its device, is kept
// while they may not, and is dropped with its device.
package bookmarks

import (
	"errors"
	"fmt"
	"slices"

	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/unitid"
)

const (
	// Most is the most bookmarks one person may have.
	Most = 256
	// MaxPort is the highest port number (as tags.MaxPort).
	MaxPort = 48
)

// The refusals; each message is for the person.
var (
	ErrTooMany  = errors.New("You have 256 bookmarks, the most there can be.")
	ErrBadPort  = fmt.Errorf("There is no such port (ports are 1 to %d).", MaxPort)
	ErrNoUSB    = errors.New("There is no such USB console.")
	ErrNoRights = errors.New("You may not see that unit.")
	// ErrNoDevice is ErrNoRights: a missing unit is refused as an unseen one is.
	ErrNoDevice = ErrNoRights
	ErrNoUser   = errors.New("There is no such person.")
)

// Set adds the bookmark (on) or removes it (off). Adding one already there changes
// nothing; removing one that is not there is no error. Adding needs a level on the
// device's branch and a port 1-48; a person may always remove their own.
func Set(db *store.DB, userID, deviceID string, port int, on bool) error {
	return db.Update(userID, func(tx *store.Tx) error {
		u, ok := tx.User(userID)
		if !ok {
			return ErrNoUser
		}
		b := store.Bookmark{Device: deviceID, Port: port}
		i := slices.Index(u.Bookmarks, b)
		if !on {
			if i < 0 {
				return nil
			}
			u.Bookmarks = slices.Delete(u.Bookmarks, i, i+1)
			if len(u.Bookmarks) == 0 {
				u.Bookmarks = nil
			}
			return tx.Put(u)
		}
		// The rights come first: a missing device and one the person may not see are
		// refused alike (one error), so that ids cannot be probed.
		if rights.DeviceLevel(&tx.View, userID, deviceID) == rights.None {
			return ErrNoRights
		}
		if port < 1 || port > MaxPort {
			return ErrBadPort
		}
		if i >= 0 {
			return nil
		}
		if len(u.Bookmarks)+len(u.USBBookmarks) >= Most {
			return ErrTooMany
		}
		u.Bookmarks = append(u.Bookmarks, b)
		return tx.Put(u)
	})
}

// SetUSB is Set for a USB console, by its id.
func SetUSB(db *store.DB, userID, deviceID, usb string, on bool) error {
	return db.Update(userID, func(tx *store.Tx) error {
		u, ok := tx.User(userID)
		if !ok {
			return ErrNoUser
		}
		b := store.USBBookmark{Device: deviceID, USB: usb}
		i := slices.Index(u.USBBookmarks, b)
		if !on {
			if i < 0 {
				return nil
			}
			u.USBBookmarks = orNil(slices.Delete(u.USBBookmarks, i, i+1))
			return tx.Put(u)
		}
		if rights.DeviceLevel(&tx.View, userID, deviceID) == rights.None {
			return ErrNoRights
		}
		if unitid.Valid(usb) == "" {
			return ErrNoUSB
		}
		if i >= 0 {
			return nil
		}
		if len(u.Bookmarks)+len(u.USBBookmarks) >= Most {
			return ErrTooMany
		}
		u.USBBookmarks = append(u.USBBookmarks, b)
		return tx.Put(u)
	})
}

func orNil[T any](s []T) []T {
	if len(s) == 0 {
		return nil
	}
	return s
}

// VisibleUSB is Visible for USB consoles. Whether one is there now is for the caller to ask: one
// that is not is not shown.
func VisibleUSB(v *store.View, userID string) []store.USBBookmark {
	u, ok := v.User(userID)
	if !ok {
		return nil
	}
	var out []store.USBBookmark
	for _, b := range u.USBBookmarks {
		if rights.DeviceLevel(v, userID, b.Device) != rights.None {
			out = append(out, b)
		}
	}
	return out
}

// KeepUSBTx drops everyone's bookmarks of the device's USB consoles that are not among those
// known: the ids its unit remembers.
func KeepUSBTx(tx *store.Tx, deviceID string, known []string) error {
	for _, u := range tx.Users() {
		n := len(u.USBBookmarks)
		u.USBBookmarks = orNil(slices.DeleteFunc(slices.Clone(u.USBBookmarks), func(b store.USBBookmark) bool {
			return b.Device == deviceID && !slices.Contains(known, b.USB)
		}))
		if len(u.USBBookmarks) == n {
			continue
		}
		if err := tx.Put(u); err != nil {
			return err
		}
	}
	return nil
}

// Visible is the person's bookmarks whose device they may see now, in the order they were
// made. The others stay stored.
func Visible(v *store.View, userID string) []store.Bookmark {
	u, ok := v.User(userID)
	if !ok {
		return nil
	}
	var out []store.Bookmark
	for _, b := range u.Bookmarks {
		if rights.DeviceLevel(v, userID, b.Device) != rights.None {
			out = append(out, b)
		}
	}
	return out
}

// DropDeviceTx removes every person's bookmarks of the device, as a part of the change
// that removes it.
func DropDeviceTx(tx *store.Tx, deviceID string) error {
	if err := KeepUSBTx(tx, deviceID, nil); err != nil {
		return err
	}
	for _, u := range tx.Users() {
		n := len(u.Bookmarks)
		u.Bookmarks = slices.DeleteFunc(slices.Clone(u.Bookmarks), func(b store.Bookmark) bool { return b.Device == deviceID })
		if len(u.Bookmarks) == n {
			continue
		}
		if len(u.Bookmarks) == 0 {
			u.Bookmarks = nil
		}
		if err := tx.Put(u); err != nil {
			return err
		}
	}
	return nil
}
