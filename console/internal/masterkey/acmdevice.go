// SPDX-License-Identifier: GPL-2.0-only

package masterkey

import (
	"bytes"
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"con-ng/console/internal/safefile"
)

// ACMDevice is the ACM7000's /dev/acm-keyflash (acm-keyflash.c): two blocks of the boot loader's SPI
// flash, which the factory left full of zeros. It is read and written as the SLC's, and erased, a place at a time,
// before the first key.
type ACMDevice struct {
	*Device
	note string // the file that says which place is being erased; "": nowhere to keep it
	unit string // the unit's address: a note that came here with another unit's settings says nothing
}

// The driver's requests, as ARM has them: _IOR('x', 2, 128 bytes) and _IOW('x', 3, 4 bytes).
const (
	iocACMState = 2<<30 | 128<<16 | 'x'<<8 | 2
	iocACMErase = 1<<30 | 4<<16 | 'x'<<8 | 3
	acmResume   = 0x100
)

// OpenACM opens it. note is a file on the unit's own flash, or "" for a system that runs from RAM.
func OpenACM(path, note, unit string, write bool) (*ACMDevice, error) {
	d, err := OpenDevice(path, write)
	if err != nil {
		return nil, err
	}
	return &ACMDevice{d, note, unit}, nil
}

func (d *ACMDevice) noteText(place int) []byte {
	return fmt.Appendf(nil, "con-key was erasing place %d of unit %s\n", place+1, d.unit)
}

// Begun is Eraser's.
func (d *ACMDevice) Begun(place int) bool {
	if d.note == "" || d.unit == "" {
		return false
	}
	b, err := safefile.ReadMax(d.note, 4096)
	return err == nil && bytes.Equal(b, d.noteText(place))
}

// Erase is Eraser's. The note is on the flash before the chip is asked for anything.
func (d *ACMDevice) Erase(place int) error {
	if _, err := span(place, 0, 0); err != nil {
		return err
	}
	if d.note == "" {
		return errors.New("this system runs from RAM, and could not go on after a power cut. Make the key in the one on the flash")
	}
	arg := uint32(place)
	if d.Begun(place) {
		arg |= acmResume
	} else if err := safefile.Write(d.note, d.noteText(place), 0o600); err != nil {
		return err
	}
	if !d.Begun(place) {
		return errors.New("the note of it does not read back")
	}
	if err := d.erase(arg); err != nil {
		if errors.Is(err, syscall.EPERM) && arg&acmResume == 0 { // refused, and the chip was sent nothing
			safefile.Remove(d.note) //nolint:errcheck // (the place is as it was: zeros)
		}
		return err
	}
	return safefile.Remove(d.note)
}

func (d *ACMDevice) erase(arg uint32) error {
	fi, err := d.f.Stat()
	if err != nil {
		return err
	}
	if fi.Mode().IsRegular() { // a test's stand-in
		_, err := d.f.WriteAt(bytes.Repeat([]byte{0xff}, AreaSize), int64(arg&^acmResume)*AreaSize)
		return err
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, d.f.Fd(), iocACMErase, uintptr(unsafe.Pointer(&arg))); errno != 0 {
		return errno
	}
	return nil
}

// ACMState is what the chip says of itself; Why has "ok", or why it is not written, for each place.
type ACMState struct {
	ID            [20]byte
	Status, Flags byte
	Why           [Places]string
}

// State asks the chip (read commands only).
func (d *ACMDevice) State() (s ACMState, err error) {
	var a struct {
		ID            [20]byte
		Status, Flags byte
		_             [2]byte
		Why           [Places][52]byte
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, d.f.Fd(), iocACMState, uintptr(unsafe.Pointer(&a))); errno != 0 {
		return s, errno
	}
	s = ACMState{ID: a.ID, Status: a.Status, Flags: a.Flags}
	for i := range s.Why {
		s.Why[i] = text(a.Why[i][:])
	}
	return s, nil
}
