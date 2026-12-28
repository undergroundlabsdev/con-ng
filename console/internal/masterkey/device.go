// SPDX-License-Identifier: GPL-2.0-only

package masterkey

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"syscall"
	"unsafe"
)

// Device is the SLC's /dev/x15-keyflash (x15-keyflash.c). Reading it sends the chip no
// command; the driver asks the chip what it is only at a write, and for Chip.
type Device struct{ f *os.File }

// OpenDevice opens it, for writing too if write is set.
func OpenDevice(path string, write bool) (*Device, error) {
	flags := os.O_RDONLY
	if write {
		flags = os.O_RDWR
	}
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	return &Device{f}, nil
}

// Close closes it.
func (d *Device) Close() error { return d.f.Close() }

func span(place, at, n int) (int64, error) {
	if place < 0 || place >= Places || at < 0 || n < 0 || at > AreaSize || n > AreaSize-at {
		return 0, fmt.Errorf("outside the key's places: %d, %#x, %d", place, at, n)
	}
	return int64(place*AreaSize + at), nil
}

func (d *Device) Read(place, at int, b []byte) error {
	off, err := span(place, at, len(b))
	if err != nil {
		return err
	}
	_, err = io.ReadFull(io.NewSectionReader(d.f, off, int64(len(b))), b)
	return err
}

func (d *Device) Write(place, at int, b []byte) error {
	off, err := span(place, at, len(b))
	if err != nil {
		return err
	}
	fi, err := d.f.Stat()
	if err != nil {
		return err
	}
	if fi.Mode().IsRegular() { // a test's stand-in: it takes writes as the chip does
		was := make([]byte, len(b))
		if err := d.Read(place, at, was); err != nil {
			return err
		}
		b = bytes.Clone(b)
		for i := range b {
			b[i] &= was[i]
		}
	}
	for len(b) > 0 { // the driver takes 512 bytes at a time
		n, err := d.f.WriteAt(b[:min(len(b), 512)], off)
		if err != nil {
			return err
		}
		b, off = b[n:], off+int64(n)
	}
	return nil
}

// Chip is what the chip says of itself; Why is "ok", or why it is not written.
type Chip struct {
	CommandSet, Size, Block uint32
	Why                     string
}

// Chip asks the chip (the driver's X15_KF_IOCCHIP): this does send it commands.
func (d *Device) Chip() (Chip, error) {
	var a struct {
		CommandSet, Size, Block uint32
		Why                     [52]byte
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, d.f.Fd(), iocChip, uintptr(unsafe.Pointer(&a))); errno != 0 {
		return Chip{}, errno
	}
	return Chip{a.CommandSet, a.Size, a.Block, text(a.Why[:])}, nil
}
