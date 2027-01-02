// SPDX-License-Identifier: GPL-2.0-only

// Package board says which unit this is, where that is not one of the SLC family: those say it
// themselves, in the product block (/sys/firmware/x15). Another board's image has a file for it.
package board

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// File is where the image says it, a line "name=value" for each thing.
const File = "etc/con-ng-board"

// Board is what the file says.
type Board struct {
	Make  string // "Opengear"
	Model string // "ACM7004-2"
	Ports int    // its serial ports
	USB   bool   // it has USB sockets
	Erase bool   // it has an Erase button, in the place of the SLC's front panel
	Port1 bool   // its port 1 can be made the unit's own console (package port1)
}

// Read gives the board under root ("" is "/", whatever folder a command was called in; or a test's); false on an
// SLC, whose image has no such file.
func Read(root string) (Board, bool) {
	if root == "" {
		root = "/"
	}
	b, err := os.ReadFile(filepath.Join(root, File))
	if err != nil {
		return Board{}, false
	}
	var r Board
	for _, l := range strings.Split(string(b), "\n") {
		name, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		switch name {
		case "make":
			r.Make = v
		case "model":
			r.Model = v
		case "ports":
			r.Ports, _ = strconv.Atoi(v)
		case "usb":
			r.USB = v == "yes"
		case "erase":
			r.Erase = v == "yes"
		case "port1":
			r.Port1 = v == "yes"
		}
	}
	return r, r.Model != ""
}

// Flash says, at a start from an ACM7000's own flash, which volume of it runs (made by /init).
const Flash = "dev/con-ng-flash"

// The names of the two copies of con-ng that a unit has: the SLC's two banks, and the ACM7000's two volumes.
const (
	Bank   = "bank"
	Volume = "volume"
)

// Running is the copy of con-ng that runs under root (as Read's): bank 1 of an SLC when the boot loader started
// that one (the kernel's command line says so), else bank 2; volume 3 or 5 of an ACM7000, 0 when its system
// runs from RAM.
func Running(root string) (name string, n int) {
	if root == "" {
		root = "/"
	}
	if b, err := os.ReadFile(filepath.Join(root, Flash)); err == nil {
		if n, _ := strconv.Atoi(strings.TrimSpace(string(b))); n == 3 || n == 5 {
			return Volume, n
		}
		return Volume, 0
	}
	if _, other := Read(root); other {
		return Volume, 0
	}
	b, _ := os.ReadFile(filepath.Join(root, "proc/cmdline"))
	for _, w := range strings.Fields(string(b)) {
		if w == "x15.bank=1" {
			return Bank, 1
		}
	}
	return Bank, 2
}

// LogStore is what the port logs are kept on, in words: an SLC's log card, or another board's USB drive
// (con-logcard has the same words).
func LogStore(root string) string {
	if _, ok := Read(root); ok {
		return "log drive"
	}
	return "log card"
}
