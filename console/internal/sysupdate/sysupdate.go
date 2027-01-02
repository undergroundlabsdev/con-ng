// SPDX-License-Identifier: GPL-2.0-only

// Package sysupdate writes a new kernel and system to the bank the unit does not run from,
// and restarts into it. The work is con-update's, with all its checks; this is the way to it
// from the console service, which is not root:
//
//   - The service asks by making RequestFile in its own run-time folder. Root's console-sync
//     sees it within about 2 s and starts the helper (con-consoled update-helper, Helper).
//   - The helper listens on SocketFile (in root's run-time folder, for the service's account
//     alone), takes one connection, does one thing, and ends: nothing stays running.
//   - A connection carries one Request as a line of JSON, for a write followed by the image's
//     bytes, and gets one Reply as a line of JSON.
//
// The helper, not the asker, says which bank is written: always the one not running. An
// image is accepted by its SHA-256, which the asker gives; nothing here knows who built it.
// A restart is only made into a bank whose kernel and system were both written since the
// unit started, as one update: each is written with the other's SHA-256 (With), and a write
// of another update takes back what was noted of the one before. con-update itself refuses
// a system that has no modules for the kernel's version. The boot loader comes back to the old bank by itself after four starts that
// nothing confirmed.
//
// Client is what the web UI uses, and an update from mothership (package mupdate), whose bytes
// con-uplink hands to the console service: con-uplink has an account of its own, which the helper
// does not serve. For such an update no administrator's word counts (no-way-back), the helper looks
// at the two images' SHA-256 again before the restart, and it waits for the service to have written
// down what comes (Request.Job).
//
// An ACM7000 that runs from its own flash has the same with one image in place of the two (State.One), and
// volumes 3 and 5 of the flash in place of the banks; its con-update has other words (State.start). After
// three starts that nothing confirmed it comes back to the old volume.
package sysupdate

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"con-ng/console/internal/board"
)

// The files, in root's run-time folder but for RequestFile (the service's own).
const (
	DefaultRun  = "/run/con-ng"
	RequestFile = "console/update.request"
	SocketFile  = "update.sock"
	lockFile    = "update.lock"
	confirmed   = "boot-confirmed" // boot-confirm's mark: this start is a good one
	noWayBack   = "no-way-back"    // con-update no-way-back: until when (uptime) a write needs no way back
	writtenDir  = "update"         // KIND.json: a Written, made when a write has succeeded
)

// The kinds of image.
const (
	Kernel = "kernel"
	Rootfs = "rootfs"
	Image  = "image" // the ACM7000's: all in one
)

// MaxImage bounds a request; the partition's size, which the helper looks at, is smaller.
const MaxImage = 128 << 20

// Request is what the helper is asked for: Op "write" (Kind, SHA256, With, and Size bytes
// after the line), "restart", or "startable": whether Target, as it is, can be started
// (con-update's word; nothing is changed).
type Request struct {
	Op     string `json:"op"`
	Kind   string `json:"kind,omitempty"`
	SHA256 string `json:"sha256,omitempty"` // 64 lower-case hexadecimal digits
	With   string `json:"with,omitempty"`   // the other image's of the same update
	Size   int64  `json:"size,omitempty"`
	// Job: for a mothership's update. A write or a restart then needs a confirmed start of the
	// bank's own system, whatever an administrator allows; a restart has the images that are to be
	// there (SHA256 the kernel's, With the system's), and its first answer is Ready: only after the
	// line "go" is anything done.
	Job bool `json:"job,omitempty"`
	// OneSocket is the second yes to a restart into a system that does not know that the two network
	// sockets are joined, and runs one alone.
	OneSocket bool `json:"one_socket,omitempty"`
	// Back: a restart into the bank as it was when the unit started, not into an update written since.
	Back bool `json:"back,omitempty"`
}

const goLine = "go\n"

// Reply is the helper's answer: Error is "" when it was done; Text is con-update's words.
type Reply struct {
	Bank  int    `json:"bank"`
	Text  string `json:"text"`
	Error string `json:"error"`
	Ready bool   `json:"ready,omitempty"` // a restart for a job: all is looked at, "go" is awaited
	// OneSocket: Error is one that Request.OneSocket, the second yes, overrides.
	OneSocket bool `json:"one_socket,omitempty"`
}

// Written is an image that was written, and read back, since the unit started.
type Written struct {
	Bank   int    `json:"bank"`
	SHA256 string `json:"sha256"`
	With   string `json:"with"` // the SHA-256 of the other image of its update
	Size   int64  `json:"size"`
	At     int64  `json:"at"` // Unix time
	// Version is what an Image says it is.
	Version string `json:"version,omitempty"`
}

// State is what anyone may read of it.
type State struct {
	Running int      `json:"running"` // the bank the unit runs from
	Target  int      `json:"target"`  // the other one, which is written
	Next    int      `json:"next"`    // the bank the boot loader starts next; 0: not known
	Version string   `json:"version"` // the running system's
	Kernel  *Written `json:"kernel"`  // null: not written since the start, or another update was begun
	Rootfs  *Written `json:"rootfs"`  // the same
	Ready   bool     `json:"ready"`   // both are, on Target, as one update: the unit can restart into it
	Refuse  string   `json:"refuse"`  // why Target is not to be written now (con-update's rule); "": it may be
	// Unsound is why the running system is not known to be a good one to come back to, whatever an
	// administrator has allowed; "": it is.
	Unsound string `json:"-"`
	// One: an update is one Image, and the banks are volumes of an ACM7000's flash.
	One   bool     `json:"-"`
	Image *Written `json:"image,omitempty"`
}

// Copy names bank n, or volume n.
func (s State) Copy(n int) string {
	if s.One {
		return fmt.Sprintf("%s %d", board.Volume, n)
	}
	return fmt.Sprintf("%s %d", board.Bank, n)
}

// Untouched is why there is no way back to Target as it was, "" if nothing has been written to it since
// the unit started.
func (s State) Untouched() string {
	if s.Kernel == nil && s.Rootfs == nil && s.Image == nil {
		return ""
	}
	return s.Copy(s.Target) + " has been written since the unit started: it does not hold the former system any more"
}

// Holds says whether both images, by their SHA-256, are on Target as one update; of an Image the first is
// its own, and the other "".
func (s State) Holds(kernel, rootfs string) bool {
	if s.One {
		return s.Ready && s.Image.SHA256 == kernel && rootfs == ""
	}
	return s.Ready && s.Kernel.SHA256 == kernel && s.Rootfs.SHA256 == rootfs
}

// First is why there is no restart while nothing is Ready.
func (s State) First() string {
	if s.One {
		return "write the image to " + s.Copy(s.Target) + " first"
	}
	return fmt.Sprintf("write bank %d's kernel and system first", s.Target)
}

// NotSound is why a mothership's update is refused on a unit whose running system is not known to
// be good (Unsound).
func (s State) NotSound() string {
	if s.One {
		return strings.Replace(NotSound, "other bank", "other copy", 1)
	}
	return NotSound
}

// start are con-update's words to have the next start run bank n, or volume n.
func (s State) start(n int) []string {
	switch {
	case !s.One:
		return []string{"boot", strconv.Itoa(n)}
	case n == s.Running:
		return []string{"stay"}
	}
	return []string{"boot"}
}

// ValidSHA256 says whether s is a SHA-256 as it is taken here.
func ValidSHA256(s string) bool {
	return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == ""
}

// goesWith says whether the two images are of one update, on the same bank.
func (w *Written) goesWith(o *Written) bool {
	return w != nil && o != nil && w.Bank == o.Bank && w.With == o.SHA256 && o.With == w.SHA256
}

func readWritten(run, kind string) *Written {
	b, err := os.ReadFile(filepath.Join(run, writtenDir, kind+".json"))
	var w Written
	if err != nil || json.Unmarshal(b, &w) != nil {
		return nil
	}
	return &w
}

// nextVolume is the volume that an ACM7000's boot loader starts next: the one called image_1. 2 is
// Opengear's own system; 0: not known.
func nextVolume(root string) int {
	for _, n := range []int{2, 3, 5} {
		b, _ := os.ReadFile(filepath.Join(root, fmt.Sprintf("sys/class/ubi/ubi0_%d/name", n)))
		if strings.TrimSpace(string(b)) == "image_1" {
			return n
		}
	}
	return 0
}

// nextBank is the boot loader's record's bank, 0 if it cannot be read.
func nextBank(root string) int {
	b, _ := os.ReadFile(filepath.Join(root, "sys/bus/i2c/devices/0-0057/bank"))
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if n != 1 && n != 2 {
		return 0
	}
	return n
}

// refuse is why the other bank is not to be written now: con-update's rule, which decides; here for
// the page, and so that nobody sends an image for nothing. Without a system that is known to work
// the other bank may hold the only one.
func refuse(root, run string, running, target int) string {
	if allowed(root, run) {
		return ""
	}
	return unsound(root, run, running, target)
}

func unsound(root, run string, running, target int) string {
	b, _ := os.ReadFile(filepath.Join(root, "dev/con-ng-root-mode"))
	mode := strings.TrimSpace(string(b))
	const out = ". If the unit is being repaired and this is meant all the same: con-update no-way-back, on its command line"
	if mode == "ram:requested" {
		return fmt.Sprintf("the unit runs from its rescue copy in RAM, as asked for, not from bank %d's system. Restart: bank %d's own system runs again; write the other bank from there%s", running, running, out)
	}
	if mode != "card" {
		kind := Rootfs
		if running == 1 {
			kind += "1"
		}
		return fmt.Sprintf("the unit runs from its rescue copy in RAM (%s), not from bank %d's system, so bank %d may hold the only one that works. First write bank %d's own system, of the same release as its kernel (con-update %s, on the unit's command line), and restart%s", mode, running, target, running, kind, out)
	}
	if _, err := os.Stat(filepath.Join(run, confirmed)); err != nil {
		return "this start is not confirmed yet, so it is not known that the running system works, and the other bank may hold the only good one (it is confirmed about a minute after a good start; if it stays so, restart the unit once more)" + out
	}
	return ""
}

// allowed says whether an administrator has allowed a write with no way back, not too long ago.
func allowed(root, run string) bool {
	b, _ := os.ReadFile(filepath.Join(run, noWayBack))
	until, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return false
	}
	b, _ = os.ReadFile(filepath.Join(root, "proc/uptime"))
	s, _, _ := strings.Cut(string(b), ".")
	now, err := strconv.ParseInt(s, 10, 64)
	return err == nil && now < until && until-now <= 3600
}

// ReadState reads the state; root is "/" and run DefaultRun but in tests.
func ReadState(root, run string) State {
	var s State
	if name, n := board.Running(root); name == board.Volume {
		s = volumes(root, run, n)
	} else {
		s = State{Running: n, Target: 3 - n, Next: nextBank(root), Kernel: readWritten(run, Kernel), Rootfs: readWritten(run, Rootfs)}
		s.Refuse, s.Unsound = refuse(root, run, s.Running, s.Target), unsound(root, run, s.Running, s.Target)
		s.Ready = s.Kernel.goesWith(s.Rootfs) && s.Kernel.Bank == s.Target
	}
	b, _ := os.ReadFile(filepath.Join(root, "etc/con-ng-root"))
	s.Version, _, _ = strings.Cut(strings.TrimSpace(string(b)), "\n")
	return s
}

// volumes is the state of an ACM7000 that runs from volume n. Its con-update knows no way past its rule for a
// write, so Refuse and Unsound are the same.
func volumes(root, run string, n int) State {
	s := State{One: true, Running: n, Next: nextVolume(root), Image: readWritten(run, Image)}
	if n == 0 {
		s.Refuse = "this con-ng runs from RAM: the installer puts it on the flash"
	} else {
		s.Target = 8 - n
		if _, err := os.Stat(filepath.Join(run, confirmed)); err != nil {
			s.Refuse = "this start is not confirmed yet, so it is not known that the running system works, and the other copy may be the only good one (it is confirmed a minute or two after a good start; if it stays so, restart the unit once more)"
		}
	}
	s.Unsound = s.Refuse
	s.Ready = s.Image != nil && s.Image.Bank == s.Target
	return s
}
