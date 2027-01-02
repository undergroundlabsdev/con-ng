// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"con-ng/console/internal/board"
	"con-ng/console/internal/masterkey"
)

// con-key on the SLC: the unit's master key in the board flash (the design is
// docs/superpowers/specs/2026-12-24-master-key-design.md). The key itself never leaves this
// process: the service gets a key derived from it, in /run.
//
//	status [--chip]  how it stands; --chip also asks the chip what it is
//	create           the unit's first key, or a new one for a lost one (asks)
//	load             at start: read, repair, and hand the service its key
//	reset            for con-reset, once the settings are gone: the next key
//
// No key is made but by create: birth at the first start is a commit of its own, after the
// owner's yes to the first write.
type keyCmd struct {
	dev   string // /dev/x15-keyflash
	state string // the service's folder
	run   string // /run/con-ng
	root  string // "/", for the model, version and addresses
	now   func() time.Time
	wait  time.Duration // for the lock, at a start and in a reset; 0: keyWait
	// Set for an ACM7000, whose places the factory left full of zeros: they are erased before the first key.
	acm  string // the unit, as its board file says: "Opengear ACM7004-2"
	note string // where the erase of a place is noted while it lasts; "" for a system that runs from RAM
}

// forBoard is the command for the board that root's files name.
func (k keyCmd) forBoard() keyCmd {
	b, other := board.Read(k.root)
	if other {
		k.acm = strings.TrimSpace(b.Make + " " + b.Model)
		if _, err := os.Stat(filepath.Join(k.root, "dev/con-ng-flash")); err == nil {
			k.note = filepath.Join(k.root, "var/lib/con-ng/key-erase")
		}
	}
	if k.dev == "" {
		k.dev = "/dev/x15-keyflash"
		if other {
			k.dev = "/dev/acm-keyflash"
		}
	}
	return k
}

// keyWait is far longer than anything holds the lock but an update, which ends before a reset does
// or leaves it without a new key; no start waits longer.
const keyWait = 60 * time.Second

// keyWaitEnv is what a script that cannot wait so long says, in seconds.
func keyWaitEnv() time.Duration {
	n, _ := strconv.Atoi(os.Getenv("CON_NG_KEY_WAIT"))
	return time.Duration(max(n, 0)) * time.Second
}

const keyUsage = "usage: con-key status [--chip] | create | encrypt"

var errKeyBusy = errors.New("con-key, or an update, is at work: try again when it has ended")

func (k keyCmd) main(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 2 && args[0] == "status" && args[1] == "--chip" {
		return k.status(out, true)
	}
	if len(args) != 1 {
		return errors.New(keyUsage)
	}
	switch args[0] {
	case "status":
		return k.status(out, false)
	case "create", "load", "reset":
	default:
		return errors.New(keyUsage)
	}
	// Taken by con-update for the whole of a write too (the design, section 6).
	if err := os.MkdirAll(k.run, 0o755); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(k.run, "con-key.lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if args[0] == "create" { // it asks first: a prompt that nobody answers holds nobody up
		return k.create(lock, in, out)
	}
	wait := k.wait
	if wait == 0 {
		wait = keyWait
	}
	if err := takeKeyLock(lock, wait); err != nil {
		return err
	}
	if args[0] == "reset" {
		return k.reset(out)
	}
	return k.load(out)
}

// takeKeyLock takes the lock, waiting at most so long.
func takeKeyLock(lock *os.File, wait time.Duration) error {
	for end := time.Now().Add(wait); ; time.Sleep(50 * time.Millisecond) {
		switch err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); {
		case err == nil:
			return nil
		case !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR):
			return err
		case !time.Now().Before(end):
			return errKeyBusy
		}
	}
}

// noFlash stands for a device that is not there.
type noFlash struct{ err error }

func (n noFlash) Read(int, int, []byte) error  { return n.err }
func (n noFlash) Write(int, int, []byte) error { return n.err }

// watched is the flash, and whether its chip is still in a command and does not answer as memory (the
// driver says so to whoever reads or writes).
type watched struct {
	masterkey.Flash
	stuck bool
}

func (w *watched) saw(err error) error {
	w.stuck = w.stuck || errors.Is(err, syscall.ENOTRECOVERABLE)
	return err
}
func (w *watched) Read(p, at int, b []byte) error  { return w.saw(w.Flash.Read(p, at, b)) }
func (w *watched) Write(p, at int, b []byte) error { return w.saw(w.Flash.Write(p, at, b)) }

// watchedEraser is the same of a flash whose places are erased first.
type watchedEraser struct {
	*watched
	e masterkey.Eraser
}

func (w watchedEraser) Erase(p int) error { return w.saw(w.e.Erase(p)) }
func (w watchedEraser) Begun(p int) bool  { return w.e.Begun(p) }

// errNoDriver: an ACM7000's system whose kernel does not know the chip.
var errNoDriver = errors.New("this system has no driver for the flash chip that holds it")

// chipSaid says that the chip is stuck, and leaves the note for which con-power and con-reset refuse a
// restart: the boot loader is in that chip, and it may not be there for it.
func (k keyCmd) chipSaid(w *watched, out io.Writer) {
	if !w.stuck {
		return
	}
	fmt.Fprintln(out, "ALERT: the flash chip does not answer as memory. Do not restart: switch the unit off and on")
	os.MkdirAll(filepath.Join(k.run, "key"), 0o755)
	if err := os.WriteFile(filepath.Join(k.run, "key", "stuck"), nil, 0o600); err != nil {
		fmt.Fprintln(out, "this could not be noted:", err)
	}
}

// open gives the flash; without the device, one that cannot be read, so that every command
// says so in the same way.
func (k keyCmd) open(write bool, out io.Writer) (masterkey.Flash, func()) {
	if k.acm != "" {
		d, err := masterkey.OpenACM(k.dev, k.note, k.line("sys/class/net/eth0/address"), write)
		if errors.Is(err, os.ErrNotExist) {
			err = errNoDriver
		}
		if err != nil {
			return noFlash{err}, func() {}
		}
		w := watchedEraser{&watched{Flash: d}, d}
		return w, func() { d.Close(); k.chipSaid(w.watched, out) }
	}
	d, err := masterkey.OpenDevice(k.dev, write)
	if err != nil {
		return noFlash{err}, func() {}
	}
	w := &watched{Flash: d}
	return w, func() { d.Close(); k.chipSaid(w, out) }
}

func (k keyCmd) status(out io.Writer, chip bool) error {
	f, done := k.open(false, out)
	defer done()
	c := masterkey.Read(f)
	stored := masterkey.Look(k.state)
	state, why := c.State(stored.Any())
	line := "master key: " + state
	if k.acm != "" && state == masterkey.None {
		why = "this unit has none yet, and stores its logins for other devices unencrypted. con-key create makes one"
	}
	if n, ok := f.(noFlash); ok && errors.Is(n.err, errNoDriver) {
		why = errNoDriver.Error()
	}
	if why != "" {
		line += " (" + why + ")"
	}
	fmt.Fprintln(out, line)
	if n, ok := c.InUse(); ok {
		fmt.Fprintf(out, "key number: %s (the unit's key %d)\n", n, n.Generation())
	}
	if id := c.Identity(); id != nil {
		born := "at a time not known"
		if id.Born != 0 {
			born = time.Unix(int64(id.Born), 0).UTC().Format("2006-01-02 15:04 UTC")
		}
		fmt.Fprintf(out, "unit: %s, made %s by con-ng %s on model %s\n", uuidText(id.UUID), born, id.Version, id.Model)
	}
	switch {
	case len(stored.Files) > 0:
		fmt.Fprintln(out, "encrypted with it: "+strings.Join(stored.Files, ", "))
	case len(stored.Unread) == 0:
		fmt.Fprintln(out, "encrypted with it: nothing yet")
	}
	if len(stored.Unread) > 0 {
		fmt.Fprintln(out, "could not be read: "+strings.Join(stored.Unread, ", "))
	}
	// What usr/lib/con-ng/key-form left: whether the logins may be encrypted, and which do not open.
	line = func(p string) string {
		b, _ := os.ReadFile(filepath.Join(k.run, "key", p))
		return strings.TrimSpace(string(b))
	}("form")
	if word, why, _ := strings.Cut(line, "\n"); word == "clear" {
		fmt.Fprintln(out, "the stored logins for other devices are not encrypted: "+strings.TrimSpace(why))
	} else if word == "sealed" {
		fmt.Fprintln(out, "the stored logins for other devices are encrypted")
	}
	if b, _ := os.ReadFile(filepath.Join(k.run, "key", "unread")); len(b) > 0 {
		if state == masterkey.Unusable { // the key may be there all the same
			fmt.Fprintln(out, "these cannot be read now:")
		} else {
			fmt.Fprintln(out, "these cannot be read, and must be entered again:")
		}
		for l := range strings.Lines(string(b)) {
			fmt.Fprint(out, "  "+l)
		}
	}
	if w, ok := f.(watchedEraser); ok && chip {
		return acmChip(out, w, c)
	}
	if chip {
		var d *masterkey.Device
		if w, ok := f.(*watched); ok {
			d, _ = w.Flash.(*masterkey.Device)
		}
		if d == nil {
			return errors.New("there is no device to ask the chip with")
		}
		a, err := d.Chip()
		if err != nil {
			return fmt.Errorf("the chip could not be asked: %w", err)
		}
		fmt.Fprintf(out, "chip: command set %d, %d KB, blocks of %d KB at the two places: %s\n", a.CommandSet, a.Size>>10, a.Block>>10, a.Why)
	}
	return nil
}

// acmChip says what the ACM7000's chip answers, and what each of the two places holds.
func acmChip(out io.Writer, w watchedEraser, c *masterkey.Contents) error {
	a, err := w.e.(*masterkey.ACMDevice).State()
	if err != nil {
		return fmt.Errorf("the chip could not be asked: %w", err)
	}
	mode := 3 + int(a.Flags&1)
	fmt.Fprintf(out, "chip: number %x, status %02x, flags %02x (%d-byte address mode)\n", a.ID[:6], a.Status, a.Flags, mode)
	for i, why := range a.Why {
		if why == "ok" {
			why = "could be written"
		} else {
			why = "is not written: " + why
		}
		fmt.Fprintf(out, "place %d: %s; %s\n", i+1, c.Holds(i), why)
	}
	return nil
}

func uuidText(u [16]byte) string {
	h := hex.EncodeToString(u[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// line is the first line of a file under root, "" without one.
func (k keyCmd) line(p string) string {
	b, _ := os.ReadFile(filepath.Join(k.root, p))
	s, _, _ := strings.Cut(string(b), "\n")
	return strings.TrimSpace(s)
}

func (k keyCmd) identity() masterkey.Identity {
	line := k.line
	id := masterkey.Identity{Make: 1, Version: line("etc/con-ng-root"), Model: line("sys/firmware/x15/model")}
	if n, err := strconv.Atoi(id.Model); err == nil {
		id.Model = fmt.Sprintf("X15 model %d", n)
	}
	if k.acm != "" {
		id.Make, id.Model = 2, k.acm
	}
	if t := k.now(); t.Year() >= 2026 { // before that the clock was not set
		id.Born = uint64(t.Unix())
	}
	for i := range id.MAC {
		if m, err := net.ParseMAC(line(fmt.Sprintf("sys/class/net/eth%d/address", i))); err == nil && len(m) == 6 {
			copy(id.MAC[i][:], m)
		}
	}
	return id
}

func (k keyCmd) create(lock *os.File, in io.Reader, out io.Writer) error {
	ask, given, err := k.mayCreate(false)
	if err != nil {
		return err
	}
	fmt.Fprint(out, ask)
	fmt.Fprintln(out, "This writes a new master key into two blocks of the board flash, for good.")
	fmt.Fprintln(out, "The boot loader's part of the flash is not touched. Do not switch the unit off meanwhile.")
	fmt.Fprint(out, "Type yes to go on: ")
	s, _ := bufio.NewReader(io.LimitReader(in, 100)).ReadString('\n')
	if strings.TrimSpace(s) != "yes" {
		return errors.New("nothing written")
	}
	// Now with the lock, and everything looked at again.
	if err := takeKeyLock(lock, 0); err != nil {
		return err
	}
	if _, now, err := k.mayCreate(true); err != nil {
		return err
	} else if now != given {
		return errors.New("nothing written: the stored logins changed while this asked; try again")
	}
	f, done := k.open(true, out)
	defer done()
	c := masterkey.Read(f)
	if blank := c.Blank(); len(blank) > 0 {
		if err := c.Prepare(f); err != nil {
			return fmt.Errorf("no key was made: %w", err)
		}
		fmt.Fprintln(out, "erased, and found empty:", placesText(blank))
		if c = masterkey.Read(f); len(c.Blank()) > 0 {
			return errors.New("no key was made: an erased place does not stay so")
		}
	}
	err = c.Create(f, k.identity())
	if _, ok := c.InUse(); !ok {
		if err == nil {
			err = errors.New("no key")
		}
		return fmt.Errorf("no key was made: %w", err)
	}
	if err != nil {
		fmt.Fprintln(out, "ALERT: the key is not in both places:", err)
	}
	return k.hand(f, out)
}

func placesText(at []int) string {
	if len(at) == 1 {
		return fmt.Sprintf("place %d", at[0]+1)
	}
	return "places 1 and 2"
}

// mayCreate says whether a key can be made, and what is to be said before: given is what it gives up.
func (k keyCmd) mayCreate(write bool) (ask, given string, err error) {
	f, done := k.open(write, io.Discard)
	defer done()
	if n, ok := f.(noFlash); ok && errors.Is(n.err, errNoDriver) {
		return "", "", fmt.Errorf("no key can be made: %w", errNoDriver)
	}
	c := masterkey.Read(f)
	stored := masterkey.Look(k.state)
	defer func() {
		if blank := c.Blank(); err == nil && len(blank) > 0 {
			if k.note == "" {
				err = errors.New("no key can be made in a system that runs from RAM: make it in the one on the flash")
				return
			}
			given += " erase " + placesText(blank)
			ask += "The factory left zeros in the blocks for it, which are erased first, one after the other: " + placesText(blank) + ".\n"
		}
	}()
	switch state, why := c.State(stored.Any()); state {
	case masterkey.OK, masterkey.Weak:
		return "", "", errors.New("the unit has a master key (con-key status)")
	case masterkey.Unusable:
		return "", "", errors.New("no key can be made: " + why)
	case masterkey.Lost:
		if _, why := c.State(false); why != "" {
			return "", "", errors.New("no key can be made: " + why)
		}
		given = strings.Join(append(stored.Files, stored.Unread...), ", ")
		ask = "This unit's master key is lost, but values encrypted with it are still stored:\n  " + given +
			"\nA new key cannot open them: those logins must be entered again.\n"
	}
	return ask, given, nil
}

func (k keyCmd) load(out io.Writer) error {
	f, done := k.open(true, out)
	defer done()
	return k.hand(f, out)
}

// hand reads the flash (again, after a write), repairs what can be repaired, removes keys
// no longer needed, and gives the service its key and the state.
func (k keyCmd) hand(f masterkey.Flash, out io.Writer) error {
	c := masterkey.Read(f)
	stored := masterkey.Look(k.state)
	if repaired, err := c.Repair(f); err != nil {
		fmt.Fprintln(out, "ALERT: the master key is in one place only, and could not be written to the other:", err)
	} else if repaired {
		fmt.Fprintln(out, "the master key was missing from one of its two places, and was written there again")
	}
	if len(stored.Unread) == 0 {
		if err := c.ZeroOld(f, stored.Named); err != nil {
			fmt.Fprintln(out, "an old master key could not be removed:", err)
		}
	}
	state, why := c.State(stored.Any())
	if state == masterkey.Unusable && stored.Any() {
		fmt.Fprintln(out, "ALERT: this unit's master key cannot be read, nor the logins encrypted with it (con-key status): "+why)
	}
	if state == masterkey.Lost {
		fmt.Fprintln(out, "ALERT: this unit's master key is lost: the logins encrypted with it must be entered again (con-key create makes a new key)")
	}
	keys, err := c.Keys()
	if err != nil {
		return err
	}
	dir := filepath.Join(k.run, "key")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	settings := filepath.Join(dir, "settings")
	if len(keys) == 0 {
		if err := os.Remove(settings); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else if err := k.put(settings, keys.Encode(), 0o400, true); err != nil {
		return err
	}
	number := "-"
	if n, ok := c.InUse(); ok {
		number = n.String()
	}
	fmt.Fprintf(out, "master key: %s\n", state)
	// For key-form: whether anything is encrypted now.
	if err := k.put(filepath.Join(dir, "stored"), []byte(strings.Join(append(stored.Files, stored.Unread...), "\n")), 0o444, false); err != nil {
		return err
	}
	return k.put(filepath.Join(dir, "state"), []byte(state+" "+number+"\n"+why+"\n"), 0o444, false)
}

// put writes a file of /run/con-ng/key whole; service gives it to the owner of the
// service's folder.
func (k keyCmd) put(path string, data []byte, mode os.FileMode, service bool) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".new-*") // 0600, and root's folder
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if service && os.Geteuid() == 0 {
		di, err := os.Lstat(k.state)
		if errors.Is(err, os.ErrNotExist) { // con-reset with the settings not mounted: root's until the next start
			di, err = os.Lstat("/")
		}
		if err != nil {
			return err
		}
		if st, ok := di.Sys().(*syscall.Stat_t); ok {
			if err := tmp.Chown(int(st.Uid), int(st.Gid)); err != nil {
				return err
			}
		}
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (k keyCmd) reset(out io.Writer) error {
	if k.acm != "" && k.note == "" {
		// The logins on the flash are encrypted with the key, and not seen from here.
		return errors.New("not in a system that runs from RAM: the settings on the flash need the key there is")
	}
	f, done := k.open(true, out)
	defer done()
	c := masterkey.Read(f)
	if stored := masterkey.Look(k.state); stored.Any() {
		return errors.New("encrypted values are still stored: con-reset removes them first")
	}
	if old, ok := c.InUse(); ok {
		err := c.Renew(f)
		now, _ := c.InUse()
		switch {
		case now == old:
			fmt.Fprintln(out, "ALERT: the master key could not be renewed, and is the old one:", err)
		case err != nil:
			fmt.Fprintln(out, "ALERT: the master key was renewed, but not everywhere:", err)
		default:
			fmt.Fprintln(out, "the master key was renewed")
		}
	}
	return k.hand(f, out)
}
