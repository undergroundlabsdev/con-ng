// SPDX-License-Identifier: GPL-2.0-only

package usbport

import (
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// maxAdapters is how many adapters are looked at; more are only counted.
const maxAdapters = 32

// adapter is a serial interface that is plugged in now.
type adapter struct {
	node     string // "ttyUSB0"
	id       ID
	key      string // PATH:IFACE@DEVNUM: another one after each plugging in
	what     string
	cable    bool
	by       string // how it is known among those present
	n        int    // the port it is, 0 for none
	unsteady bool
}

// place is where an adapter is: what stays when it is plugged in again.
func (a adapter) place() string { return a.id.Path + ":" + a.id.Iface }

var nodeRE = regexp.MustCompile(`^tty(USB|ACM)[0-9]{1,3}$`)

// finder finds the adapters in the sysfs at sys.
type finder struct {
	sys string

	mu sync.Mutex
	// known is what those of the last scan say of themselves, by key: read once, as the
	// kernel lets a reader wait while the device is being added or taken away.
	known map[string]texts
}

type texts struct{ serial, product string }

// errShort is the service out of files or memory: nothing is told of the adapters then.
func errShort(err error) bool {
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.ENOMEM)
}

// scan is the adapters there are, by kind and number of their nodes, and how many more there
// are than are looked at. An error: it could not look.
func (f *finder) scan() (out []adapter, ignored int, err error) {
	d, err := os.Open(filepath.Join(f.sys, "class/tty"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	names, err := d.Readdirnames(-1)
	d.Close()
	if err != nil {
		return nil, 0, err
	}
	names = slices.DeleteFunc(names, func(s string) bool { return !nodeRE.MatchString(s) })
	slices.SortFunc(names, func(a, b string) int {
		if a[:6] != b[:6] {
			return strings.Compare(a[:6], b[:6])
		}
		i, _ := strconv.Atoi(a[6:])
		j, _ := strconv.Atoi(b[6:])
		return i - j
	})
	if len(names) > maxAdapters {
		names, ignored = names[:maxAdapters], len(names)-maxAdapters
	}
	here := map[string]bool{}
	for _, name := range names {
		a, ok, err := f.look(name)
		if err != nil {
			return nil, 0, err
		}
		if ok {
			out = append(out, a)
			here[a.key] = true
		}
	}
	f.mu.Lock()
	maps.DeleteFunc(f.known, func(key string, _ texts) bool { return !here[key] })
	f.mu.Unlock()
	return out, ignored, nil
}

// look reads what sysfs says of the node name; false if it is no adapter (any more). An
// error: it could not look.
func (f *finder) look(name string) (a adapter, ok bool, err error) {
	a.node = name
	root, err := filepath.EvalSymlinks(f.sys)
	if err != nil {
		return a, false, nil
	}
	dir, err := filepath.EvalSymlinks(filepath.Join(f.sys, "class/tty", name, "device"))
	if err != nil {
		return a, false, nil
	}
	for {
		if a.id.Iface, err = attr(dir, "bInterfaceNumber"); err == nil {
			break
		}
		if errShort(err) {
			return a, false, err
		}
		if dir = filepath.Dir(dir); len(dir) <= len(root) {
			return a, false, nil
		}
	}
	link, err := os.Readlink(filepath.Join(dir, "driver"))
	driver := filepath.Base(link)
	if _, known := byDriver[driver]; err != nil || !known {
		return a, false, nil
	}
	dev := filepath.Dir(dir)
	a.id.Path = filepath.Base(dev)
	var num string
	for _, x := range []struct {
		name string
		to   *string
	}{{"idVendor", &a.id.Vendor}, {"idProduct", &a.id.Product}, {"devnum", &num}} {
		if *x.to, err = attr(dev, x.name); err != nil {
			return a, false, short(err)
		}
	}
	if i, err := strconv.ParseUint(num, 10, 16); err != nil || strconv.FormatUint(i, 10) != num {
		return a, false, nil
	}
	a.key = a.place() + "@" + num
	t, err := f.says(a.key, dev)
	if err != nil {
		return a, false, short(err)
	}
	if serial.MatchString(t.serial) {
		a.id.Serial = t.serial
	}
	if a.id.check() != nil {
		return a, false, nil
	}
	a.what, a.cable = kindOf(a.id, driver, t.product)
	return a, true, nil
}

// short is err if it is an errShort, else nil: the adapter is none for this look.
func short(err error) error {
	if errShort(err) {
		return err
	}
	return nil
}

// says is what the device at dev says of itself. A serial number that is there and cannot be
// read is an error: without it the adapter would be taken for another one.
func (f *finder) says(key, dev string) (t texts, err error) {
	f.mu.Lock()
	t, ok := f.known[key]
	f.mu.Unlock()
	if ok {
		return t, nil
	}
	if t.serial, err = attr(dev, "serial"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return t, err
	}
	if t.product, err = attr(dev, "product"); errShort(err) {
		return t, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.known == nil {
		f.known = map[string]texts{}
	}
	f.known[key] = t
	return t, nil
}

// attr is one attribute's text, at most 256 bytes.
func attr(dir, name string) (string, error) {
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 256))
	return strings.TrimSuffix(string(b), "\n"), err
}

// match tells which port each adapter is. defs (by number) comes back as it is to be kept:
// a port known by a serial number that a second device has now is known by its socket from
// then on (its number is in shared), and one found in another socket has that (moved).
func match(as []adapter, defs []Def) (now []Def, shared []int, moved bool) {
	now = slices.Clone(defs)
	devices := func(id ID) int { // that say they are this one
		paths := map[string]bool{}
		for _, a := range as {
			if a.id.twin(id) {
				paths[a.id.Path] = true
			}
		}
		return len(paths)
	}
	for i := range as {
		a := &as[i]
		a.n, a.by = 0, BySocket
		if goodSerial(a.id.Serial) && devices(a.id) == 1 {
			a.by = BySerial
		}
	}
	for i := range now {
		if d := &now[i]; d.By == BySerial && devices(d.ID) > 1 {
			d.By = BySocket
			shared = append(shared, d.N)
		}
	}
	for i := range now {
		d := &now[i]
		for k := range as {
			a := &as[k]
			if a.n != 0 || !a.id.twin(d.ID) || a.id.Iface != d.ID.Iface || d.By == BySocket && a.id.Path != d.ID.Path {
				continue
			}
			a.n = d.N
			if a.id.Path != d.ID.Path {
				d.ID.Path, moved = a.id.Path, true
			}
			break
		}
	}
	return now, shared, moved
}

// knownBy is how a port of a, set up now beside defs, knows its adapter: by socket too where
// another port with its serial number does.
func knownBy(a adapter, defs []Def) string {
	if a.by == BySerial && slices.ContainsFunc(defs, func(d Def) bool {
		return d.ID.twin(a.id) && (d.By == BySocket || d.ID.Iface == a.id.Iface)
	}) {
		return BySocket
	}
	return a.by
}
