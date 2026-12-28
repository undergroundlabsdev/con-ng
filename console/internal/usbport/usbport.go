// SPDX-License-Identifier: GPL-2.0-only

// Package usbport is the USB consoles: USB serial adapters (and devices with a USB console)
// as ports, 201 to 216, "USB-1" to "USB-16". It finds the adapters in sysfs, tells which is
// which port, and keeps the ports' settings in usb-consoles.json. An adapter nobody has set
// up is only listed; a port whose adapter is away stays, and goes on when it is back. The
// rules are in docs/superpowers/specs/2026-12-24-usb-consoles-contract.md.
package usbport

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/safefile"
)

// The files, in the service's state folder. A settings backup has the first, and a
// restore takes it, or the rights in it, only where that is chosen (package settings).
const (
	File         = "usb-consoles.json"
	LogsHeldFile = "usb-logs-held.json"
)

// The USB consoles' numbers.
const (
	First = portlabel.FirstUSB
	Last  = portlabel.LastUSB
	Max   = Last - First + 1
)

// maxFile is the most the file may take.
const maxFile = 256 << 10

// How a port knows its adapter.
const (
	BySerial = "serial" // vendor, product and serial number: in any socket
	BySocket = "socket" // vendor, product, serial number as it is, and the socket
)

// ID is what tells an adapter from others: a stranger's words, checked by check.
type ID struct {
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	Serial  string `json:"serial"` // "" for none that can be used
	Path    string `json:"path"`   // the socket: the USB device's name in sysfs
	Iface   string `json:"iface"`
}

var (
	hex4   = regexp.MustCompile(`^[0-9a-f]{4}$`)
	hex2   = regexp.MustCompile(`^[0-9a-f]{2}$`)
	pathRE = regexp.MustCompile(`^[0-9]{1,3}-[0-9]{1,3}(\.[0-9]{1,3}){0,6}$`)
	serial = regexp.MustCompile(`^[\x21\x23-\x5b\x5d-\x7e]{0,64}$`) // no quote, no backslash: it is quoted in the records
	whatRE = regexp.MustCompile(`^[\x20-\x7e]{1,60}$`)
)

func (id ID) check() error {
	switch {
	case !hex4.MatchString(id.Vendor) || !hex4.MatchString(id.Product):
		return fmt.Errorf("USB ID %q:%q", id.Vendor, id.Product)
	case !serial.MatchString(id.Serial):
		return fmt.Errorf("serial number %q", id.Serial)
	case !pathRE.MatchString(id.Path):
		return fmt.Errorf("socket %q", id.Path)
	case !hex2.MatchString(id.Iface):
		return fmt.Errorf("interface %q", id.Iface)
	}
	return nil
}

// twin says whether two adapters say they are the same device.
func (id ID) twin(o ID) bool {
	return id.Vendor == o.Vendor && id.Product == o.Product && id.Serial == o.Serial
}

// poorSerials are serial numbers many adapters of a kind have (upper case).
var poorSerials = []string{"1234", "12345", "123456", "1234567", "12345678", "123456789", "1234567890",
	"0123456789", "0123456789ABCDEF", "123456789ABCDEF"}

// goodSerial says whether a serial number can tell an adapter from others of its kind.
func goodSerial(s string) bool {
	if len(s) < 4 || !serial.MatchString(s) {
		return false
	}
	zeros := strings.TrimLeft(s, "0")
	return strings.Trim(s, s[:1]) != "" && !(len(zeros) == 1 && zeros[0] >= '0' && zeros[0] <= '9') &&
		!slices.Contains(poorSerials, strings.ToUpper(s))
}

// Def is one port: what an administrator set up, and which adapter it is.
type Def struct {
	N     int    `json:"n"`
	MID   string `json:"mid,omitempty"` // tells a mothership which one it is (id.go)
	What  string `json:"what"`          // the first name: shown while there is no name
	Cable bool   `json:"cable,omitempty"`
	ID    ID     `json:"id"`
	By    string `json:"by"`
	// Rights are the users' rights on it, by name; administrators have all without. Never
	// changed in place: the ports are handed out with them.
	Rights []Right `json:"rights,omitempty"`
	portcfg.Config
}

// Right is what one user may do on a port. It is nobody's when the name has another uid by
// now: a uid is not given twice, a name may be.
type Right struct {
	User  string `json:"user"`
	UID   int    `json:"uid"`
	Level string `json:"level"` // watch, use or manage
}

// Label is what the port is called: its name, or what the adapter is.
func (d Def) Label() string {
	if d.Name != "" {
		return d.Name
	}
	return d.What
}

func (d Def) validate() error {
	if !portlabel.IsUSB(d.N) {
		return fmt.Errorf("there is no USB console %d: they are %d to %d", d.N, First, Last)
	}
	err := d.Config.Validate()
	switch {
	case err != nil:
	case !whatRE.MatchString(d.What) || strings.ContainsAny(d.What, `"\`):
		err = fmt.Errorf("its kind %q", d.What)
	case d.By != BySerial && d.By != BySocket:
		err = fmt.Errorf("known by %q", d.By)
	case d.By == BySerial && !goodSerial(d.ID.Serial):
		err = fmt.Errorf("known by the serial number %q, which others may have", d.ID.Serial)
	default:
		if err = d.ID.check(); err == nil {
			err = checkRights(d.Rights)
		}
	}
	if err != nil {
		return fmt.Errorf("%s: %w", portlabel.Label(d.N), err)
	}
	return nil
}

func checkRights(rs []Right) error {
	for i, r := range rs {
		switch {
		case !auth.ValidName(r.User) || r.UID < auth.FirstUID:
			return fmt.Errorf("a right of user %q with uid %d", r.User, r.UID)
		case auth.CheckSystems(map[string]string{strconv.Itoa(First): r.Level}) != nil:
			return fmt.Errorf("%s's right %q", r.User, r.Level)
		case slices.ContainsFunc(rs[:i], func(o Right) bool { return o.User == r.User }):
			return fmt.Errorf("%s has two rights on it", r.User)
		}
	}
	return nil
}

// checkAll says whether the ports may be together.
func checkAll(defs []Def) error {
	for i, d := range defs {
		if err := d.validate(); err != nil {
			return err
		}
		for _, o := range defs[:i] {
			both := portlabel.Label(o.N) + " and " + portlabel.Label(d.N)
			switch p := d.SSHAt(d.N); {
			case o.N == d.N:
				return fmt.Errorf("%s is there twice", portlabel.Label(d.N))
			case d.Name != "" && d.Name == o.Name:
				return fmt.Errorf("%s are both named %q", both, d.Name)
			case p != 0 && p == o.SSHAt(o.N):
				return fmt.Errorf("SSH to %s would both be on TCP port %d", both, p)
			case !d.ID.twin(o.ID) || d.ID.Serial == "" && d.ID.Path != o.ID.Path:
			case d.By != o.By, d.ID.Iface == o.ID.Iface && (d.By == BySerial || d.ID.Path == o.ID.Path):
				return fmt.Errorf("%s would be one adapter", both)
			}
		}
	}
	return nil
}

type fileJSON struct {
	Ports []Def `json:"ports"`
}

// Parse reads the file's text, checked whole.
func Parse(data []byte) ([]Def, error) {
	if len(data) > maxFile {
		return nil, fmt.Errorf("longer than %d KiB", maxFile>>10)
	}
	var f fileJSON
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	if err := checkAll(f.Ports); err != nil {
		return nil, err
	}
	slices.SortFunc(f.Ports, func(a, b Def) int { return a.N - b.N })
	for _, d := range f.Ports {
		slices.SortFunc(d.Rights, func(a, b Right) int { return strings.Compare(a.User, b.User) })
	}
	return f.Ports, nil
}

// Load reads the ports kept in dir, by number; none without a file. A file that is not as
// the service writes it is an error: nothing is dropped behind anyone's back.
func Load(dir string) ([]Def, error) {
	path := filepath.Join(dir, File)
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s can be read by others (mode %04o); want 0600", path, fi.Mode().Perm())
	}
	data, err := safefile.ReadMax(path, maxFile)
	if err != nil {
		return nil, err
	}
	defs, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return defs, nil
}

// Encode is the file's text for defs.
func Encode(defs []Def) ([]byte, error) {
	if defs == nil {
		defs = []Def{}
	}
	data, err := json.MarshalIndent(fileJSON{Ports: defs}, "", "  ")
	return append(data, '\n'), err
}

func save(dir string, defs []Def) error {
	data, err := Encode(defs)
	if err != nil {
		return err
	}
	if len(data) > maxFile {
		return fmt.Errorf("the USB consoles and the rights on them would need more than %d KiB", maxFile>>10)
	}
	return safefile.Write(filepath.Join(dir, File), data, 0o600)
}

// SSHClash says whether port n with SSH on TCP port sshAt (0: off) would share it with one
// of defs' ports.
func SSHClash(defs []Def, n, sshAt int) error {
	for _, d := range defs {
		if sshAt != 0 && d.N != n && sshAt == d.SSHAt(d.N) {
			a, b := n, d.N
			if portlabel.IsSystem(n) {
				a, b = b, a
			}
			return PairClash(a, b, sshAt)
		}
	}
	return nil
}

// PairClash says that ports a and b would have SSH on one TCP port.
func PairClash(a, b, tcp int) error {
	return fmt.Errorf("SSH to %s would both be on TCP port %d", portlabel.Pair(a, b), tcp)
}

// kinds of adapters told by their USB ID, and by their driver.
type kind struct {
	what  string
	cable bool
}

var (
	byID = map[string]kind{"05a6:0009": {"Cisco console", false}, "04d8:00dd": {"MCP2221 (Palo Alto?)", false}}
	// The drivers there are; "" is one whose adapters say themselves what they are.
	byDriver = map[string]kind{"cdc_acm": {}, "cp210x": {"CP210x (Check Point or Cisco?)", false},
		"ftdi_sio": {"FTDI cable", true}, "pl2303": {"Prolific cable", true}, "ch341": {"CH34x cable", true}}
)

// kindOf is the first name for an adapter, and whether it is a cable: text is the product
// text it gives, a stranger's.
func kindOf(id ID, driver, text string) (string, bool) {
	k, ok := byID[id.Vendor+":"+id.Product]
	if !ok {
		k = byDriver[driver]
	}
	if k.what == "" {
		k.what = cleaned(text)
	}
	if k.what == "" {
		k.what = "USB serial"
	}
	if i, err := strconv.ParseUint(id.Iface, 16, 8); err == nil && i != 0 {
		k.what += fmt.Sprintf(", interface %d", i)
	}
	return k.what, k.cable
}

// cleaned is a stranger's text as it may be shown and recorded: printable ASCII without
// quotes, 40 characters at most.
func cleaned(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e || r == '"' || r == '\\' {
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r == ' ' }), " ")
	return strings.TrimSpace(s[:min(len(s), 40)])
}

// describe is an adapter as the records name it (the contract's X).
func describe(what string, id ID) string {
	number := "no serial number"
	if id.Serial != "" {
		number = fmt.Sprintf(`serial number "%s"`, id.Serial)
	}
	return fmt.Sprintf(`"%s" (%s:%s, %s, socket %s)`, what, id.Vendor, id.Product, number, id.Path)
}
