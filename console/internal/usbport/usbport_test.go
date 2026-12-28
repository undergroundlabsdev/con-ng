// SPDX-License-Identifier: GPL-2.0-only

package usbport

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"con-ng/console/internal/port"
	"con-ng/console/internal/portcfg"
)

// tree is a made-up sysfs, as the kernel lays it out.
type tree struct {
	t   *testing.T
	sys string
	num int
}

func newTree(t *testing.T) *tree {
	tr := &tree{t: t, sys: filepath.Join(t.TempDir(), "sys")}
	tr.mkdir("class/tty")
	tr.mkdir("devices/virtual/tty/ttyS0") // what is no adapter
	os.Symlink("../../devices/virtual/tty/ttyS0", filepath.Join(tr.sys, "class/tty/ttyS0"))
	return tr
}

func (tr *tree) mkdir(p string) string {
	tr.t.Helper()
	d := filepath.Join(tr.sys, p)
	if err := os.MkdirAll(d, 0o755); err != nil {
		tr.t.Fatal(err)
	}
	return d
}

type dev struct{ path, iface, vendor, product, serial, text, driver string }

// plug puts an adapter in, as the node name (ttyUSBn or ttyACMn).
func (tr *tree) plug(node string, d dev) {
	tr.t.Helper()
	if d.iface == "" {
		d.iface = "00"
	}
	tr.num++
	usb := "devices/pci/usb1/" + d.path
	iface := usb + "/" + d.path + ":1." + d.iface
	dir := iface
	if strings.HasPrefix(node, "ttyUSB") {
		dir += "/" + node // the usb-serial core has a device of its own between
	}
	tr.mkdir(dir + "/tty/" + node)
	put := func(p, s string) {
		if err := os.WriteFile(filepath.Join(tr.sys, p), []byte(s+"\n"), 0o644); err != nil {
			tr.t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(tr.sys, usb, "devnum")); err != nil {
		put(usb+"/devnum", fmt.Sprint(tr.num))
	}
	put(usb+"/idVendor", d.vendor)
	put(usb+"/idProduct", d.product)
	if d.serial != "" {
		put(usb+"/serial", d.serial)
	}
	if d.text != "" {
		put(usb+"/product", d.text)
	}
	put(iface+"/bInterfaceNumber", d.iface)
	os.Symlink("../../../../../bus/usb/drivers/"+d.driver, filepath.Join(tr.sys, iface, "driver"))
	os.Symlink(filepath.Join(tr.sys, dir), filepath.Join(tr.sys, dir, "tty", node, "device"))
	if err := os.Symlink(filepath.Join(tr.sys, dir, "tty", node), filepath.Join(tr.sys, "class/tty", node)); err != nil {
		tr.t.Fatal(err)
	}
}

func (tr *tree) unplug(node, path string) {
	os.Remove(filepath.Join(tr.sys, "class/tty", node))
	os.RemoveAll(filepath.Join(tr.sys, "devices/pci/usb1", path))
}

var (
	cisco = dev{path: "1-1.2", vendor: "05a6", product: "0009", serial: "ABC123", text: "Cisco USB Console", driver: "cdc_acm"}
	ftdi  = dev{path: "1-1.4", vendor: "0403", product: "6001", driver: "ftdi_sio", text: "FT232R USB UART"}
)

func scanOnce(t *testing.T, sys string) ([]adapter, int) {
	t.Helper()
	got, ignored, err := (&finder{sys: sys}).scan()
	if err != nil {
		t.Fatal(err)
	}
	return got, ignored
}

func TestScan(t *testing.T) {
	tr := newTree(t)
	tr.plug("ttyACM0", cisco)
	tr.plug("ttyUSB10", ftdi)
	four := dev{path: "1-2", vendor: "0403", product: "6011", serial: "FT4X", driver: "ftdi_sio"}
	tr.plug("ttyUSB2", four)
	four.iface = "01"
	tr.plug("ttyUSB3", four)
	tr.plug("ttyUSB4", dev{path: "1-3", vendor: "1234", product: "5678", driver: "option"}) // another driver
	tr.plug("ttyUSB5", dev{path: "1-4", vendor: "XYZ", product: "5678", driver: "cp210x"})  // no USB ID
	got, ignored := scanOnce(t, tr.sys)
	var s []string
	for _, a := range got {
		s = append(s, fmt.Sprintf("%s %s %s %v", a.node, a.key, a.what, a.cable))
	}
	want := []string{"ttyACM0 1-1.2:00@1 Cisco console false", "ttyUSB2 1-2:00@3 FTDI cable true",
		"ttyUSB3 1-2:01@3 FTDI cable, interface 1 true", "ttyUSB10 1-1.4:00@2 FTDI cable true"}
	if !slices.Equal(s, want) || ignored != 0 {
		t.Errorf("found %q (%d ignored), want %q", s, ignored, want)
	}
	for i := range 40 {
		tr.plug(fmt.Sprintf("ttyUSB%d", 100+i), dev{path: fmt.Sprintf("2-%d", i+1), vendor: "0403", product: "6001", driver: "ftdi_sio"})
	}
	if got, ignored = scanOnce(t, tr.sys); len(got) != 30 || ignored != 14 { // 32 looked at, 2 of them no adapters
		t.Errorf("%d found, %d ignored", len(got), ignored)
	}
	if got, _ := scanOnce(t, filepath.Join(tr.sys, "none")); got != nil {
		t.Error("found without a sysfs")
	}
}

// What an adapter says of itself is a stranger's text.
func TestHostileTexts(t *testing.T) {
	tr := newTree(t)
	nasty := "\x1b]0;x\a\"\\<script>  a\n2026 admin - user\u202e \u00e9 " + strings.Repeat("long ", 50)
	tr.plug("ttyACM0", dev{path: "1-1", vendor: "aaaa", product: "bbbb", serial: "a b\"\x1b", text: nasty, driver: "cdc_acm"})
	tr.plug("ttyACM1", dev{path: "1-2", vendor: "aaaa", product: "bbbb", serial: strings.Repeat("9", 65), text: "\x01\x02", driver: "cdc_acm"})
	tr.plug("ttyACM2", dev{path: "1-3", vendor: "aaaa", product: "bbbb", serial: `q"x\y`, driver: "cdc_acm"})
	got, _ := scanOnce(t, tr.sys)
	if len(got) != 3 {
		t.Fatalf("%+v", got)
	}
	a := got[0]
	if a.what != "]0;x<script> a2026 admin - user long lon" || a.id.Serial != "" || len(a.what) > 40 {
		t.Errorf("%q, serial %q", a.what, a.id.Serial)
	}
	if got[1].what != "USB serial" || got[1].id.Serial != "" {
		t.Errorf("%+v", got[1])
	}
	if d := (Def{N: 201, What: a.what, ID: a.id, By: BySocket, Config: portcfg.Default()}); d.validate() != nil {
		t.Error(d.validate())
	}
	// A quote in a serial number: it is not used, so it never ends a quotation in a record.
	if got[2].id.Serial != "" {
		t.Errorf("serial number %q", got[2].id.Serial)
	}
}

func TestGoodSerial(t *testing.T) {
	for _, s := range []string{"", "1", "ABC", "0001", "0000", "00000009", "AAAAAA", "12345678", "0123456789abcdef", "ab cd"} {
		if goodSerial(s) {
			t.Errorf("%q taken", s)
		}
	}
	for _, s := range []string{"0010", "ABC123", "A50285BI", "00A1", "0012"} {
		if !goodSerial(s) {
			t.Errorf("%q refused", s)
		}
	}
}

func found(node string, d dev) adapter {
	if d.iface == "" {
		d.iface = "00"
	}
	return adapter{node: node, id: ID{d.vendor, d.product, d.serial, d.path, d.iface}, key: d.path + ":" + d.iface + "@1", what: "x"}
}

func def(n int, d dev, by string) Def {
	return Def{N: n, What: "x", ID: found("", d).id, By: by, Config: portcfg.Config{Line: port.Default}}
}

func TestMatch(t *testing.T) {
	at := func(d dev, path string) dev { d.path = path; return d }
	other := cisco
	other.serial = "XYZ789"
	for _, c := range []struct {
		name   string
		as     []adapter
		defs   []Def
		ports  []int // of each adapter
		by     string
		shared []int
		moved  bool
	}{
		{name: "by serial, another socket", as: []adapter{found("a", at(cisco, "2-3"))}, defs: []Def{def(201, cisco, BySerial)}, ports: []int{201}, by: BySerial, moved: true},
		{name: "another serial number", as: []adapter{found("a", other)}, defs: []Def{def(201, cisco, BySerial)}, ports: []int{0}, by: BySerial},
		{name: "none, same socket", as: []adapter{found("a", ftdi)}, defs: []Def{def(201, ftdi, BySocket)}, ports: []int{201}, by: BySocket},
		{name: "none, another socket", as: []adapter{found("a", at(ftdi, "1-9"))}, defs: []Def{def(201, ftdi, BySocket)}, ports: []int{0}, by: BySocket},
		{name: "a twin comes: the one in the known socket keeps the port", as: []adapter{found("a", at(cisco, "1-9")), found("b", cisco)},
			defs: []Def{def(201, cisco, BySerial)}, ports: []int{0, 201}, by: BySocket, shared: []int{201}},
		{name: "two twins, neither in the known socket", as: []adapter{found("a", at(cisco, "1-8")), found("b", at(cisco, "1-9"))},
			defs: []Def{def(201, cisco, BySerial)}, ports: []int{0, 0}, by: BySocket, shared: []int{201}},
		{name: "another adapter of the kind in a socket", as: []adapter{found("a", other)}, defs: []Def{def(201, cisco, BySocket)}, ports: []int{0}, by: BySerial},
	} {
		now, shared, moved := match(c.as, c.defs)
		for i, a := range c.as {
			if a.n != c.ports[i] {
				t.Errorf("%s: adapter %d is port %d, want %d", c.name, i, a.n, c.ports[i])
			}
		}
		if now[0].By != c.by && now[0].By != c.defs[0].By || c.as[0].by != c.by || !slices.Equal(shared, c.shared) || moved != c.moved {
			t.Errorf("%s: by %s and %s, shared %v, moved %v", c.name, now[0].By, c.as[0].by, shared, moved)
		}
		if err := checkAll(now); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestFile(t *testing.T) {
	dir := t.TempDir()
	if defs, err := Load(dir); defs != nil || err != nil {
		t.Fatal(defs, err)
	}
	a, b := def(202, ftdi, BySocket), def(201, cisco, BySerial)
	a.Name, a.Alerts = "sw-1", []string{"%SYS-2-"}
	if err := save(dir, []Def{a, b}); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dir)
	if err != nil || len(got) != 2 || got[0].N != 201 || got[1].Name != "sw-1" || got[1].Alerts[0] != "%SYS-2-" || got[0].ID != b.ID {
		t.Fatalf("%+v, %v", got, err)
	}
	os.Chmod(filepath.Join(dir, File), 0o644)
	if _, err := Load(dir); err == nil {
		t.Error("read a file others can read")
	}
	bad := func(what string, change func(x, y *Def)) {
		x, y := a, b
		change(&x, &y)
		data, _ := Encode([]Def{x, y})
		if _, err := Parse(data); err == nil {
			t.Errorf("%s: taken", what)
		}
	}
	bad("number 217", func(x, _ *Def) { x.N = 217 })
	bad("a system's number", func(x, _ *Def) { x.N = 101 })
	bad("a number twice", func(x, _ *Def) { x.N = 201 })
	bad("a name twice", func(_, y *Def) { y.Name = "sw-1" })
	bad("a TCP port twice", func(x, _ *Def) { x.SSHPort = 3201 })
	bad("no kind", func(x, _ *Def) { x.What = "" })
	bad("a quote in the kind", func(x, _ *Def) { x.What = `a"b` })
	bad("known by nothing", func(x, _ *Def) { x.By = "" })
	bad("a poor serial number", func(_, y *Def) { y.ID.Serial = "0001" })
	bad("a path out of sysfs", func(x, _ *Def) { x.ID.Path = "../1-1" })
	bad("one adapter twice", func(x, y *Def) { x.ID, x.By = y.ID, y.By })
	bad("a serial number both ways", func(x, y *Def) { x.ID, x.By = y.ID, BySocket; x.ID.Path = "1-7" })
	bad("a speed there is not", func(x, _ *Def) { x.Line.Baud = 7 })
	if _, err := Parse([]byte(strings.Repeat(" ", maxFile+1))); err == nil {
		t.Error("a file too long taken")
	}
}

// The rights are in the file with their port, as the other make reads and writes them.
func TestRightsOnFile(t *testing.T) {
	d := def(201, cisco, BySerial)
	d.Rights = []Right{{"zoe", 2004, "manage"}, {"bob", 2003, "use"}}
	data, err := Encode([]Def{d})
	if err != nil {
		t.Fatal(err)
	}
	const want = `            "by": "serial",
            "rights": [
                {
                    "user": "zoe",
                    "uid": 2004,
                    "level": "manage"
                },`
	if !strings.Contains(string(data), strings.ReplaceAll(want, "    ", "  ")) || strings.Contains(string(data), "confirm") {
		t.Errorf("on file:\n%s", data)
	}
	got, err := Parse(data)
	if err != nil || len(got[0].Rights) != 2 || got[0].Rights[0] != (Right{"bob", 2003, "use"}) {
		t.Errorf("%+v %v", got, err)
	}
	for what, r := range map[string][]Right{"no name": {{"", 2003, "use"}}, "a system's account": {{"bob", 33, "use"}},
		"no level": {{"bob", 2003, "none"}}, "twice": {{"bob", 2003, "use"}, {"bob", 2004, "watch"}}} {
		d.Rights = r
		data, _ := Encode([]Def{d})
		if _, err := Parse(data); err == nil {
			t.Errorf("%s: taken", what)
		}
	}
}

func TestSSHClash(t *testing.T) {
	d := def(201, cisco, BySerial)
	for _, c := range []struct {
		n, at int
		want  string
	}{{3, 3201, "SSH to port 3 and USB-1 would both be on TCP port 3201"}, {101, 3201, "SSH to USB-1 and NET-A would both be on TCP port 3201"},
		{3, 0, ""}, {3, 3003, ""}, {201, 3201, ""}} {
		err := SSHClash([]Def{d}, c.n, c.at)
		if fmt.Sprint(err) != c.want && (err != nil || c.want != "") {
			t.Errorf("%d at %d: %v", c.n, c.at, err)
		}
	}
}

// A serial number that cannot be read is not "no serial number": what it is of is no adapter
// for this look.
func TestUnreadSerial(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads all")
	}
	tr := newTree(t)
	tr.plug("ttyACM0", cisco)
	tr.plug("ttyUSB0", ftdi)
	f := filepath.Join(tr.sys, "devices/pci/usb1", cisco.path, "serial")
	os.Chmod(f, 0)
	if got, _ := scanOnce(t, tr.sys); len(got) != 1 || got[0].node != "ttyUSB0" {
		t.Errorf("%+v", got)
	}
}
