// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/mship/ca"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/linkserver"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/uplink"
	"con-ng/console/internal/msock"
	"con-ng/console/internal/web"
)

// con-uplink writes its status file next to a temporary file, so the file must be in a
// directory its account owns, and the web UI (con-consoled) must read the same file:
// S70console makes /run/con-ng/uplink for the account uplink, and both defaults are in it.
func TestStatusPathIsUplinksAndShared(t *testing.T) {
	if defaultStatus != web.DefaultUplinkStatus {
		t.Errorf("con-uplink writes %s, the web UI reads %s", defaultStatus, web.DefaultUplinkStatus)
	}
	if filepath.Dir(defaultStatus) != "/run/con-ng/uplink" {
		t.Errorf("the status file is in %s, not con-uplink's /run/con-ng/uplink", filepath.Dir(defaultStatus))
	}
}

// con-uplink relays mothership's port streams to the console service's mothership socket:
// by default where the service makes it (S70console gives con-consoled that path too).
func TestSocketPathIsTheServices(t *testing.T) {
	if defaultSocket != msock.DefaultSocket {
		t.Errorf("con-uplink asks %s, the service listens on %s", defaultSocket, msock.DefaultSocket)
	}
}

// The console service asks the primary on con-uplink's socket: by default where the service
// looks for it, in the directory S70console makes for con-uplink's account.
func TestUplinkSocketPathIsTheServices(t *testing.T) {
	if defaultUplinkSocket != web.DefaultUplinkSocket {
		t.Errorf("con-uplink listens on %s, the web UI asks %s", defaultUplinkSocket, web.DefaultUplinkSocket)
	}
	if filepath.Dir(defaultUplinkSocket) != "/run/con-ng/uplink" {
		t.Errorf("the uplink socket is in %s, not con-uplink's /run/con-ng/uplink", filepath.Dir(defaultUplinkSocket))
	}
}

// The console service's web UI does not link package link or uplink: what it copies of
// them must stay what they say. The database's bounds, the refusal it shows as
// unreachable, and the uplink socket's request and answer, field for field.
func TestWebUICopiesPinned(t *testing.T) {
	if web.MaxUnitDB != link.MaxUnitDB || web.MaxDBFile != link.MaxDBLine {
		t.Errorf("web reads databases of %d bytes in files of %d; link: %d, %d", web.MaxUnitDB, web.MaxDBFile, link.MaxUnitDB, link.MaxDBLine)
	}
	if web.Unreachable != uplink.Unreachable {
		t.Errorf("web %q, uplink %q", web.Unreachable, uplink.Unreachable)
	}
	same := func(a, b reflect.Type) {
		if a.NumField() != b.NumField() {
			t.Errorf("%v has %d fields, %v %d", a, a.NumField(), b, b.NumField())
			return
		}
		for i := range a.NumField() {
			fa, fb := a.Field(i), b.Field(i)
			if fa.Name != fb.Name || fa.Type != fb.Type || fa.Tag != fb.Tag {
				t.Errorf("%v.%s %v `%s`, %v.%s %v `%s`", a, fa.Name, fa.Type, fa.Tag, b, fb.Name, fb.Type, fb.Tag)
			}
		}
	}
	same(reflect.TypeFor[web.UplinkRequest](), reflect.TypeFor[uplink.UplinkRequest]())
	same(reflect.TypeFor[web.UplinkReply](), reflect.TypeFor[uplink.UplinkReply]())
}

// con-uplink stays small: none of the console service's port code (hub, port, attach,
// audit) is linked in.
func TestNoPortCode(t *testing.T) {
	out, err := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "list", "-deps", ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	for _, p := range strings.Fields(string(out)) {
		switch p {
		case "con-ng/console/internal/hub", "con-ng/console/internal/port", "con-ng/console/internal/attach",
			"con-ng/console/internal/audit", "con-ng/console/internal/web":
			t.Errorf("con-uplink links %s", p)
		}
	}
}

// The program runs without Go's FIPS mode (the module's go.mod asks for it): ML-DSA is
// then the current module's, and every algorithm is fixed by the link's own settings.
func TestFIPSOff(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "con-uplink")
	cmd := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	info, err := buildinfo.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range info.Settings {
		if s.Key == "DefaultGODEBUG" {
			for _, kv := range strings.Split(s.Value, ",") {
				if kv == "fips140=off" {
					return
				}
			}
			t.Fatalf("DefaultGODEBUG %q has no fips140=off", s.Value)
		}
	}
	t.Fatal("no DefaultGODEBUG in the build information")
}

func write(t *testing.T, root, path, data string) {
	t.Helper()
	p := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fakeRoot(t *testing.T) string {
	root := t.TempDir()
	write(t, root, "sys/firmware/x15/model", "53\n")
	write(t, root, "sys/firmware/x15/nports", "16\n")
	write(t, root, "sys/firmware/x15/hardware_revision", "2\n")
	write(t, root, "etc/con-ng-root", "abacabc0123456789\n")
	write(t, root, "proc/cmdline", "console=ttyS0 x15.bank=1 root=/dev/ram0\n")
	write(t, root, "proc/sys/kernel/random/boot_id", "6f1c0e2a-0000-4000-8000-000000000001\n")
	write(t, root, "proc/sys/kernel/hostname", "slc16\n")
	write(t, root, "run/slc-fpga.status", "fpga: loaded board_id=1 fpga_rev=15 load_ms=5300 ports=online\n")
	write(t, root, "proc/uptime", "12345.67 20000.00\n")
	write(t, root, "proc/meminfo", "MemTotal:         126000 kB\nMemFree:           50000 kB\nMemAvailable:      87000 kB\n")
	write(t, root, "sys/class/hwmon/hwmon0/name", "phy\n")
	write(t, root, "sys/class/hwmon/hwmon0/temp1_input", "70000\n")
	write(t, root, "sys/class/hwmon/hwmon1/name", "ad7414\n")
	write(t, root, "sys/class/hwmon/hwmon1/temp1_input", "41500\n")
	write(t, root, "proc/mounts", "/dev/root / ext2 ro 0 0\n/dev/sda2 /var/lib/con-ng ext2 rw,noatime 0 0\n")
	return root
}

func TestUnitInfo(t *testing.T) {
	got := unitInfo(fakeRoot(t))
	want := link.Unit{Model: "SLC16", ModelID: 53, Ports: 16, HardwareRevision: 2, FPGA: "rev15",
		Version: "abacabc0123456789", Bank: 1, BootID: "6f1c0e2a-0000-4000-8000-000000000001", Name: "slc16"}
	if got != want {
		t.Fatalf("unit\n got %+v\nwant %+v", got, want)
	}
	// nothing there: zero values (and bank 2, the default when the command line says nothing)
	if got := unitInfo(t.TempDir()); got != (link.Unit{Bank: 2}) {
		t.Fatalf("empty system: %+v", got)
	}
}

func TestHealthInfo(t *testing.T) {
	got := healthInfo(fakeRoot(t))
	if got.Uptime != 12345 || got.MemAvailableKB != 87000 || got.TempC == nil || *got.TempC != 41.5 ||
		got.Card != "mounted" || got.LogCard != "absent" || got.Bank != 1 || got.Links != nil {
		t.Fatalf("health %+v", got)
	}
	empty := healthInfo(t.TempDir())
	if empty.Uptime != 0 || empty.MemAvailableKB != 0 || empty.TempC != nil || empty.Card != "absent" || empty.LogCard != "absent" || empty.Bank != 2 {
		t.Fatalf("empty system: %+v", empty)
	}
}

// mothership starts an in-process link server on 127.0.0.1 with a device called name, and
// gives its address, the device's join code and the CA's fingerprint.
func mothership(t *testing.T, name string) (addr, code, fp string) {
	t.Helper()
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	c, err := ca.Create(t.TempDir(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update("test", func(tx *store.Tx) error {
		root := store.NewID()
		if err := tx.Put(store.Branch{ID: root, Name: "Root"}); err != nil {
			return err
		}
		return tx.Put(store.Meta{Generation: 1, UnitDBVersion: 1, RootID: root})
	})
	if err != nil {
		t.Fatal(err)
	}
	reg := registry.New(db, c)
	if code, err = reg.AddDevice("admin", name, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	cert, err := c.ServerCert("ms-id-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &linkserver.Server{Reg: reg, DB: db, CA: c, Cert: cert, Logf: func(string, ...any) {}}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-served })
	return ln.Addr().String(), code, ca.Fingerprint(c.Cert())
}

// The "over the Internet" setting (design 12.1.7): given at join with --internet, then
// changed with internet on|off; refused when the unit has not joined.
func TestJoinWithInternet(t *testing.T) {
	state := t.TempDir()
	status := filepath.Join(t.TempDir(), "uplink.json")
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := command(state, status, defaultSocket, "", "", args, strings.NewReader(""), &out)
		return out.String(), err
	}
	internet := func() bool {
		t.Helper()
		st, err := uplink.LocalStatus(state)
		if err != nil || !st.Configured {
			t.Fatalf("status %+v (%v)", st, err)
		}
		return st.Internet
	}

	if _, err := run("internet", "on"); err == nil || !strings.Contains(err.Error(), "not joined") {
		t.Fatalf("internet on when not joined: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(state, "mothership.json")); !os.IsNotExist(err) {
		t.Fatalf("internet on when not joined wrote the enrolment (%v)", err)
	}

	addr, code, fp := mothership(t, "unit-1")
	out, err := run("join", addr, "unit-1", code, fp, "--internet")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "over the Internet") {
		t.Errorf("join says %q", out)
	}
	if !internet() {
		t.Fatal("join --internet: the setting is off")
	}
	if out, err := run("internet", "off"); err != nil || !strings.Contains(out, "off") {
		t.Fatalf("internet off: %q %v", out, err)
	}
	if internet() {
		t.Fatal("internet off: the setting is on")
	}
	if _, err := run("internet", "on"); err != nil || !internet() {
		t.Fatalf("internet on: %v", err)
	}
	for _, bad := range [][]string{{"internet"}, {"internet", "yes"}, {"internet", "on", "off"},
		{"join", addr, "unit-1", code, fp, "--other"}} {
		if _, err := run(bad...); err == nil || !strings.Contains(err.Error(), "usage") {
			t.Errorf("%q: %v, want the usage", bad, err)
		}
	}
	// the status command shows it
	if out, err := run("status", "--json"); err != nil || !strings.Contains(out, `"internet": true`) {
		t.Fatalf("status: %q %v", out, err)
	}
}

// join ADDRESS NAME - FINGERPRINT takes the code from standard input, so that it is on no
// command line (every account on the unit can read those); with nothing there it refuses
// and writes nothing.
func TestJoinCodeFromStdin(t *testing.T) {
	addr, code, fp := mothership(t, "unit-1")
	status := filepath.Join(t.TempDir(), "uplink.json")

	empty := t.TempDir()
	var out bytes.Buffer
	err := command(empty, status, defaultSocket, "", "", []string{"join", addr, "unit-1", "-", fp}, strings.NewReader("\n"), &out)
	if err == nil || !strings.Contains(err.Error(), "standard input") {
		t.Fatalf("join with an empty standard input: %v", err)
	}
	if left, _ := os.ReadDir(empty); len(left) != 0 {
		t.Fatalf("join with an empty standard input wrote %v", left)
	}

	state := t.TempDir()
	out.Reset()
	if err := command(state, status, defaultSocket, "", "", []string{"join", addr, "unit-1", "-", fp, "--internet"}, strings.NewReader(code+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "joined the mothership at "+addr+" as unit-1") {
		t.Errorf("join says %q", out.String())
	}
	st, err := uplink.LocalStatus(state)
	if err != nil || !st.Configured || st.Name != "unit-1" || !st.Internet {
		t.Fatalf("after a join with the code from standard input: %+v (%v)", st, err)
	}
}

// The code is the first line: a line ending in Enter is taken at once, without waiting for
// the end of the input (a terminal gives none until Ctrl-D).
func TestCodeFromLine(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if _, err := w.Write([]byte("  Zq7c-code \r\n")); err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go func() {
		var prompt bytes.Buffer
		c, err := codeFrom(r, &prompt)
		if err != nil {
			c = "error: " + err.Error()
		}
		if prompt.Len() != 0 {
			c += " (prompted " + prompt.String() + ")"
		}
		got <- c
	}()
	select {
	case c := <-got:
		if c != "Zq7c-code" {
			t.Errorf("the code from a pipe: %q", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a line ending in a newline was not taken without the end of the input")
	}
	// the last line without a newline is taken too
	if c, err := codeFrom(strings.NewReader("Zq7c-code"), io.Discard); err != nil || c != "Zq7c-code" {
		t.Errorf("a line without its newline: %q %v", c, err)
	}
}

// openPTY opens a pseudo-terminal: its master and its slave side.
func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skip("no pseudo-terminals here:", err)
	}
	t.Cleanup(func() { m.Close() })
	if err := unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return m, s
}

func echoOn(t *testing.T, f *os.File) bool {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	return tio.Lflag&unix.ECHO != 0
}

// On a terminal the code is asked for, read when Enter is pressed, and not echoed; echo
// is on again afterwards.
func TestCodeFromTerminal(t *testing.T) {
	m, s := openPTY(t)
	if !echoOn(t, s) {
		t.Fatal("a new terminal without echo")
	}
	// what the terminal sends back (its echo), until the slave side is closed
	echoed := make(chan string, 1)
	go func() {
		var back []byte
		b := make([]byte, 256)
		for {
			n, err := m.Read(b)
			back = append(back, b[:n]...)
			if err != nil {
				echoed <- string(back)
				return
			}
		}
	}()
	var prompt bytes.Buffer
	got := make(chan string, 1)
	go func() {
		c, err := codeFrom(s, &prompt)
		if err != nil {
			c = "error: " + err.Error()
		}
		got <- c
	}()
	deadline := time.Now().Add(5 * time.Second)
	for echoOn(t, s) {
		if time.Now().After(deadline) {
			t.Fatal("echo was not turned off for the code")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := m.Write([]byte("Zq7c-code\r")); err != nil { // Enter, as a terminal sends it
		t.Fatal(err)
	}
	select {
	case c := <-got:
		if c != "Zq7c-code" {
			t.Errorf("the code from a terminal: %q", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Enter on a terminal did not end the code")
	}
	if !echoOn(t, s) {
		t.Error("echo was left off")
	}
	if p := prompt.String(); !strings.HasPrefix(p, "join code: ") || !strings.HasSuffix(p, "\n") {
		t.Errorf("the prompt: %q", p)
	}
	// nothing of the code came back on the terminal
	time.Sleep(200 * time.Millisecond)
	s.Close() // the master's reader ends
	if back := <-echoed; strings.Contains(back, "Zq7c") {
		t.Errorf("the code was echoed: %q", back)
	}
}

// status is for people, and says of each link whether it is up, since when and why not.
func TestStatusText(t *testing.T) {
	if got := statusText(uplink.Status{}); got != "not joined to a mothership\n" {
		t.Errorf("not joined: %q", got)
	}
	at := time.Date(2026, 12, 28, 1, 2, 3, 0, time.UTC)
	st := uplink.Status{Configured: true, Name: "unit-1", MothershipID: "ms-1", CertExpires: at.AddDate(1, 0, 0)}
	if got := statusText(st); !strings.HasPrefix(got, "joined as unit-1\nlink: not running") {
		t.Errorf("no link yet: %q", got)
	}
	st.Internet = true
	st.Links = []link.LinkState{{Mothership: "ms.example", Address: "192.0.2.1:7022", Connected: true, Since: at}, {Mothership: "192.0.2.2:7022", Address: "192.0.2.2:7022", Since: at, Error: "no\x1broute"}}
	want := `joined as unit-1, over the Internet
link to ms.example (192.0.2.1:7022): up since 2026-12-28 01:02:03 UTC
link to 192.0.2.2:7022: down since 2026-12-28 01:02:03 UTC: no route
mothership's ID: ms-1
this unit's certificate ends: 2027-12-28 01:02:03 UTC
`
	if got := statusText(st); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// address HOST[:PORT]: the address as written, the ID and the rest kept; the status shows
// both; refused for a bad address or the wrong number of words.
func TestAddressCommand(t *testing.T) {
	state := t.TempDir()
	status := filepath.Join(t.TempDir(), "uplink.json")
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := command(state, status, defaultSocket, "", "", args, strings.NewReader(""), &out)
		return out.String(), err
	}
	if _, err := run("address", "host"); err == nil || !strings.Contains(err.Error(), "not joined") {
		t.Fatalf("address when not joined: %v", err)
	}
	addr, code, fp := mothership(t, "unit-1")
	if _, err := run("join", addr, "unit-1", code, fp); err != nil {
		t.Fatal(err)
	}
	out, err := run("address", "fd00::1")
	if err != nil || out != "mothership's address: [fd00::1]:7022 (the link is made again within 10 s)\n" {
		t.Fatalf("address: %q %v", out, err)
	}
	out, err = run("status", "--json")
	if err != nil || !strings.Contains(out, `"mothership_id": "ms-id-1"`) {
		t.Fatalf("status: %q %v", out, err)
	}
	if _, err := run("address", "host:x"); err == nil {
		t.Fatal("a bad address accepted")
	}
	for _, bad := range [][]string{{"address"}, {"address", "a", "b"}} {
		if _, err := run(bad...); err == nil || !strings.Contains(err.Error(), "usage") {
			t.Errorf("%q: %v, want the usage", bad, err)
		}
	}
}

// The helpers for the users that mothership gives need no -state, and nothing else is one.
func TestPushedHelpers(t *testing.T) {
	var out bytes.Buffer
	if done, err := helper([]string{"pushed-new"}, strings.NewReader(""), &out); !done || err != nil || out.Len() != 64+1568 {
		t.Errorf("pushed-new: %v, %v, %d bytes", done, err, out.Len())
	}
	if done, err := helper([]string{"pushed-open"}, strings.NewReader("\x00"), &out); !done || err == nil {
		t.Errorf("pushed-open without a question: %v, %v", done, err)
	}
	for _, args := range [][]string{nil, {"status"}, {"pushed-new", "x"}} {
		if done, _ := helper(args, nil, nil); done {
			t.Errorf("%q is taken for a helper", args)
		}
	}
}
