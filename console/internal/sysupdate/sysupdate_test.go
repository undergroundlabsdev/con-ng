// SPDX-License-Identifier: GPL-2.0-only

package sysupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A stand-in for con-update: it keeps what it is given, checks the sum as the real one
// does, sets the boot record, and fails when told to.
const fakeUpdate = `#!/bin/sh
echo "$*" >> "$D/calls"
if [ "$1" = startable ]; then
    [ ! -f "$D/slow" ] || sleep 1
    [ ! -f "$D/empty" ] || { echo "con-update: bank $2 has no system"; exit 1; }
    exit 0
fi
if [ "$1" = boot ]; then
    [ ! -f "$D/empty" ] || { echo "con-update: REFUSED: bank $2 has no system"; exit 1; }
    [ ! -f "$D/apart" ] || [ "$3" = one-socket ] || { echo "con-update: REFUSED: it runs eth0 alone. To choose it all the same: con-update boot $2 one-socket"; echo "con-update: nothing was written"; exit 3; }
    echo "$2" > "$D/root/sys/bus/i2c/devices/0-0057/bank"
    echo "con-update: the next start runs bank $2: its kernel is on /dev/sda."
    exit 0
fi
[ -f "$D/refuse" ] && { echo "con-update: REFUSED: no"; echo "con-update: nothing was written"; exit 1; }
cat > "$D/got-$1"
[ "$(sha256sum < "$D/got-$1" | cut -d' ' -f1)" = "$2" ] || { echo "con-update: WRITE FAILED: another SHA-256"; exit 1; }
echo "con-update: written and verified: $1"
`

// A stand-in for con-power: "check" and "restart -y", each refused when told to.
const fakePower = `#!/bin/sh
echo "power $* $CON_NG_POWER_FROM" >> "$D/calls"
[ -f "$D/no-$1" ] && { echo "con-power: not now: the settings are being restored" >&2; exit 1; }
[ -f "$D/dead-$1" ] && exit 3
[ "$1" = check ] && { echo "The unit can be restarted or shut down now."; exit 0; }
echo "the unit restarts now."
echo reboot >> "$D/calls"
sleep 3 > /dev/null 2>&1 &
`

type unit struct {
	*Client
	h      *Helper
	d      string
	logged []string
	served chan error
}

// newUnit is a unit running from bank 1 or 2, console-sync's part played by serve.
func newUnit(t *testing.T, bank string) *unit {
	t.Helper()
	d := t.TempDir()
	put := func(name, text string, mode os.FileMode) {
		p := filepath.Join(d, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	put("con-update", strings.ReplaceAll(fakeUpdate, "$D", d), 0o755)
	put("con-power", strings.ReplaceAll(fakePower, "$D", d), 0o755)
	put("root/dev/con-ng-root-mode", "card\n", 0o644)
	put("root/proc/uptime", "5000.12 1.0\n", 0o644)
	put("run/boot-confirmed", "", 0o644)
	put("root/proc/cmdline", "console=ttyS0 x15.bank="+bank+" quiet\n", 0o644)
	put("root/sys/bus/i2c/devices/0-0057/bank", bank+"\n", 0o644)
	put("root/etc/con-ng-root", "con-ng 1.2.3\nmore\n", 0o644)
	for _, p := range []string{"1", "3", "5", "6"} {
		put("root/sys/class/block/sda"+p+"/size", "1024\n", 0o644) // 512 KiB
	}
	put("run/console/x", "", 0o644)
	u := &unit{d: d, served: make(chan error, 10)}
	u.Client = &Client{Root: filepath.Join(d, "root"), Run: filepath.Join(d, "run"), wait: 5 * time.Second}
	u.h = &Helper{Root: u.Root, Run: u.Run, Update: filepath.Join(d, "con-update"), Power: filepath.Join(d, "con-power"),
		UID: os.Getuid(), Log: func(s string) { u.logged = append(u.logged, s) }, wait: 5 * time.Second, idle: 5 * time.Second, pause: 5 * time.Second}
	return u
}

// serve starts the helper once the request is there, as console-sync does.
func (u *unit) serve() {
	go func() {
		req := filepath.Join(u.Run, RequestFile)
		for {
			if os.Remove(req) == nil {
				u.served <- u.h.Serve()
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
}

func (u *unit) calls() string {
	b, _ := os.ReadFile(filepath.Join(u.d, "calls"))
	return string(b)
}

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func TestUpdate(t *testing.T) {
	for _, c := range []struct{ running, target, kernel, rootfs string }{{"2", "1", "kernel1", "rootfs1"}, {"1", "2", "kernel", "rootfs"}} {
		u := newUnit(t, c.running)
		ctx := context.Background()
		k, r := bytes.Repeat([]byte("kernel"), 1000), bytes.Repeat([]byte("system!"), 70000)
		if st := u.State(); st.Ready || st.Version != "con-ng 1.2.3" || st.Next != st.Running || st.Target != 3-st.Running {
			t.Errorf("at first: %+v", st)
		}
		u.serve()
		if _, err := u.Restart(ctx, false); err == nil || !strings.Contains(err.Error(), "first") {
			t.Errorf("a restart with nothing written: %v", err)
		}
		<-u.served
		u.serve()
		var last int64
		rep, err := u.Write(ctx, Kernel, sum(k), sum(r), int64(len(k)), bytes.NewReader(k), func(n int64) { last = n })
		if err != nil || rep.Text != "written and verified: "+c.kernel || last != int64(len(k)) {
			t.Fatalf("the kernel: %+v, %v, %d", rep, err, last)
		}
		<-u.served
		if u.State().Ready {
			t.Error("ready with the kernel alone")
		}
		u.serve()
		if _, err := u.Write(ctx, Rootfs, sum(r), sum(k), int64(len(r)), bytes.NewReader(r), nil); err != nil {
			t.Fatal(err)
		}
		<-u.served
		if got, _ := os.ReadFile(filepath.Join(u.d, "got-"+c.rootfs)); !bytes.Equal(got, r) {
			t.Errorf("the system arrived as %d bytes, want %d", len(got), len(r))
		}
		if st := u.State(); !st.Ready || st.Rootfs.SHA256 != sum(r) || st.Rootfs.Size != int64(len(r)) {
			t.Errorf("both written: %+v", st)
		}
		u.serve()
		if _, err := u.Restart(ctx, false); err != nil {
			t.Fatal(err)
		}
		if err := <-u.served; err != nil {
			t.Error(err)
		}
		if want := c.kernel + " " + sum(k) + "\n" + c.rootfs + " " + sum(r) + "\npower check \nboot " + c.target + "\npower restart -y update\nreboot\n"; u.calls() != want {
			t.Errorf("con-update was run as %q, want %q", u.calls(), want)
		}
	}
}

// Whatever goes wrong with a write, its image does not count, and an earlier one of that
// kind no longer does.
func TestWriteFails(t *testing.T) {
	u := newUnit(t, "2")
	ctx := context.Background()
	img := bytes.Repeat([]byte("x"), 300000)
	good := func() {
		t.Helper()
		u.serve()
		if _, err := u.Write(ctx, Kernel, sum(img), sum(nil), int64(len(img)), bytes.NewReader(img), nil); err != nil {
			t.Fatal(err)
		}
		<-u.served
	}
	bad := func(what, want string, size int, image io.Reader) {
		t.Helper()
		u.serve()
		if _, err := u.Write(ctx, Kernel, sum(img), sum(nil), int64(size), image, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", what, err, want)
		}
		<-u.served
		if u.State().Kernel != nil {
			t.Errorf("%s: the kernel still counts", what)
		}
	}
	good()
	other := bytes.Repeat([]byte("y"), len(img))
	bad("another image", "WRITE FAILED: another SHA-256", len(other), bytes.NewReader(other))
	good()
	bad("cut off", "the image ended after 1000 of 300000 bytes", len(img), io.MultiReader(bytes.NewReader(img[:1000]), errReader{}))
	good()
	os.WriteFile(filepath.Join(u.d, "refuse"), nil, 0o644)
	bad("refused early", "REFUSED: no; nothing was written", len(img), bytes.NewReader(img))
	os.Remove(filepath.Join(u.d, "refuse"))
	bad("too big", "has room for 524288", 524289, bytes.NewReader(make([]byte, 524289)))
}

// Only a kernel and a system of one update are ready together (each is written with the
// other's SHA-256): whatever is left of another update no longer counts once a write starts.
func TestReadyIsOneUpdate(t *testing.T) {
	u := newUnit(t, "2")
	ctx := context.Background()
	write := func(kind, image, with string) error {
		u.serve()
		_, err := u.Write(ctx, kind, sum([]byte(image)), sum([]byte(with)), int64(len(image)), strings.NewReader(image), nil)
		<-u.served
		return err
	}
	must := func(kind, image, with string, ready bool) {
		t.Helper()
		if err := write(kind, image, with); err != nil {
			t.Fatal(err)
		}
		if got := u.State().Ready; got != ready {
			t.Errorf("after the %s %s: ready is %v", kind, image, got)
		}
	}
	must(Kernel, "kernel A", "system A", false)
	must(Rootfs, "system A", "kernel A", true)
	must(Kernel, "kernel B", "system B", false) // the system on the bank is still A
	if st := u.State(); st.Rootfs != nil {
		t.Errorf("system A still counts: %+v", st.Rootfs)
	}
	u.serve()
	if _, err := u.Restart(ctx, false); err == nil {
		t.Error("restarted into kernel B with system A")
	}
	<-u.served
	must(Rootfs, "system B", "kernel B", true)
	must(Rootfs, "system B", "kernel B", true) // one of them again
	must(Rootfs, "system C", "kernel C", false)
	must(Kernel, "kernel B", "system B", false)
	// A write that fails takes the other update's marks as well.
	must(Rootfs, "system B", "kernel B", true)
	os.WriteFile(filepath.Join(u.d, "refuse"), nil, 0o644)
	if err := write(Kernel, "kernel D", "system D"); err == nil {
		t.Error("the refusal is lost")
	}
	if st := u.State(); st.Ready || st.Kernel != nil || st.Rootfs != nil {
		t.Errorf("after a failed write of another update: %+v", st)
	}
}

// With the boot loader's record unreadable the next start may be the target's: no write.
func TestNextStartUnknown(t *testing.T) {
	u := newUnit(t, "2")
	os.WriteFile(filepath.Join(u.Root, "sys/bus/i2c/devices/0-0057/bank"), []byte("?\n"), 0o644)
	u.serve()
	if _, err := u.Write(context.Background(), Kernel, sum([]byte("k")), sum(nil), 1, strings.NewReader("k"), nil); err == nil || !strings.Contains(err.Error(), "cannot be read") {
		t.Errorf("%v", err)
	}
	<-u.served
	if u.calls() != "" {
		t.Errorf("con-update was run: %q", u.calls())
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("the browser went away") }

// The helper takes nothing it does not know, and never starts con-update for it.
func TestHelperRefuses(t *testing.T) {
	u := newUnit(t, "2")
	for _, req := range []Request{{Op: "format"}, {Op: "write", Kind: "kernel1", SHA256: sum(nil), With: sum(nil), Size: 1}, {Op: "write", Kind: Kernel, SHA256: "x; reboot", With: sum(nil), Size: 1},
		{Op: "write", Kind: Kernel, SHA256: strings.ToUpper(sum(nil)), With: sum(nil), Size: 1}, {Op: "write", Kind: Rootfs, SHA256: sum(nil), With: sum(nil)},
		{Op: "write", Kind: Kernel, SHA256: sum(nil), Size: 1}, {Op: "write", Kind: Kernel, SHA256: sum(nil), With: "x", Size: 1}} {
		u.serve()
		if _, err := u.ask(context.Background(), req, nil, nil); err == nil {
			t.Errorf("%+v: taken", req)
		}
		<-u.served
	}
	if u.calls() != "" {
		t.Errorf("con-update was run: %q", u.calls())
	}
	u.h.UID = os.Getuid() + 1
	if os.Getuid() != 0 {
		u.serve()
		u.Client.wait = 500 * time.Millisecond
		if _, err := u.Restart(context.Background(), false); err == nil {
			t.Error("another account was served")
		}
		if err := <-u.served; err == nil {
			t.Error("the helper says nothing of it")
		}
	}
}

// A bank that the next start was set to is not written while it is.
func TestNextStartSetBack(t *testing.T) {
	u := newUnit(t, "2")
	os.WriteFile(filepath.Join(u.Root, "sys/bus/i2c/devices/0-0057/bank"), []byte("1\n"), 0o644)
	u.serve()
	if _, err := u.Write(context.Background(), Kernel, sum([]byte("k")), sum(nil), 1, strings.NewReader("k"), nil); err != nil {
		t.Fatal(err)
	}
	<-u.served
	if u.calls() != "boot 2\nkernel1 "+sum([]byte("k"))+"\n" {
		t.Errorf("%q", u.calls())
	}
}

func TestOneAtATimeAndNoHelper(t *testing.T) {
	u := newUnit(t, "2")
	u.busy.Lock()
	if _, err := u.Restart(context.Background(), false); err != ErrBusy {
		t.Errorf("a second one: %v", err)
	}
	u.busy.Unlock()
	u.Client.wait = 300 * time.Millisecond
	if _, err := u.Restart(context.Background(), false); err == nil || !strings.Contains(err.Error(), "did not start") {
		t.Errorf("no helper: %v", err)
	}
	if _, err := os.Stat(filepath.Join(u.Run, RequestFile)); err == nil {
		t.Error("the request is left behind")
	}
}

// The state's JSON, which the page (and a copy of this in C) reads.
func TestStateJSON(t *testing.T) {
	b, _ := json.Marshal(newUnit(t, "1").State())
	if string(b) != `{"running":1,"target":2,"next":1,"version":"con-ng 1.2.3","kernel":null,"rootfs":null,"ready":false,"refuse":""}` {
		t.Errorf("%s", b)
	}
}

// written puts both images of one update on the other bank.
func (u *unit) written(t *testing.T) {
	t.Helper()
	k, r := []byte("kernel"), []byte("system")
	for _, w := range []struct {
		kind        string
		image, with []byte
	}{{Kernel, k, r}, {Rootfs, r, k}} {
		u.serve()
		if _, err := u.Write(context.Background(), w.kind, sum(w.image), sum(w.with), int64(len(w.image)), bytes.NewReader(w.image), nil); err != nil {
			t.Fatal(err)
		}
		<-u.served
	}
	os.Remove(filepath.Join(u.d, "calls"))
}

// The restart is con-power's: whatever it refuses, and whenever, the next start is the running
// bank's, and the asker is told why.
func TestRestartRefused(t *testing.T) {
	for _, c := range []struct{ file, want, calls string }{
		{"no-check", "not now: the settings are being restored", "power check \n"},
		{"dead-check", "exit status 3", "power check \n"},
		{"no-restart", "not now: the settings are being restored", "power check \nboot 1\npower restart -y update\nboot 2\n"},
		{"dead-restart", "exit status 3", "power check \nboot 1\npower restart -y update\nboot 2\n"},
	} {
		u := newUnit(t, "2")
		u.written(t)
		os.WriteFile(filepath.Join(u.d, c.file), nil, 0o644)
		u.serve()
		if _, err := u.Restart(context.Background(), false); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.file, err)
		}
		if err := <-u.served; err != nil {
			t.Errorf("%s: the helper: %v", c.file, err)
		}
		if u.calls() != c.calls {
			t.Errorf("%s: run: %q, want %q", c.file, u.calls(), c.calls)
		}
		if st := u.State(); st.Next != 2 || !st.Ready {
			t.Errorf("%s: %+v", c.file, st)
		}
	}
	u := newUnit(t, "2")
	u.written(t)
	os.Remove(filepath.Join(u.d, "con-power"))
	u.serve()
	if _, err := u.Restart(context.Background(), false); err == nil || u.calls() != "" {
		t.Errorf("without con-power: %v, %q", err, u.calls())
	}
	<-u.served
}

// Joined network sockets, and another bank whose system does not know that: a second yes.
func TestRestartOneSocket(t *testing.T) {
	u := newUnit(t, "2")
	u.written(t)
	os.WriteFile(filepath.Join(u.d, "apart"), nil, 0o644)
	u.serve()
	rep, err := u.Restart(context.Background(), false)
	if err == nil || err.Error() != "it runs eth0 alone." || !rep.OneSocket {
		t.Errorf("without the second yes: %+v %v", rep, err)
	}
	<-u.served
	if st := u.State(); st.Next != 2 || !st.Ready {
		t.Errorf("without the second yes: %+v", st)
	}
	u.serve()
	if rep, err := u.Restart(context.Background(), true); err != nil || rep.OneSocket {
		t.Errorf("with it: %+v %v", rep, err)
	}
	<-u.served
	if want := "power check \nboot 1\npower check \nboot 1 one-socket\npower restart -y update\nreboot\n"; u.calls() != want {
		t.Errorf("run: %q, want %q", u.calls(), want)
	}
}

// The other bank is written only from a system that is known to work, or with an
// administrator's word, which has its time.
func TestWriteNeedsAWayBack(t *testing.T) {
	for _, c := range []struct {
		name, mode, word string
		confirmed        bool
		want             string
	}{
		{"good", "card", "", true, ""},
		{"not confirmed", "card", "", false, "not confirmed"},
		{"the rescue copy", "ram:unreadable", "", true, "rescue copy in RAM (ram:unreadable)"},
		{"the rescue copy: the plain way", "ram:unreadable", "", true, "First write bank 2's own system, of the same release as its kernel (con-update rootfs, "},
		{"the rescue copy, asked for", "ram:requested", "", true, "rescue copy in RAM, as asked for, not from bank 2's system. Restart: bank 2's own system runs again; write the other bank from there"},
		{"no word of how it runs", "", "", true, "rescue copy"},
		{"allowed", "ram:unreadable", "8000", false, ""},
		{"allowed, over", "card", "5000", false, "not confirmed"},
		{"allowed, too long", "card", "8601", false, "not confirmed"},
		{"allowed, no number", "card", "x", false, "not confirmed"},
	} {
		u := newUnit(t, "2")
		os.WriteFile(filepath.Join(u.Root, "dev/con-ng-root-mode"), []byte(c.mode+"\n"), 0o644)
		if !c.confirmed {
			os.Remove(filepath.Join(u.Run, "boot-confirmed"))
		}
		if c.word != "" {
			os.WriteFile(filepath.Join(u.Run, "no-way-back"), []byte(c.word+"\n"), 0o644)
		}
		if got := u.State().Refuse; (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: the state: %q", c.name, got)
		}
		u.serve()
		_, err := u.Write(context.Background(), Kernel, sum([]byte("k")), sum(nil), 1, strings.NewReader("k"), nil)
		<-u.served
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want) || u.calls() != "") {
			t.Errorf("%s: %v, run: %q", c.name, err, u.calls())
		}
	}
}

// A mothership's restart: the helper looks at everything, then waits for the service to have
// written down what comes. Without its word, and without the right images, nothing is done.
func TestRestartForAJob(t *testing.T) {
	k, r := sum([]byte("kernel")), sum([]byte("system"))
	no := errors.New("no")
	for _, c := range []struct {
		name, kernel, file string
		commit             error
		dead, unsound      bool
		want, calls        string
	}{
		{name: "good", kernel: k, calls: "power check \nboot 1\npower restart -y update\nreboot\n"},
		{name: "another image", kernel: r, want: "does not hold this update's", calls: ""},
		{name: "not written down", kernel: k, commit: no, want: "no", calls: "power check \n"},
		{name: "check refuses", kernel: k, file: "no-check", want: "settings are being restored", calls: "power check \n"},
		{name: "restart refuses", kernel: k, file: "no-restart", want: "settings are being restored", calls: "power check \nboot 1\npower restart -y update\nboot 2\n"},
		{name: "a bond the other system does not know", kernel: k, file: "apart", want: "it runs eth0 alone.", calls: "power check \nboot 1\n"}, // the second yes is a person's at the unit
		{name: "not confirmed", kernel: k, unsound: true, want: NotSound, calls: ""},
	} {
		u := newUnit(t, "2")
		u.written(t)
		if c.file != "" {
			os.WriteFile(filepath.Join(u.d, c.file), nil, 0o644)
		}
		if c.unsound { // an administrator's word does not count for a mothership
			os.Remove(filepath.Join(u.Run, "boot-confirmed"))
			os.WriteFile(filepath.Join(u.Run, "no-way-back"), []byte("8000\n"), 0o644)
		}
		u.serve()
		_, err := u.RestartJob(context.Background(), c.kernel, r, func(bank int) error {
			if bank != 1 || strings.Contains(u.calls(), "boot") {
				t.Errorf("%s: bank %d, run: %q", c.name, bank, u.calls())
			}
			return c.commit
		})
		<-u.served
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", c.name, err)
		}
		if u.calls() != c.calls {
			t.Errorf("%s: run: %q", c.name, u.calls())
		}
	}
	// No "go" at all, in time.
	u := newUnit(t, "2")
	u.written(t)
	u.h.pause = 100 * time.Millisecond
	u.serve()
	_, err := u.RestartJob(context.Background(), k, r, func(int) error { time.Sleep(400 * time.Millisecond); return nil })
	if <-u.served; err == nil || errors.Is(err, ErrNoWord) || strings.Contains(u.calls(), "boot") {
		t.Errorf("too late: %v, %q", err, u.calls())
	}
}

func TestJobWriteNeedsAConfirmedStart(t *testing.T) {
	u := newUnit(t, "2")
	os.Remove(filepath.Join(u.Run, "boot-confirmed"))
	os.WriteFile(filepath.Join(u.Run, "no-way-back"), []byte("8000\n"), 0o644)
	if st := u.State(); st.Refuse != "" || st.Unsound == "" {
		t.Errorf("%+v", st)
	}
	u.serve()
	_, err := u.WriteJob(context.Background(), Kernel, sum([]byte("k")), sum(nil), 1, strings.NewReader("k"), nil)
	if <-u.served; err == nil || err.Error() != NotSound || u.calls() != "" {
		t.Errorf("%v, %q", err, u.calls())
	}
}

// Back into the bank as it is: con-update is asked, and con-power; never over an update begun.
func TestBack(t *testing.T) {
	ctx := context.Background()
	u := newUnit(t, "2")
	ask := func() error { u.serve(); err := u.Startable(ctx); <-u.served; return err }
	back := func(oneSocket bool) (Reply, error) {
		u.serve()
		rep, err := u.Back(ctx, oneSocket)
		<-u.served
		return rep, err
	}
	mark := func(name string) string { p := filepath.Join(u.d, name); os.WriteFile(p, nil, 0o644); return p }
	empty := mark("empty")
	if err := ask(); err == nil || err.Error() != "bank 1 has no system" {
		t.Errorf("an empty bank: %v", err)
	}
	if _, err := back(false); err == nil || !strings.Contains(err.Error(), "has no system") || u.State().Next != 2 {
		t.Errorf("back into an empty bank: %v", err)
	}
	os.Remove(empty)
	if err := ask(); err != nil || len(u.logged) != 1 {
		t.Errorf("a good bank: %v, logged %q", err, u.logged)
	}
	no := mark("no-check")
	if _, err := back(false); err == nil || !strings.Contains(err.Error(), "being restored") {
		t.Errorf("con-power refuses: %v", err)
	}
	os.Remove(no)
	os.Remove(filepath.Join(u.d, "calls"))
	mark("apart")
	if rep, err := back(false); err == nil || !rep.OneSocket {
		t.Errorf("one socket alone: %+v %v", rep, err)
	}
	if _, err := back(true); err != nil {
		t.Error(err)
	}
	if want := "power check \nboot 1\npower check \nboot 1 one-socket\npower restart -y update\nreboot\n"; u.calls() != want {
		t.Errorf("run: %q, want %q", u.calls(), want)
	}

	u = newUnit(t, "2")
	u.written(t)
	os.Remove(filepath.Join(u.Run, writtenDir, Rootfs+".json"))
	if _, err := back(false); err == nil || !strings.Contains(err.Error(), "has been written since") || u.calls() != "" {
		t.Errorf("over half an update: %v, %q", err, u.calls())
	}
	u.serve()
	if _, err := u.ask(ctx, Request{Op: "restart", Back: true, Job: true}, nil, nil); err == nil || u.calls() != "" {
		t.Errorf("for a mothership: %v, %q", err, u.calls())
	}
	<-u.served
}

// A write that begins while a page asks waits for the answer, and is not refused.
func TestStartableIsNotBusy(t *testing.T) {
	u := newUnit(t, "2")
	os.WriteFile(filepath.Join(u.d, "slow"), nil, 0o644)
	done := make(chan error)
	u.serve()
	go func() { done <- u.Startable(context.Background()) }()
	for u.calls() == "" {
		time.Sleep(5 * time.Millisecond)
	}
	if err := u.Startable(context.Background()); !errors.Is(err, ErrBusy) {
		t.Errorf("a second question: %v", err)
	}
	go func() { <-u.served; u.serve() }()
	k := []byte("kernel")
	if _, err := u.Write(context.Background(), Kernel, sum(k), sum(k), int64(len(k)), bytes.NewReader(k), nil); err != nil {
		t.Errorf("a write meanwhile: %v", err)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
}
