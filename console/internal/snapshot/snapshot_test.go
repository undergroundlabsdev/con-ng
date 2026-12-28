// SPDX-License-Identifier: GPL-2.0-only

package snapshot

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"con-ng/console/internal/alert"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
)

func TestSnapshot(t *testing.T) {
	r := newRig(t, true)
	d := r.port(3)
	c, err := d.h.Attach("alice", "ssh")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r.k.Start()
	for i := range 300 {
		d.send(fmt.Sprintf("line %d\r\n", i))
	}
	r.alert(3, d, "%SYS-2-MALLOCFAIL")
	until(t, "begun", func() bool { id, _ := r.k.Of(3); return id != "" })
	if l := r.k.List(all); len(l) != 1 || !l[0].Running || l[0].Port != 3 || l[0].Alert != "the device sent: %SYS-2-MALLOCFAIL" || l[0].Memory {
		t.Errorf("%+v", l)
	}
	r.wait(2 * time.Second)
	d.send("traceback 1\r\ntrace")
	r.settle()
	r.wait(time.Second)
	d.send("back 2\r\n")
	r.alert(3, d, "a second one")
	id, _ := r.k.Of(3)
	has(t, r.text(3, id), "traceback 1") // while it runs
	if err := r.k.Delete(3, id); !errors.Is(err, ErrRunning) {
		t.Error(err)
	}
	r.settle()
	r.wait(57 * time.Second)
	text := r.whole(3)
	has(t, text, "con-ng snapshot 000001-", "\nport:      port 3 (sw), 9600 8N1\n",
		"alert:     2026-12-25 03:41:07 UTC  the device sent: %SYS-2-MALLOCFAIL\n", "connected: alice (ssh)\n",
		"kept:      200 lines before, up to 60 s after\n", "--- before", "\nline 100\r\n", "line 299\r\n",
		"--- the alert, and what came after it ---\n03:41:07 %SYS-2-MALLOCFAIL\r\n", "03:41:09 traceback 1\r\n03:41:09 traceback 2\r\n",
		"[end: 60 s]\n")
	has(t, text, "03:41:10 a second one\r\n")
	has(t, text, "03:41:10 [another alert: the device sent: a second one]\n")
	hasNot(t, text, "line 99\r", machine, "overwritten")
	if n := r.names(r.card.dir); len(n) != 1 || n[0] != id+".txt" {
		t.Errorf("%q", n)
	}
	if err := r.k.Delete(3, id); err != nil {
		t.Error(err)
	}
	if _, why := r.k.Of(3); why != "it has been removed" {
		t.Error(why)
	}
	until(t, "removed", func() bool { return len(r.names(r.card.dir)) == 0 })
	r.k.Seen(3)
	if id, why := r.k.Of(3); id+why != "" {
		t.Error(id, why)
	}
}

// Twenty ports alert in the same second, each with its scrollback full: all have their lines before.
func TestTwentyAtOnce(t *testing.T) {
	for _, storage := range []bool{true, false} {
		r := newRig(t, storage)
		var ds []*device
		for n := 1; n <= 20; n++ {
			d := r.port(n)
			d.send(strings.Repeat(fmt.Sprintf("port %d says\r\n", n), 5000)) // 60 KB and more
			ds = append(ds, d)
		}
		r.k.Start()
		for i, d := range ds {
			r.alert(i+1, d, "panic")
		}
		r.settle()
		r.wait(61 * time.Second)
		for n := range 20 {
			until(t, "its turn", func() bool { id, _ := r.k.Of(n + 1); r.wait(time.Second); return id != "" })
			has(t, r.whole(n+1), "kept:      200 lines before", fmt.Sprintf("\nport %d says\r\n", n+1), "after it ---\n03:41:07 panic\r\n", "[end: 60 s]\n")
		}
	}
}

// The alert's line across two pieces, and more in the piece that ends it; and one without an end.
func TestWithTheWatch(t *testing.T) {
	r := newRig(t, true)
	d := r.port(1)
	w := alert.New([]string{"panic", "rommon"}, func(string) {})
	w.Place(d.h.Pos, func(line uint64, text string) { r.k.Alert(1, line, text) })
	d.h.SetLogger(w)
	r.k.Start()
	d.send("before\r\nKernel pa")
	d.send("nic: one\r\nthe registers\r\n")
	until(t, "begun", func() bool { id, _ := r.k.Of(1); return id != "" })
	r.settle()
	r.wait(time.Minute)
	has(t, r.whole(1), "\nbefore\r\n--- the alert, and what came after it ---\n03:41:07 Kernel panic: one\r\n03:41:07 the registers\r\n[end")
	r.k.Seen(1)
	d.send("reset\r\nrommon 1 > ") // told after 2 s
	until(t, "begun", func() bool { id, _ := r.k.Of(1); return id != "" })
	r.wait(time.Minute)
	has(t, r.whole(1), "the device sent: rommon 1 >\n", "\nreset\r\n--- the alert", ":07 rommon 1 > \n[end: 60 s]\n")
}

func TestSizes(t *testing.T) {
	r := newRig(t, false)
	d := r.port(1)
	d.send(strings.Repeat("x", 40<<10)) // no line end at all
	r.k.Start()
	r.alert(1, d, "\r\npanic")
	for i := range 40 { // 160 KB
		d.send(strings.Repeat(fmt.Sprintf("dump %02d ........\r\n", i), 256))
		r.settle()
	}
	d.send("the very end\r\n")
	r.settle()
	r.wait(time.Minute)
	text := r.whole(1)
	has(t, text, "dump 00", " bytes left out]\n", "dump 39", "the very end\r\n[end: 60 s]\n")
	if len(text) > inMemory.one || len(text) < inMemory.one-20<<10 {
		t.Errorf("%d bytes", len(text))
	}
	hasNot(t, text, "overwritten")
}

// The writer comes too late: what was overwritten is counted, before the alert and after it.
func TestOverwritten(t *testing.T) {
	r := newRig(t, true)
	d := r.port(1)
	d.send("begin\r\n" + strings.Repeat("a", 1000) + "\r\n") // 1009
	r.card.set(make(chan struct{}), nil)
	r.k.Start()
	r.alert(1, d, "panic") // 7
	r.settle()
	d.send(strings.Repeat("0123456789abcd\r\n", 5<<10)) // 80 KiB
	close(r.card.hang)
	r.card.set(nil, nil)
	r.settle()
	r.wait(time.Minute)
	has(t, r.whole(1), "kept:      0 lines before", "[1,009 bytes were overwritten", "--- the alert", " bytes were overwritten", "0123456789abcd\r\n", "[end: 60 s]\n")
}

func TestEnds(t *testing.T) {
	r := newRig(t, true)
	r.k.Start()
	turned := port.Default
	for i, c := range []struct {
		why string
		do  func(d *device)
	}{
		{"the port's log was turned off, or", func(d *device) { d.h.Logged(false); d.send("secret") }},
		{"the port's log was turned off, or", func(d *device) { d.h.Logged(false); d.send("secret"); d.h.Logged(true); d.send("later") }},
		{"the port's log was turned off, or", func(d *device) { d.h.ForgetOutput(); d.in <- nil; d.open(); d.send("secret") }},
		{"the port was turned off", func(d *device) { d.h.Configure(turned, true, "") }},
	} {
		n := i + 1
		d := r.port(n)
		d.send("one\r\n")
		r.alert(n, d, "panic")
		d.send("two\r\n")
		if i > 0 { // the first: at once, with a writer that has not come yet
			r.settle()
		}
		c.do(d)
		text := r.whole(n)
		has(t, text, "one\r\n", "panic\r\n", "two\r\n", "[end: "+c.why)
		hasNot(t, text, "secret")
	}
	// A port's failure is not its end; a system's is.
	for n, system := range map[int]bool{10: false, 101: true} {
		d := newDevice(t)
		r.k.Port(n, d.h, "x", "y", system)
		r.alert(n, d, "panic")
		d.in <- nil
		time.Sleep(5 * time.Millisecond)
		d.open()
		d.send("the next session")
		r.settle()
		r.wait(time.Minute)
		if text := r.whole(n); strings.Contains(text, "next session") == system {
			t.Errorf("port %d: %s", n, text)
		}
	}
	// Turned off: what runs ends, the next alert has none.
	d := r.port(20)
	r.alert(20, d, "panic")
	c := Default
	c.On = false
	r.k.Set(c)
	has(t, r.whole(20), "[end: the snapshots were turned off]")
	r.alert(20, d, "panic")
	if _, why := r.k.Of(20); why != "the snapshots are turned off" {
		t.Error(why)
	}
}

// Nothing from where the log was off: neither the alert nor the lines before.
func TestLogOff(t *testing.T) {
	r := newRig(t, true)
	r.k.Start()
	d := r.port(1)
	d.h.Logged(false)
	d.send("secret\r\n")
	r.alert(1, d, "secret panic")
	until(t, "refused", func() bool { _, why := r.k.Of(1); return why == "the port's log is off" })
	d.send("more secret\r\n")
	d.h.Logged(true)
	r.alert(1, d, "panic")
	r.settle()
	r.wait(time.Minute)
	text := r.whole(1)
	has(t, text, "kept:      0 lines before", "panic\r\n")
	hasNot(t, text, "secret")
}

// A warning each minute; then a crash, and silence: the first two are there, and the crash.
func TestWarningsThenACrash(t *testing.T) {
	r := newRig(t, true)
	r.k.Start()
	d := r.port(1)
	for i := range 45 {
		r.alert(1, d, fmt.Sprintf("warning %d", i))
		r.settle()
		r.wait(time.Minute)
		r.settle()
		if n := len(r.k.List(all)); n > 3 {
			t.Fatalf("%d after %d", n, i)
		}
	}
	r.alert(1, d, "Kernel panic")
	d.send("the last words")
	r.settle()
	r.wait(61 * time.Second)
	has(t, r.whole(1), "Kernel panic\r\n", "the last words\n[end")
	r.settle()
	l := r.k.List(all)
	if len(l) != 3 || !strings.Contains(l[0].Alert, "panic") || !strings.HasSuffix(l[1].Alert, "warning 1") || !strings.HasSuffix(l[2].Alert, "warning 0") {
		t.Errorf("%+v", l)
	}
	if n := r.names(r.card.dir); len(n) != 3 {
		t.Errorf("%q", n)
	}
	r.wait(time.Hour) // a new hour
	r.alert(1, d, "again")
	until(t, "a fourth", func() bool { return len(r.k.List(all)) == 4 })
}

// An alert in a recording's second half has its own, with all its time.
func TestLateInARecording(t *testing.T) {
	r := newRig(t, true)
	r.k.Start()
	d := r.port(1)
	r.alert(1, d, "one")
	r.settle()
	r.wait(55 * time.Second)
	r.alert(1, d, "two")
	r.settle()
	r.wait(5 * time.Second)
	r.settle()
	r.wait(45 * time.Second)
	d.send("long after\r\n")
	r.settle()
	r.wait(10 * time.Second)
	has(t, r.whole(1), "one\r\n--- the alert", "two\r\n03:42:52 long after\r\n[end: 60 s]")
	l := r.k.List(all)
	if len(l) != 2 {
		t.Fatalf("%+v", l)
	}
	text := r.text(1, l[1].ID)
	has(t, text, "03:42:02 two\r\n", "[end: 60 s]")
	has(t, text, "[another alert: the device sent: two]")
	hasNot(t, text, "long after")
}

// Many ports: after the unit's 24 a second alert goes to the latest place, a first never.
func TestStorm(t *testing.T) {
	r := newRig(t, true)
	r.k.Start()
	var ds []*device
	for n := 1; n <= 64; n++ {
		ds = append(ds, r.port(n))
	}
	var wg sync.WaitGroup
	from := time.Now()
	for i, d := range ds {
		wg.Go(func() { r.alert(i+1, d, "panic") })
	}
	wg.Wait()
	if took := time.Since(from); took > 5*time.Second {
		t.Errorf("the ports waited: %v", took)
	}
	until(t, "each its first", func() bool { return len(r.k.List(all)) == 64 })
	r.settle()
	r.wait(time.Minute)
	for n := range ds {
		r.whole(n + 1)
	}
	for range 2 {
		for i, d := range ds {
			r.alert(i+1, d, "again")
		}
		r.settle()
		r.wait(61 * time.Second)
		for n := range ds {
			r.whole(n + 1)
		}
		r.settle()
	}
	if n := len(r.k.List(all)); n != 100 { // the setting
		t.Errorf("%d", n)
	}
}

// The clock on the wall is set back and on: the seconds and the hour go on.
func TestSteppedClock(t *testing.T) {
	r := newRig(t, true)
	r.k.Start()
	d := r.port(1)
	r.alert(1, d, "panic")
	r.settle()
	r.mu.Lock()
	r.wall = r.wall.Add(-1000 * time.Hour)
	r.mu.Unlock()
	d.send("on\r\n")
	r.settle()
	if l := r.k.List(all); !l[0].Running {
		t.Error("ended")
	}
	r.wait(time.Minute)
	has(t, r.whole(1), "on\r\n[end: 60 s]")
}

func TestWhoGoesFirst(t *testing.T) {
	r := newRig(t, true)
	c := Default
	c.Keep = 10
	r.k.cfg = c
	quiet, loud, gone := r.port(1), r.port(2), newDevice(t)
	r.k.Port(101, gone.h, "NET-A", OwnerOf("a"), true)
	r.k.Start()
	one := func(n int, d *device, s string) {
		r.alert(n, d, s)
		r.settle()
		r.wait(61 * time.Minute) // an hour's first, each
		r.whole(n)
	}
	one(1, quiet, "the cause")
	for i := range 6 {
		one(2, loud, fmt.Sprint("loud ", i))
	}
	one(101, gone, "a system's")
	r.k.Port(101, gone.h, "NET-A", OwnerOf("another"), true)
	for i := range 6 {
		one(2, loud, fmt.Sprint("louder ", i))
	}
	l := r.k.List(all)
	if len(l) != 10 || !strings.HasSuffix(l[9].Alert, "the cause") {
		t.Errorf("%+v", l)
	}
	for _, i := range l {
		if i.Port == 101 {
			t.Error("the former system's is shown")
		}
	}
	if s := r.k.Status(); s.Count != 10 || s.Where != "storage" || s.Most != 32<<20 {
		t.Errorf("%+v", s)
	}
}

// The service started again: what was cut short is ended, the numbers go on, and what belongs to
// another owner is not shown.
func TestRestart(t *testing.T) {
	r := newRig(t, true)
	d := newDevice(t)
	mark, other := OwnerOf("101", "a", "host", "22"), OwnerOf("101", "b", "host", "22")
	r.k.Port(101, d.h, "NET-A", mark, true)
	r.k.Start()
	r.alert(101, d, "panic")
	d.send("more\r\n")
	r.settle()
	<-r.k.End()
	files := folder{r.card.dir, true}
	os.WriteFile(filepath.Join(r.card.dir, Folder, "000041-00000000.part"), []byte(machineLine(101, mark, time.Unix(5, 0), "old")+"text"), 0o600)
	os.WriteFile(filepath.Join(r.card.dir, Folder, "notes.txt"), []byte("mine"), 0o600)
	os.Symlink("/etc/passwd", filepath.Join(r.card.dir, Folder, "000099-00000000.txt"))
	syscall.Mkfifo(filepath.Join(r.card.dir, Folder, "000098-00000000.txt"), 0o600)
	r.again()
	r.k.Port(101, d.h, "NET-A", mark, true)
	r.k.Start()
	until(t, "the list", func() bool { return !r.k.Status().Reading })
	l := r.k.List(all)
	if len(l) != 2 || l[0].ID != "000041-00000000" || l[0].Alert != "old" || l[0].Running || l[0].At.Unix() != 5 {
		t.Fatalf("%+v", l)
	}
	has(t, r.text(101, l[0].ID), "text\n[cut short: the console service ended]\n")
	has(t, r.text(101, l[1].ID), "panic\r\n", "more\r\n", "[end: the console service ended]")
	r.alert(101, d, "next")
	until(t, "the next number", func() bool { id, _ := r.k.Of(101); return strings.HasPrefix(id, "000100-") })
	if len(r.k.List(func(int) bool { return false })) != 0 {
		t.Error("shown to one who may not")
	}
	if _, err := r.k.Read(5, l[1].ID, make([]byte, 10), 0); !errors.Is(err, ErrNone) {
		t.Error("another port's:", err)
	}
	<-r.k.End()
	// The number changed hands while the service did not run.
	r.again()
	r.k.Port(101, d.h, "NET-A", other, true)
	r.k.Start()
	until(t, "the list", func() bool { return !r.k.Status().Reading })
	if l := r.k.List(all); len(l) != 0 {
		t.Errorf("%+v", l)
	}
	if _, err := r.k.Read(101, "000041-00000000", make([]byte, 10), 0); !errors.Is(err, ErrNone) {
		t.Error(err)
	}
	if err := r.k.Delete(101, "000041-00000000"); !errors.Is(err, ErrNone) {
		t.Error(err)
	}
	if b, _ := os.ReadFile(filepath.Join(r.card.dir, Folder, "notes.txt")); string(b) != "mine" {
		t.Error("a file that is none of ours")
	}
	if n, _ := files.List(); len(n) < 4 {
		t.Errorf("%q", n)
	}
}

func TestAdoptAndRemove(t *testing.T) {
	r := newRig(t, true)
	d, e := newDevice(t), newDevice(t)
	a, b := OwnerOf("adapter 1"), OwnerOf("adapter 2")
	r.k.Port(201, d.h, "USB-1", a, false)
	r.k.Port(101, e.h, "NET-A", a, true)
	r.k.Start()
	r.alert(201, d, "panic")
	r.alert(101, e, "panic")
	r.settle()
	r.wait(time.Minute)
	r.whole(201)
	r.whole(101)
	r.k.Adopt(201, b)
	r.k.Port(201, d.h, "USB-1", b, false)
	if len(r.k.List(all)) != 2 {
		t.Error("the port's own are gone")
	}
	r.alert(101, e, "again") // running when it goes
	until(t, "begun", func() bool { return len(r.k.List(all)) == 3 })
	r.k.Remove(101)
	if l := r.k.List(all); len(l) != 1 || l[0].Port != 201 {
		t.Errorf("%+v", l)
	}
	until(t, "removed", func() bool { return len(r.names(r.card.dir)) == 1 })
	<-r.k.End()
	r.again()
	r.k.Port(201, d.h, "USB-1", b, false)
	r.k.Start()
	until(t, "the list", func() bool { return !r.k.Status().Reading })
	l := r.k.List(all)
	if len(l) != 1 {
		t.Fatalf("%+v", l)
	}
	has(t, r.text(201, l[0].ID), "con-ng snapshot", "[end: 60 s]")
}

// Without a storage they are in the service's folder; one that comes takes them over.
func TestStorageComes(t *testing.T) {
	r := newRig(t, false)
	d := r.port(1)
	r.k.Start()
	r.alert(1, d, "panic")
	r.settle()
	r.wait(time.Minute)
	text := r.whole(1)
	if l := r.k.List(all); !l[0].Memory || r.k.Status().Where != "memory" {
		t.Errorf("%+v", l)
	}
	r.wait(time.Hour)
	r.alert(1, d, "running")
	until(t, "begun", func() bool { return len(r.k.List(all)) == 2 })
	dir := t.TempDir()
	r.k.Storage(dir)
	until(t, "copied", func() bool { return len(r.names(dir)) == 1 && len(r.names(r.run)) == 1 })
	l := r.k.List(all)
	if l[1].Memory || !l[0].Memory || r.text(1, l[1].ID) != text {
		t.Errorf("%+v", l)
	}
	r.wait(time.Minute)
	until(t, "the other", func() bool { return len(r.names(dir)) == 2 && len(r.names(r.run)) == 0 })
	for _, i := range r.k.List(all) {
		r.text(1, i.ID)
	}
	// Left there by a service that ended: found, and taken over, at the start.
	<-r.k.End()
	os.Rename(filepath.Join(dir, Folder), filepath.Join(r.run, Folder))
	r.again()
	r.k.Port(1, d.h, "x", Serial, false)
	r.k.Storage(dir)
	r.k.Start()
	until(t, "copied", func() bool { return len(r.names(dir)) == 2 && len(r.names(r.run)) == 0 && len(r.k.List(all)) == 2 })
}

func TestStorageFails(t *testing.T) {
	r := newRig(t, true)
	d := r.port(1)
	r.k.Start()
	r.alert(1, d, "one")
	until(t, "begun", func() bool { id, _ := r.k.Of(1); return id != "" })
	r.card.set(nil, syscall.ENOSPC)
	d.send("more\r\n")
	r.settle()
	r.wait(61 * time.Minute)
	r.alert(1, d, "two") // the first time the storage is tried, and refuses: in memory
	until(t, "in memory", func() bool { l := r.k.List(all); return len(l) == 2 && l[0].Memory })
	r.card.set(nil, nil)
	r.settle()
	has(t, r.text(1, r.k.List(all)[1].ID), "one\r\n") // what was written until then
	r.mu.Lock()
	if len(r.logged) != 1 || !strings.Contains(r.logged[0], "no space") {
		t.Errorf("%q", r.logged)
	}
	r.mu.Unlock()
	r.wait(2 * time.Minute)
	until(t, "on the storage again", func() bool { return !r.k.List(all)[0].Memory })
}

// A storage that never answers: nobody waits for it.
func TestStorageHangs(t *testing.T) {
	r := newRig(t, true)
	d, e := r.port(1), r.port(2)
	r.k.Start()
	r.alert(1, d, "one")
	until(t, "begun", func() bool { id, _ := r.k.Of(1); return id != "" })
	first, _ := r.k.Of(1)
	r.settle()
	hang := make(chan struct{})
	r.card.set(hang, nil)
	d.send("while it hangs\r\n")
	r.settle()
	r.wait(11 * time.Second)
	if !r.k.Status().Slow {
		t.Error("not seen")
	}
	r.alert(2, e, "two")
	r.settle()
	d.h.Logged(false)
	d.send("secret\r\n")
	r.settle()
	d.h.Logged(true)
	r.wait(time.Minute)
	has(t, r.whole(2), "two\r\n", "[end: 60 s]")
	if l := r.k.List(all); len(l) != 2 || !l[0].Memory || l[1].Memory || !l[1].Running {
		t.Errorf("%+v", l)
	}
	was := slowAfter
	slowAfter = 50 * time.Millisecond
	defer func() { slowAfter = was }()
	for range readers + 2 {
		if _, err := r.k.Read(1, first, make([]byte, 100), 0); !errors.Is(err, ErrSlow) {
			t.Error(err)
		}
	}
	r.k.Port(3, newDevice(t).h, "x", Serial, false)
	r.k.Remove(3)
	if err := r.k.Delete(2, r.k.List(all)[0].ID); err != nil {
		t.Error(err)
	}
	r.wait(time.Hour)
	r.alert(2, e, "three")
	r.settle()
	r.wait(time.Minute)
	r.whole(2)
	over := r.k.End()
	select {
	case <-over:
		t.Error("it has ended, and the storage has not answered")
	case <-time.After(50 * time.Millisecond):
	}
	close(hang)
	r.card.set(nil, nil)
	<-over
	text := string(must(os.ReadFile(filepath.Join(r.card.dir, Folder, first+".txt"))))
	has(t, text, "one\r\n", "while it hangs\r\n[end: the port's log was turned off")
	hasNot(t, text, "secret")
	if n := r.names(r.card.dir); len(n) != 2 || len(r.names(r.run)) != 0 {
		t.Errorf("%q, in memory %q", n, r.names(r.run))
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// One write-through for all, first when new ones are there, then every 5 s.
func TestSync(t *testing.T) {
	r := newRig(t, true)
	var ds []*device
	for n := 1; n <= 10; n++ {
		ds = append(ds, r.port(n))
	}
	r.k.Start()
	count := func() (n int) {
		r.card.mu.Lock()
		defer r.card.mu.Unlock()
		for _, o := range r.card.ops {
			if o == "sync " {
				n++
			}
		}
		return n
	}
	for i, d := range ds {
		r.alert(i+1, d, "panic")
	}
	until(t, "all", func() bool { return len(r.k.List(all)) == 10 })
	r.settle()
	was := count()
	if was == 0 || was > 10 {
		t.Errorf("%d", was)
	}
	for range 20 {
		ds[0].send("x")
		r.settle()
	}
	if n := count(); n != was {
		t.Errorf("%d more within 5 s", n-was)
	}
	r.wait(5 * time.Second)
	r.settle()
	if n := count(); n != was+1 {
		t.Errorf("%d more after 5 s", n-was)
	}
}

func TestConfig(t *testing.T) {
	dir := t.TempDir()
	if c, err := Load(dir); err != nil || c != Default {
		t.Error(c, err)
	}
	c := Config{On: false, Lines: 10, Seconds: 600, Keep: 200}
	if err := Save(dir, c); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(dir); err != nil || got != c {
		t.Error(got, err)
	}
	for _, bad := range []string{``, `{"on":1}`, `{"lines":9}`, `{"lines":501}`, `{"seconds":9}`, `{"seconds":601}`, `{"keep":9}`, `{"keep":201}`, `{"what":1}`, `{} {}`} {
		if got, err := Parse([]byte(bad)); err == nil || got != Default {
			t.Errorf("%s: %+v %v", bad, got, err)
		}
	}
}

func TestMachineLine(t *testing.T) {
	l := machineLine(101, OwnerOf("a"), time.Unix(1766634067, 0), "the device sent: a b")
	e, at, ok := parseMachine(l + "text")
	if !ok || e.port != 101 || e.owner != OwnerOf("a") || e.alert != "the device sent: a b" || e.head != int64(len(l)) || l[at:at+96] != e.owner {
		t.Errorf("%+v %d %v", e, at, ok)
	}
	for _, bad := range []string{"", "x\n", machine, machine + "1 - 5 x", machine + "x - 5 a\n", machine + "1 - x a\n", machine + "1  5 a\n", machine + "1 -\n"} {
		if _, _, ok := parseMachine(bad); ok {
			t.Errorf("%q", bad)
		}
	}
	if s := clean("a\nb\x00\xff" + strings.Repeat("é", 300)); strings.ContainsAny(s, "\n\x00") || len(s) > 240 {
		t.Errorf("%q", s)
	}
}

var _ Hub = (*hub.Hub)(nil)

// Started twice, or only after its end: End still comes back.
func TestStartedTwice(t *testing.T) {
	for _, late := range []bool{false, true} {
		k := New(t.TempDir(), Default, t.Logf)
		if !late {
			k.Start()
			k.Start()
		}
		over := k.End()
		if late {
			k.Start()
		}
		select {
		case <-over:
		case <-time.After(20 * time.Second):
			t.Fatal("End does not come back")
		}
	}
}

// The alerts' own texts come from the device: those of lines that ended with the log off are not
// in a snapshot, not as its alert and not as a note, though the watch still saw them.
func TestAlertWithTheLogOff(t *testing.T) {
	for _, begun := range []bool{true, false} {
		r := newRig(t, true)
		if begun {
			r.k.Start()
		}
		d := r.port(1)
		w := alert.New([]string{"panic", "oops", "fatal"}, func(string) {}) // (each once a minute)
		w.Place(d.h.Pos, func(line uint64, text string) { r.k.Alert(1, line, text) })
		d.h.SetLogger(w)
		if begun {
			d.send("panic one\r\n")
			until(t, "begun", func() bool { return len(r.k.List(all)) == 1 })
		}
		d.send("oo")
		d.h.Logged(false)
		d.send("ps secret\r\nfatal secret\r\n")
		r.k.Start()
		until(t, "refused", func() bool { _, why := r.k.Of(1); return why == "the port's log is off" })
		r.settle()
		l := r.k.List(all)
		if !begun {
			if len(l) != 0 {
				t.Errorf("%+v", l)
			}
			continue
		}
		until(t, "ended", func() bool { l = r.k.List(all); return !l[0].Running })
		text := r.text(1, l[0].ID)
		has(t, text, "panic one\r\n", "[end: the port's log")
		hasNot(t, text, "secret")
	}
}

// A port that changes hands: its new owner gets nothing of what the former one showed, neither what
// waited nor what was just being begun.
func TestNewOwner(t *testing.T) {
	r := newRig(t, true)
	d := newDevice(t)
	a, b := OwnerOf("system A"), OwnerOf("system B")
	r.k.Port(101, d.h, "NET-A (core)", a, true)
	r.k.Start()
	r.alert(101, d, "first")
	until(t, "begun", func() bool { id, _ := r.k.Of(101); return id != "" })
	r.settle()
	r.wait(40 * time.Second)
	r.alert(101, d, "SECRET of A") // waits
	r.settle()
	d.h.ForgetOutput()
	r.k.Port(101, d.h, "NET-A (edge)", b, true)
	r.settle()
	r.wait(time.Minute)
	r.settle()
	if l := r.k.List(all); len(l) != 0 {
		t.Errorf("the new owner sees %+v", l)
	}
	if id, why := r.k.Of(101); id+why != "" {
		t.Error(id, why)
	}
	r.alert(101, d, "of B")
	until(t, "begun", func() bool { id, _ := r.k.Of(101); return id != "" })
	r.settle()
	r.wait(time.Minute)
	text := r.whole(101)
	has(t, text, "NET-A (edge)", "of B")
	hasNot(t, text, "SECRET", "core")
	for _, n := range r.names(r.card.dir) {
		if s := string(must(os.ReadFile(filepath.Join(r.card.dir, Folder, n)))); strings.Contains(s, "SECRET") && !strings.HasPrefix(s, machine+"101 "+a) {
			t.Errorf("kept as another's:\n%s", s)
		}
	}
}

// The same while the file is being made; an adoption takes both along.
func TestNewOwnerAtTheMake(t *testing.T) {
	for i := range 4 {
		adopted, before := i&1 != 0, i&2 != 0 // before: the writer has it, and has not come to it
		r := newRig(t, true)
		d := newDevice(t)
		a, b := OwnerOf("adapter 1"), OwnerOf("adapter 2")
		r.k.Port(201, d.h, "USB-1 (old)", a, false)
		r.k.Start()
		until(t, "the list", func() bool { return !r.k.Status().Reading })
		r.settle()
		hang := make(chan struct{})
		if before {
			r.k.mu.Lock()
			r.k.disk.do(func() { <-hang })
			r.k.mu.Unlock()
			r.settle()
		} else {
			r.card.set(hang, nil)
		}
		r.alert(201, d, "SECRET of 1")
		until(t, "being made", func() bool {
			r.k.mu.Lock()
			defer r.k.mu.Unlock()
			return len(r.k.disk.recs) == 1 && (before || r.k.disk.calls && r.k.num == 1)
		})
		d.h.ForgetOutput()
		if adopted {
			r.k.Adopt(201, b)
		}
		r.k.Port(201, d.h, "USB-1 (new)", b, false)
		r.card.set(nil, nil)
		close(hang)
		r.settle()
		r.wait(time.Minute)
		if !adopted {
			until(t, "on the card", func() bool { n := r.names(r.card.dir); return len(n) == 1 && strings.HasSuffix(n[0], ".txt") })
			if l := r.k.List(all); len(l) != 0 {
				t.Errorf("the new owner sees %+v", l)
			}
			continue
		}
		until(t, "its own", func() bool { l := r.k.List(all); return len(l) == 1 && !l[0].Running })
		until(t, "marked", func() bool {
			return strings.Contains(string(must(os.ReadFile(filepath.Join(r.card.dir, Folder, r.k.List(all)[0].ID+".txt")))), machine+"201 "+b)
		})
		has(t, r.text(201, r.k.List(all)[0].ID), "USB-1 (old)", "SECRET of 1")
	}
}

// What waits is kept at an adoption.
func TestAdoptWaiting(t *testing.T) {
	r := newRig(t, true)
	d := newDevice(t)
	a, b := OwnerOf("adapter 1"), OwnerOf("adapter 2")
	r.k.Port(201, d.h, "USB-1", a, false)
	r.k.Start()
	r.alert(201, d, "first")
	until(t, "begun", func() bool { id, _ := r.k.Of(201); return id != "" })
	r.settle()
	r.wait(40 * time.Second)
	r.alert(201, d, "second")
	r.settle()
	r.k.Adopt(201, b)
	r.k.Port(201, d.h, "USB-1", b, false)
	r.wait(20 * time.Second)
	until(t, "both", func() bool { return len(r.k.List(all)) == 2 })
}

// What was left in memory goes to the storage at the start, whichever list is made first.
func TestLeftInMemory(t *testing.T) {
	r := newRig(t, true)
	d := r.port(1)
	r.k.Start()
	r.alert(1, d, "panic")
	until(t, "begun", func() bool { return len(r.k.List(all)) == 1 })
	r.settle()
	r.wait(time.Minute)
	r.whole(1)
	<-r.k.End()
	os.Remove(filepath.Join(r.run, Folder))
	if err := os.Rename(filepath.Join(r.card.dir, Folder), filepath.Join(r.run, Folder)); err != nil {
		t.Fatal(err)
	}
	r.again()
	r.k.Port(1, d.h, "x", Serial, false)
	hang := make(chan struct{})
	r.k.mem.files = &card{folder: folder{r.run, true}, hang: hang}
	r.k.Start()
	until(t, "the storage's list", func() bool { return !r.k.Status().Reading })
	r.settle()
	r.k.mem.files.(*card).set(nil, nil)
	close(hang)
	for end := time.Now().Add(2 * time.Second); len(r.names(r.card.dir)) != 1 || len(r.names(r.run)) != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("on the storage %q, in memory %q", r.names(r.card.dir), r.names(r.run))
		}
	}
}

// A file that somebody put on the card, with a number at the end of the range or past it, spoils
// nothing.
func TestNumberOutOfRange(t *testing.T) {
	for _, n := range []string{"999999999999", "99999999999", "9999999999"} {
		r := newRig(t, true)
		os.MkdirAll(filepath.Join(r.card.dir, Folder), 0o700)
		os.WriteFile(filepath.Join(r.card.dir, Folder, n+"-00000000.txt"), []byte("not ours\n"), 0o600)
		d := r.port(1)
		r.k.Start()
		until(t, "the list", func() bool { return !r.k.Status().Reading })
		for range 2 {
			r.alert(1, d, "panic")
			until(t, "begun", func() bool { id, _ := r.k.Of(1); return id != "" })
			r.settle()
			r.wait(time.Minute)
			r.whole(1)
			r.wait(time.Hour)
		}
		<-r.k.End()
		r.again()
		r.k.Port(1, d.h, "x", Serial, false)
		r.k.Start()
		until(t, "the list", func() bool { return !r.k.Status().Reading })
		l := r.k.List(all)
		if len(l) != 2 {
			t.Fatalf("%s: %+v", n, l)
		}
		for _, i := range l {
			if !ID.MatchString(i.ID) {
				t.Errorf("%s: %s", n, i.ID)
			}
			has(t, r.text(1, i.ID), "panic")
			if err := r.k.Delete(1, i.ID); err != nil {
				t.Errorf("%s: %v", n, err)
			}
		}
	}
}

// An alert when the storage hangs already and nobody knows yet: in memory once it is known.
func TestHangsAtTheAlert(t *testing.T) {
	r := newRig(t, true)
	d := r.port(1)
	r.k.Start()
	until(t, "the list", func() bool { return !r.k.Status().Reading })
	r.settle()
	hang := make(chan struct{})
	r.card.set(hang, nil)
	d.send("before it\r\n")
	r.alert(1, d, "power lost")
	r.settle()
	r.wait(5 * time.Second)
	r.settle()
	if l := r.k.List(all); len(l) != 0 {
		t.Errorf("%+v", l)
	}
	r.wait(6 * time.Second)
	until(t, "in memory", func() bool { l := r.k.List(all); return len(l) == 1 && l[0].Memory })
	d.send("after it\r\n")
	r.settle()
	r.wait(35 * time.Second)
	r.alert(1, d, "again") // the next one waits for it
	r.settle()
	r.wait(20 * time.Second)
	until(t, "both", func() bool { return len(r.k.List(all)) == 2 })
	r.wait(time.Minute)
	has(t, r.whole(1), "again")
	has(t, r.text(1, r.k.List(all)[1].ID), "before it\r\n--- the alert", "power lost\r\n", "after it\r\n", "[end: 60 s]")
	r.card.set(nil, nil)
	close(hang)
	until(t, "on the storage", func() bool { return len(r.names(r.card.dir)) == 2 && len(r.names(r.run)) == 0 })
	r.settle()
	if n, l := r.names(r.card.dir), r.k.List(all); len(n) != 2 || len(l) != 2 || strings.Contains(strings.Join(n, " "), "part") {
		t.Errorf("%q, %+v", n, l)
	}
}

// So many changes of the log between two looks that the hub remembers one long gap: the recording
// ends where it was seen last.
func TestManyLogChanges(t *testing.T) {
	r := newRig(t, true)
	d := r.port(1)
	r.k.Start()
	r.alert(1, d, "panic")
	until(t, "begun", func() bool { id, _ := r.k.Of(1); return id != "" })
	d.send("seen\r\n")
	r.settle()
	r.k.mu.Lock() // no look meanwhile
	for i := range 40 {
		d.h.Logged(false)
		d.send(fmt.Sprintf("secret %d\r\n", i))
		d.h.Logged(true)
		d.send("open\r\n")
	}
	at := d.h.Pos()
	r.k.mu.Unlock()
	if s := d.h.Span(at - 200); s.Kept {
		t.Logf("not merged: %+v", s)
	}
	r.settle()
	text := r.whole(1)
	has(t, text, "seen\r\n", "[end: the port's log was turned off")
	hasNot(t, text, "secret")
}

// And the storage answers after all, with an error: memory's recording goes on to its end.
func TestHangsThenFails(t *testing.T) {
	r := newRig(t, true)
	d := r.port(1)
	r.k.Start()
	until(t, "the list", func() bool { return !r.k.Status().Reading })
	r.settle()
	hang := make(chan struct{})
	r.card.set(hang, nil)
	r.alert(1, d, "power lost")
	r.settle()
	r.wait(11 * time.Second)
	until(t, "in memory", func() bool { l := r.k.List(all); return len(l) == 1 && l[0].Memory })
	r.card.set(nil, syscall.EIO)
	close(hang)
	r.settle()
	d.send("after it\r\n")
	r.settle()
	r.wait(50 * time.Second)
	has(t, r.whole(1), "power lost\r\n", "after it\r\n", "[end: 60 s]")
	if l := r.k.List(all); len(l) != 1 {
		t.Errorf("%+v", l)
	}
	r.card.set(nil, nil)
	select {
	case <-r.k.End():
	case <-time.After(10 * time.Second):
		t.Fatal("it does not end")
	}
}
