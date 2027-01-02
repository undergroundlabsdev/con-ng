// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"con-ng/console/internal/masterkey"
)

func TestMasterKeyCommand(t *testing.T) {
	d := t.TempDir()
	k := keyCmd{dev: filepath.Join(d, "flash"), state: filepath.Join(d, "console"), run: filepath.Join(d, "run"), root: d,
		now: func() time.Time { return time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC) }}
	os.Mkdir(k.state, 0o700)
	os.MkdirAll(filepath.Join(d, "sys/class/net/eth0"), 0o755)
	os.WriteFile(filepath.Join(d, "sys/class/net/eth0/address"), []byte("02:00:00:00:00:01\n"), 0o644)
	run := func(want, in string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		err := k.main(args, strings.NewReader(in), &out)
		text := out.String()
		if err != nil {
			text += "error: " + err.Error()
		}
		if !strings.Contains(text, want) {
			t.Fatalf("con-key %v: %q lacks %q", args, text, want)
		}
		return text
	}
	flash := func() []byte { b, _ := os.ReadFile(k.dev); return b }
	settings := filepath.Join(k.run, "key/settings")

	run("usage", "")
	run("usage", "", "status", "--all")
	run("master key: unusable", "", "status")
	run("no key can be made", "yes\n", "create") // no device
	run("master key: unusable", "", "load")      // and the start goes on

	empty := bytes.Repeat([]byte{0xff}, 2*masterkey.AreaSize)
	os.WriteFile(k.dev, empty, 0o600)
	run("master key: none", "", "status")
	run("master key: none", "", "load") // birth is off: a start writes nothing
	run("nothing written", "\n", "create")
	run("nothing written", "y\n", "create")
	run("nothing written", "", "create")
	run("master key: none", "", "reset")
	if !bytes.Equal(flash(), empty) {
		t.Fatal("written without a yes")
	}
	run("master key: ok", "yes\n", "create")
	run("the unit has a master key", "yes\n", "create")
	st := run("2026-12-24 12:00", "", "status")
	if !strings.Contains(st, "nothing yet") {
		t.Fatal(st)
	}
	b, err := os.ReadFile(settings)
	fi, _ := os.Stat(settings)
	if err != nil || fi.Mode().Perm() != 0o400 {
		t.Fatal(err, fi.Mode())
	}
	ks, err := masterkey.DecodeKeys(b)
	if err != nil || bytes.Contains(flash(), b[8:]) {
		t.Fatal("the service's file holds the master key itself, or nothing", err)
	}
	sealed, _ := ks.Seal("aaa-secret", nil, []byte("x"))
	aaa := filepath.Join(k.state, "aaa.json")
	os.WriteFile(aaa, []byte(`{"secret_sealed":"`+sealed+`"}`), 0o600)
	run("encrypted with it: aaa.json", "", "status")
	run("still stored", "", "reset")

	// A start gives the same key again, and repairs.
	f, _ := os.OpenFile(k.dev, os.O_RDWR, 0)
	f.WriteAt(make([]byte, 160), 256)
	f.Close()
	run("missing from one of its two places", "", "load")
	if now, _ := os.ReadFile(settings); !bytes.Equal(now, b) {
		t.Fatal("another key after the repair")
	}
	run("master key: ok", "", "status")

	// The chip lost: alerts, no key by itself; create says what is given up.
	os.WriteFile(k.dev, empty, 0o600)
	run("ALERT: this unit's master key is lost", "", "load")
	if _, err := os.Stat(settings); !os.IsNotExist(err) {
		t.Fatal("a key for the service without one", err)
	}
	if !bytes.Equal(flash(), empty) {
		t.Fatal("a new key was made by itself")
	}
	run("nothing written", "no\n", "create")
	text := run("must be entered again", "yes\n", "create")
	if !strings.Contains(text, "aaa.json") {
		t.Fatal(text)
	}
	// Something unreadable counts as something sealed.
	os.Remove(aaa)
	os.Symlink("/etc/passwd", aaa)
	run("could not be read: aaa.json", "", "status")
	run("still stored", "", "reset")
	os.Remove(aaa)

	old, _ := os.ReadFile(settings)
	run("the master key was renewed", "", "reset")
	if now, _ := os.ReadFile(settings); bytes.Equal(now, old) || len(now) != 40 {
		t.Fatal("the reset's key")
	}
	// Another at work: create does not wait.
	os.WriteFile(k.dev, empty, 0o600)
	l, _ := os.OpenFile(filepath.Join(k.run, "con-key.lock"), os.O_RDWR, 0)
	defer l.Close()
	syscall.Flock(int(l.Fd()), syscall.LOCK_EX)
	run("is at work", "yes\n", "create")
}

// promptReader calls at at the prompt, then answers yes.
type promptReader struct {
	at   func()
	done bool
}

func (p *promptReader) Read(b []byte) (int, error) {
	if !p.done {
		p.done = true
		p.at()
	}
	return copy(b, "yes\n"), nil
}

// TestCreateHoldsNothingWhileItAsks: a prompt that nobody answers keeps no start, no reset and no
// update waiting; what it has shown is looked at again before anything is written.
func TestCreateHoldsNothingWhileItAsks(t *testing.T) {
	d := t.TempDir()
	k := keyCmd{dev: filepath.Join(d, "flash"), state: filepath.Join(d, "console"), run: filepath.Join(d, "run"), root: d, now: time.Now, wait: 100 * time.Millisecond}
	os.Mkdir(k.state, 0o700)
	empty := bytes.Repeat([]byte{0xff}, 2*masterkey.AreaSize)
	os.WriteFile(k.dev, empty, 0o600)
	var out bytes.Buffer
	err := k.main([]string{"create"}, &promptReader{at: func() {
		var o bytes.Buffer
		if err := k.main([]string{"load"}, nil, &o); err != nil {
			t.Error("load beside a prompt:", err)
		}
		if err := k.main([]string{"create"}, strings.NewReader("yes\n"), &o); err != nil {
			t.Error("another create:", err)
		}
	}}, &out)
	if err == nil || !strings.Contains(err.Error(), "the unit has a master key") {
		t.Fatal(err, out.String())
	}
	// The logins that a lost key would give up came after the question.
	os.WriteFile(k.dev, empty, 0o600)
	err = k.main([]string{"create"}, &promptReader{at: func() {
		os.WriteFile(filepath.Join(k.state, "aaa.json"), []byte(`{"secret_sealed":"con-ng:1:0001a1b2c3d4e5f6:AAAA"}`), 0o600)
	}}, &out)
	if now, _ := os.ReadFile(k.dev); err == nil || !strings.Contains(err.Error(), "nothing written") || !bytes.Equal(now, empty) {
		t.Fatal("written after a question that did not say what it gives up", err)
	}
	// Whoever waits does so for a while only.
	os.MkdirAll(k.run, 0o755)
	l, _ := os.OpenFile(filepath.Join(k.run, "con-key.lock"), os.O_RDWR, 0)
	defer l.Close()
	syscall.Flock(int(l.Fd()), syscall.LOCK_EX)
	for _, c := range []string{"load", "reset"} {
		begun := time.Now()
		if err := k.main([]string{c}, nil, &out); !errors.Is(err, errKeyBusy) || time.Since(begun) > 3*time.Second {
			t.Fatal(c, err)
		}
	}
}

// TestChipOrDeviceNotRead: a chip that could not be read says nothing of the key: it is not called lost.
func TestChipOrDeviceNotRead(t *testing.T) {
	d := t.TempDir()
	k := keyCmd{dev: filepath.Join(d, "none"), state: filepath.Join(d, "console"), run: filepath.Join(d, "run"), root: d, now: time.Now}
	os.Mkdir(k.state, 0o700)
	os.WriteFile(filepath.Join(k.state, "aaa.json"), []byte(`{"secret_sealed":"con-ng:1:0001a1b2c3d4e5f6:AAAA"}`), 0o600)
	os.MkdirAll(filepath.Join(k.run, "key"), 0o755)
	os.WriteFile(filepath.Join(k.run, "key", "unread"), []byte("the password of X\n"), 0o600)
	for _, c := range []string{"load", "status"} {
		var out bytes.Buffer
		if err := k.main([]string{c}, nil, &out); err != nil {
			t.Fatal(c, err)
		}
		s := out.String()
		if !strings.Contains(s, "cannot be read") || !strings.Contains(s, "master key: unusable") || strings.Contains(s, "lost") || strings.Contains(s, "entered again") {
			t.Fatal(c, s)
		}
	}
}

// TestStuckChip: a chip that did not come back to reading is noted for con-power and con-reset, and said.
func TestStuckChip(t *testing.T) {
	d := t.TempDir()
	k := keyCmd{run: d}
	var out bytes.Buffer
	w := &watched{Flash: noFlash{fmt.Errorf("write: %w", syscall.ENOTRECOVERABLE)}}
	w.Read(0, 0, nil)
	k.chipSaid(w, &out)
	if _, err := os.Stat(filepath.Join(d, "key", "stuck")); err != nil || !strings.Contains(out.String(), "ALERT: the flash chip does not answer as memory. Do not restart: switch the unit off and on") {
		t.Fatal(err, out.String())
	}
	os.Remove(filepath.Join(d, "key", "stuck"))
	w = &watched{Flash: noFlash{syscall.EIO}}
	w.Write(0, 0, nil)
	k.chipSaid(w, &out)
	if _, err := os.Stat(filepath.Join(d, "key", "stuck")); err == nil {
		t.Fatal("any error is taken for that")
	}
}

// TestACMKey: an ACM7000, whose places the factory left full of zeros.
func TestACMKey(t *testing.T) {
	d := t.TempDir()
	for _, p := range []string{"etc", "dev", "var/lib/con-ng/console", "sys/class/net/eth0"} {
		os.MkdirAll(filepath.Join(d, p), 0o755)
	}
	os.WriteFile(filepath.Join(d, "etc/con-ng-board"), []byte("make=Opengear\nmodel=ACM7004-2\n"), 0o644)
	os.WriteFile(filepath.Join(d, "sys/class/net/eth0/address"), []byte("02:00:00:00:00:01\n"), 0o644)
	plain := keyCmd{dev: filepath.Join(d, "flash"), state: filepath.Join(d, "var/lib/con-ng/console"), run: filepath.Join(d, "run"), root: d, now: time.Now}
	k := plain.forBoard()
	run := func(want, in string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		err := k.main(args, strings.NewReader(in), &out)
		text := out.String()
		if err != nil {
			text += "error: " + err.Error()
		}
		if !strings.Contains(text, want) || strings.Contains(text, "no such file") {
			t.Fatalf("con-key %v: %q lacks %q, or has a file error", args, text, want)
		}
		return text
	}
	if (keyCmd{root: d}).forBoard().dev != "/dev/acm-keyflash" || (keyCmd{root: t.TempDir()}).forBoard().dev != "/dev/x15-keyflash" {
		t.Fatal("not the board's own device")
	}
	run("no driver", "", "status")
	run("no driver", "yes\n", "create")
	zeros := make([]byte, 2*masterkey.AreaSize)
	flash := func() []byte { b, _ := os.ReadFile(k.dev); return b }
	os.WriteFile(k.dev, zeros, 0o600)
	run("master key: none (this unit has none yet", "", "status")
	run("master key: none", "", "load")
	run("runs from RAM", "", "reset")
	run("runs from RAM", "yes\n", "create")
	os.WriteFile(filepath.Join(d, "dev/con-ng-flash"), []byte("5\n"), 0o644)
	k = plain.forBoard()
	run("nothing written", "no\n", "create")
	if !bytes.Equal(flash(), zeros) {
		t.Fatal("erased or written without a yes")
	}
	run("erased, and found empty: places 1 and 2", "yes\n", "create")
	run("model Opengear ACM7004-2", "", "status")
	run("the unit has a master key", "yes\n", "create")
	if _, err := os.Stat(k.note); !os.IsNotExist(err) {
		t.Fatal("the note stays", err)
	}
	run("the master key was renewed", "", "reset")
	// The same unit started from RAM: its key stays, for the logins on the flash are encrypted with it.
	os.Remove(filepath.Join(d, "dev/con-ng-flash"))
	k = plain.forBoard()
	before := flash()
	run("runs from RAM", "", "reset")
	if !bytes.Equal(flash(), before) {
		t.Fatal("a reset in RAM changed the key")
	}
}
