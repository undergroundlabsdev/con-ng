// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"con-ng/console/internal/enrolment"
)

// linkFixture is a linkAccount whose account's half is played by package enrolment on
// another directory: uplink-files itself needs root (tests/test_uplink_account.sh).
type linkFixture struct {
	*linkAccount
	broken atomic.Bool // that account's half answers nothing
	gives  atomic.Int32
}

func newLink(t *testing.T) *linkFixture {
	t.Helper()
	d := t.TempDir()
	for _, n := range []string{"console", "uplink", "run", "run/mothership"} {
		if err := os.Mkdir(filepath.Join(d, n), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f := &linkFixture{linkAccount: &linkAccount{copy: enrolment.Copy{Dir: filepath.Join(d, "console")}, dir: filepath.Join(d, "uplink"),
		helper: "uplink-files", run: filepath.Join(d, "run"), marks: filepath.Join(d, "run/mothership"), logf: t.Logf,
		every: 10 * time.Millisecond, why: "starting"}}
	f.exec = func(_ context.Context, in io.Reader, out io.Writer, args ...string) error {
		up := enrolment.Copy{Dir: f.dir}
		if f.broken.Load() {
			return errors.New("the process that runs it: gone")
		}
		switch what := strings.Join(args, " "); what {
		case "uplink-files -most 2048 give " + f.dir:
			f.gives.Add(1)
			if err := up.Give(out); err != nil {
				fmt.Fprintf(out, "uplink-files: %v\n", err)
				return errors.New("exit status 1")
			}
			return nil
		case "uplink-files -most 2048 take " + f.dir:
			return up.Keep(in, true)
		default:
			t.Errorf("ran %q", what)
			return errors.New("exit status 2")
		}
	}
	return f
}

func enrolledAs(cert, address string) string {
	j := `{"address":"` + address + `"}`
	return fmt.Sprintf("mothership-key.pem 3\nKEYmothership-cert.pem %d\n%smothership-ca.pem 2\nCAmothership.json %d\n%send\n", len(cert), cert, len(j), j)
}

func has(t *testing.T, dir string) string {
	t.Helper()
	var b bytes.Buffer
	if err := (enrolment.Copy{Dir: dir}).Give(&b); err != nil {
		return err.Error()
	}
	return b.String()
}

func put(t *testing.T, dir, what string) {
	t.Helper()
	if err := (enrolment.Copy{Dir: dir}).Keep(strings.NewReader(what), true); err != nil {
		t.Fatal(err)
	}
}

// The first start after an update, and one after an older system on the other bank has run:
// the files where that one has them are the enrolment.
func TestOlderSystemsEnrolmentTaken(t *testing.T) {
	f := newLink(t)
	old := enrolledAs("OLD", "a:1")
	put(t, f.copy.Dir, old)
	os.Remove(filepath.Join(f.copy.Dir, "mothership-copy.json")) // as that one leaves it
	if err := f.begin(); err != nil || has(t, f.dir) != old || !f.copy.Ours() {
		t.Fatalf("%v: %q", err, has(t, f.dir))
	}
	// the other bank's: it renewed the certificate
	os.WriteFile(filepath.Join(f.copy.Dir, "mothership-cert.pem"), []byte("NEW"), 0o600)
	if err := f.begin(); err != nil || has(t, f.dir) != enrolledAs("NEW", "a:1") || !f.copy.Ours() {
		t.Fatalf("%v: %q", err, has(t, f.dir))
	}
	// it left: what con-uplink's account has is not an enrolment any more
	for _, n := range enrolment.Files() {
		os.Remove(filepath.Join(f.copy.Dir, n))
	}
	if err := f.begin(); err != nil || f.copy.Enrolled() {
		t.Fatalf("enrolled again: %v", err)
	}
}

// The other way: con-uplink's own is the newer, and the copy follows.
func TestCopyFollows(t *testing.T) {
	f := newLink(t)
	put(t, f.copy.Dir, enrolledAs("ONE", "a:1"))
	put(t, f.dir, enrolledAs("TWO", "a:1"))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	if f.enrolled() {
		t.Fatal("let up before it is settled")
	}
	go func() { f.loop(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	eventually := func(what, want string) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); has(t, f.copy.Dir) != want || !f.enrolled(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: %q, held %q", what, has(t, f.copy.Dir), f.held())
			}
		}
	}
	eventually("at the start", enrolledAs("TWO", "a:1"))
	put(t, f.dir, enrolledAs("THREE", "a:1"))
	eventually("renewed", enrolledAs("THREE", "a:1"))
	n := f.gives.Load()
	time.Sleep(200 * time.Millisecond)
	if f.gives.Load() > n+1 {
		t.Error("read again though nothing changed")
	}
	// the unit leaves: nothing more is taken from that account
	os.WriteFile(filepath.Join(f.marks, "leaving"), nil, 0o600)
	if f.enrolled() {
		t.Error("enrolled while leaving")
	}
	f.copy.Forget()
	put(t, f.dir, enrolledAs("FOUR", "a:1"))
	time.Sleep(100 * time.Millisecond)
	os.Remove(filepath.Join(f.marks, "leaving"))
	time.Sleep(100 * time.Millisecond)
	if f.copy.Enrolled() {
		t.Error("con-uplink's account enrolled the unit by itself")
	}
}

// What that account has is not whole: it gets the copy. Nothing works: the link is held.
func TestDamagedAndHeld(t *testing.T) {
	f := newLink(t)
	one := enrolledAs("ONE", "a:1")
	put(t, f.copy.Dir, one)
	put(t, f.dir, one)
	os.Remove(filepath.Join(f.dir, "mothership-key.pem"))
	f.broken.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.loop(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	for end := time.Now().Add(10 * time.Second); !strings.Contains(f.held(), "could not be given"); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("held: %q", f.held())
		}
	}
	if f.enrolled() || has(t, f.copy.Dir) != one {
		t.Fatal("let up, or the copy is gone")
	}
	f.broken.Store(false)
	for end := time.Now().Add(10 * time.Second); !f.enrolled(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("held: %q", f.held())
		}
	}
	if has(t, f.dir) != one {
		t.Fatal(has(t, f.dir))
	}
}

// The copy could not follow a renewal, then the older system in the other bank changed a
// setting: the renewed certificate stays, and so does the setting.
func TestSettingChangedByOlderSystemKeepsRenewal(t *testing.T) {
	for name, c := range map[string]struct{ up, want string }{
		"renewed": {enrolledAs("RENEWED", "a:1"), enrolledAs("RENEWED", "b:2")},
		// another key is another enrolment, which this copy never was: the copy, as before
		"another key": {strings.Replace(enrolledAs("RENEWED", "a:1"), "3\nKEY", "3\nYEK", 1), enrolledAs("OLD", "b:2")},
		"not whole":   {"", enrolledAs("OLD", "b:2")},
	} {
		f := newLink(t)
		put(t, f.copy.Dir, enrolledAs("OLD", "a:1"))
		if c.up != "" {
			put(t, f.dir, c.up)
		}
		os.WriteFile(filepath.Join(f.copy.Dir, "mothership.json"), []byte(`{"address":"b:2"}`), 0o600)
		if err := f.begin(); err != nil || has(t, f.dir) != c.want || has(t, f.copy.Dir) != c.want || !f.copy.Ours() {
			t.Errorf("%s: %v: con-uplink's %q, the copy %q", name, err, has(t, f.dir), has(t, f.copy.Dir))
		}
	}
}

// A copy that cannot be made is said once, as an alert, and once when it is made again.
func TestCopyFailsAlert(t *testing.T) {
	f := newLink(t)
	put(t, f.copy.Dir, enrolledAs("ONE", "a:1"))
	put(t, f.dir, enrolledAs("ONE", "a:1"))
	f.patience = 50 * time.Millisecond
	said := make(chan string, 20)
	f.alert = func(text, _ string) { said <- text }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.loop(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	next := func(want string) {
		t.Helper()
		select {
		case s := <-said:
			if !strings.Contains(s, want) {
				t.Fatalf("said %q", s)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("not said: %s", want)
		}
	}
	for end := time.Now().Add(10 * time.Second); !f.enrolled(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal(f.held())
		}
	}
	f.broken.Store(true)
	put(t, f.dir, enrolledAs("THREE", "a:1"))
	next("cannot be copied")
	time.Sleep(200 * time.Millisecond)
	f.broken.Store(false)
	next("is copied again")
	if len(said) != 0 {
		t.Fatalf("said more: %q", <-said)
	}
	// again and again within the hour: no more of it
	for i := range 3 {
		f.broken.Store(true)
		put(t, f.dir, enrolledAs(strings.Repeat("X", i+1), "a:1"))
		time.Sleep(200 * time.Millisecond)
		f.broken.Store(false)
		for end := time.Now().Add(10 * time.Second); has(t, f.copy.Dir) != has(t, f.dir); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("not copied")
			}
		}
	}
	time.Sleep(50 * time.Millisecond)
	if len(said) != 0 {
		t.Fatalf("said again: %q", <-said)
	}
}

// What con-uplink's account gives is cut however it is copied.
func TestLimited(t *testing.T) {
	var b limited
	if n, err := io.Copy(&b, io.LimitReader(zeros{}, 64<<20)); err == nil || n > 2*enrolment.MaxFile || len(b.Bytes()) > 2*enrolment.MaxFile {
		t.Errorf("%d bytes taken, %v", n, err)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }
