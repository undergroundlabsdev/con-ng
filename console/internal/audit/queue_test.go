// SPDX-License-Identifier: GPL-2.0-only

package audit

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// hang makes a's storage hang until the func given is called.
func hang(a *Audit) (goOn func()) {
	gate := make(chan struct{})
	a.queue.write = func(path string, max int64, line string) error {
		<-gate
		return add(path, max, line)
	}
	return sync.OnceFunc(func() { close(gate) })
}

// A storage that hangs holds whoever records 2 s at most, all of them together: once it hangs
// so long nobody waits. The lines come in order once it goes on, those past 64 KiB as a count.
func TestStorageHangs(t *testing.T) {
	a := New(filepath.Join(t.TempDir(), "audit.log"), 1<<20)
	a.Event("-", "", "before", Mark{})
	goOn := hang(a)
	defer goOn()
	var tapped atomic.Int64 // five logins at once
	a.Tap = func(who, from, what string) { tapped.Add(1) }

	start := time.Now()
	var wg sync.WaitGroup
	for i := range 5 {
		wg.Go(func() { a.Login(false, fmt.Sprintf("u%d", i), "", "192.0.2.1", "logged in to the web UI") })
	}
	wg.Go(func() { a.Unsaved() })
	wg.Wait()
	if d := time.Since(start); d < patience-100*time.Millisecond || d > patience+time.Second {
		t.Fatalf("five logins with a storage that hangs took %v", d)
	}
	start = time.Now()
	if err := a.TryRecord(AdminChange, "adm", "", "change 0"); !errors.Is(err, ErrLate) {
		t.Errorf("a line that is not written yet: %v", err)
	}
	if !a.Unsaved() {
		t.Error("Unsaved says nothing")
	}
	// What anybody can cause does not take the room of the changes.
	for range 2000 {
		a.Event("-", "", strings.Repeat("x", 100), Mark{})
	}
	if err := a.TryEvent("-", "", "one more"); !errors.Is(err, errLost) {
		t.Errorf("a line past the bound: %v", err)
	}
	for i := 1; i <= 50; i++ {
		if err := a.TryRecord(AdminChange, "adm", "", fmt.Sprintf("change %d", i)); !errors.Is(err, ErrLate) {
			t.Fatalf("change %d: %v", i, err)
		}
	}
	a.Event("-", "", "lost too", Mark{})
	if d := time.Since(start); d > time.Second {
		t.Errorf("with a storage known to hang, whoever recorded waited: %v", d)
	}
	if a.queue.bytes > queueBytes {
		t.Errorf("%d bytes wait", a.queue.bytes)
	}
	taps := int(tapped.Load())
	if want := 5 + 1 + 2000 + 1 + 50 + 1; taps != want {
		t.Errorf("the tap had %d lines, not %d", taps, want)
	}

	start = time.Now()
	a.Close()
	if d := time.Since(start); d > patience+time.Second {
		t.Errorf("Close took %v", d)
	}
	goOn()
	for i := 0; a.Unsaved() && i < 20; i++ {
		a.Close()
	}
	text, _ := Tail(a.path, 1<<20, "")
	lines := strings.Split(strings.TrimSpace(text), "\n")
	kept, lostLines, change := 0, 0, 0
	for i, l := range lines {
		_, l, _ = strings.Cut(l, " ")
		_, l, _ = strings.Cut(l, " ")
		var n int
		switch {
		case i == 0:
			if l != "- - before" {
				t.Errorf("first: %q", l)
			}
		case strings.Contains(l, "activity line"):
			if _, err := fmt.Sscanf(l, "- - %d activity line", &n); err != nil {
				t.Errorf("%q: %v", l, err)
			}
			lostLines += n
		case strings.HasPrefix(l, "adm - change "):
			if l != fmt.Sprintf("adm - change %d", change) {
				t.Errorf("out of order: %q, not change %d", l, change)
			}
			change++
			kept++
		case !strings.Contains(l, "not kept one by one"):
			kept++
		}
	}
	if change != 51 || kept+lostLines != taps {
		t.Errorf("%d changes, %d lines and %d counted as lost: not %d", change, kept, lostLines, taps)
	}
	if !strings.HasSuffix(lines[len(lines)-1], "- - 1 activity line was lost: the storage was too slow") {
		t.Errorf("last: %q", lines[len(lines)-1])
	}
	if a.Unsaved() {
		t.Error("Unsaved after all is written")
	}
	if err := a.TryRecord(AdminChange, "adm", "", "after"); err != nil {
		t.Errorf("after: %v", err)
	}
}

// An error the storage gives is known to the caller, as ever.
func TestStorageError(t *testing.T) {
	a := New(filepath.Join(t.TempDir(), "none", "audit.log"), 1<<20)
	if err := a.TryEvent("-", "", "x"); err == nil || errors.Is(err, ErrLate) {
		t.Errorf("no folder: %v", err)
	}
	if !a.Unsaved() {
		t.Error("Unsaved says nothing")
	}
}

// The count of the lost lines is not lost with a storage that gives errors: it is written once one is
// written again, and the writer does not try without end meanwhile.
func TestLostCountIsKept(t *testing.T) {
	a := New(filepath.Join(t.TempDir(), "audit.log"), 1<<20)
	gate := make(chan struct{})
	tries, full := 0, true
	a.queue.write = func(path string, max int64, line string) error {
		<-gate
		a.mu.Lock()
		tries++
		no := full
		a.mu.Unlock()
		if no {
			return errors.New("no space left")
		}
		return add(path, max, line)
	}
	a.Event("-", "", "first", Mark{})
	for range 1000 {
		a.Event("-", "", strings.Repeat("x", 100), Mark{})
	}
	a.mu.Lock()
	lost := a.queue.lost
	a.mu.Unlock()
	if lost == 0 {
		t.Fatal("nothing was lost")
	}
	close(gate)
	idle := func() {
		for i := 0; ; i++ {
			a.mu.Lock()
			busy, n := a.queue.busy, tries
			a.mu.Unlock()
			if !busy {
				return
			}
			if i > 1000 {
				t.Fatalf("the writer does not end: %d tries", n)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	idle()
	a.TryEvent("-", "", "still full")
	idle()
	if !a.Unsaved() {
		t.Error("Unsaved says nothing")
	}
	a.mu.Lock()
	full = false
	a.mu.Unlock()
	if err := a.TryEvent("-", "", "room again"); err != nil {
		t.Error(err)
	}
	idle()
	text, _ := Tail(a.path, 1<<20, "")
	if want := fmt.Sprintf(" - - %d activity lines were lost: the storage was too slow\n", lost); strings.Count(text, want) != 1 || strings.Count(text, "activity line") != 1 {
		t.Errorf("no %q in %s", want, text[max(0, len(text)-400):])
	}
}
