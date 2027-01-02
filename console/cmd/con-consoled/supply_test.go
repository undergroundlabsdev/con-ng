// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"context"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/events"
)

// fakeSupplies writes the kernel's files of a unit with two AC supplies under root.
func fakeSupplies(t *testing.T, root, a, b string) {
	t.Helper()
	dir := filepath.Join(root, "sys/firmware/x15")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{"supplies": "ac", "supply_a_failed": a, "supply_b_failed": b} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// A supply that fails is one line in the activity record and one alert of the unit's own
// (port 0) in the ring, an event kind every mothership takes; so is its return.
func TestSupplyAlerts(t *testing.T) {
	root := t.TempDir()
	fakeSupplies(t, root, "0", "1")
	path := filepath.Join(t.TempDir(), "audit.log")
	record := audit.New(path, 256<<10)
	ring := events.NewRing(50)
	record.TapMarked = func(who, from, what string, m audit.Mark) {
		ring.Add(events.Event{Kind: events.Activity, Text: what})
	}
	w := newSupplyWatch(root, ring, record, log.New(io.Discard, "", 0).Printf)
	for i := 0; i < 6; i++ {
		w.Check()
	}
	fakeSupplies(t, root, "0", "0")
	for i := 0; i < 15; i++ { // 60 s without a bad read
		w.Check()
	}
	want := []string{"power supply B has failed or has no input power (found when the service started)", "power supply B is good again"}
	evs := all(t, ring)
	if len(evs) != 2 {
		t.Fatalf("%+v", evs)
	}
	rec, _ := audit.Tail(path, 10, "")
	for i, e := range evs {
		if e.Kind != events.Alert || e.Port != 0 || e.Level != "" || e.Text != want[i] {
			t.Errorf("event %d: %+v", i, e)
		}
		if strings.Count(rec, "ALERT: "+want[i]) != 1 {
			t.Errorf("the record: %q", rec)
		}
	}
}

// The service itself watches: a failure there at the start is in the record.
func TestServiceWatchesSupplies(t *testing.T) {
	root, state := t.TempDir(), stateDir(t, true)
	fakeSupplies(t, root, "1", "0")
	old := supplyEvery
	supplyEvery = 10 * time.Millisecond
	defer func() { supplyEvery = old }()
	ctx, stop := context.WithCancel(context.Background())
	ready, done := make(chan string, 1), make(chan error, 1)
	go func() {
		done <- run(ctx, config{state: state, listen: "127.0.0.1:0", sim: true, root: root}, io.Discard, ready)
	}()
	defer func() { stop(); <-done }()
	<-ready
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if rec, _ := audit.Tail(filepath.Join(state, "audit.log"), 20, ""); strings.Contains(rec, "ALERT: power supply A has failed") {
			return
		}
		if time.Now().After(end) {
			t.Fatal("the failure is not in the record")
		}
	}
}

// con-supply needs no state directory and no root: it reads the kernel's files.
func TestSupplyCommand(t *testing.T) {
	root := t.TempDir()
	fakeSupplies(t, root, "0", "1")
	var out bytes.Buffer
	if code, err := supplyCommand(root, nil, &out); err != nil || code != 2 {
		t.Fatalf("a failed supply: exit %d, %v", code, err)
	}
	if want := "power supplies: two AC supplies\n  supply A: ok\n  supply B: FAILED, or no input power\n"; out.String() != want {
		t.Errorf("%q, want %q", out.String(), want)
	}
	if code, err := supplyCommand(root, []string{"off"}, &out); err == nil || code != 1 {
		t.Errorf("an argument was taken: %d %v", code, err)
	}
	none := t.TempDir()
	for _, want := range []string{"power supplies: not known on this unit\n", "power supplies: this unit cannot tell their state\n"} {
		out.Reset()
		if code, _ := supplyCommand(none, nil, &out); code != 3 || out.String() != want {
			t.Errorf("exit %d, %q; want 3, %q", code, out.String(), want)
		}
		os.MkdirAll(filepath.Join(none, "etc"), 0o755) // then a board without any signal of its supply
		os.WriteFile(filepath.Join(none, "etc/con-ng-board"), []byte("make=Opengear\nmodel=ACM7004-2\n"), 0o644)
	}
	fakeSupplies(t, root, "0", "0")
	if code, _ := supplyCommand(root, nil, &out); code != 0 {
		t.Errorf("both good: exit %d, want 0", code)
	}
}
