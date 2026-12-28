// SPDX-License-Identifier: GPL-2.0-only

package uplink

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/unitdb"
)

// startRig runs the Opengear's con-uplink, written in C, where a test would run Go's: these
// tests are its specification. rig is the program console-c/tests/uplink/up_rig.c (make -C
// console-c BUILD=... .../up_rig), named by CON_UPLINK_RIG; tests/opengear/
// test_uplink_rig.sh runs them and says which are not for it. A test that moves the clock
// while the uplink runs, or changes more of its configuration than the uplink socket, is
// skipped.
func startRig(t *testing.T, rig, dir string, clock *fakeClock, socket string, set func(*config)) *runner {
	t.Helper()
	var c config // what set changes: the uplink socket and its wait are for the C program too
	if set != nil {
		set(&c)
	}
	manual := len(clock.manual)
	if clock.looks {
		manual--
	}
	if manual > 0 || c.now != nil || c.after != nil || c.controlWait != 0 || c.dialTimeout != 0 || c.stableAfter != 0 ||
		c.socket != "" || c.refusalEvery != 0 || c.dbStall != 0 || c.self != nil || c.peerUID != nil || c.presentAfter != 0 {
		t.Skip("not with the C con-uplink: the test drives the clock or the configuration")
	}
	r := &runner{t: t, statusPath: filepath.Join(t.TempDir(), "uplink.json"), clock: clock}
	sparing := "all"
	if refusalEvery >= 0 {
		sparing = "sparing"
	}
	stall := min(stallTimeout, eventWriteStall)
	if dbStall > 0 {
		stall = min(stall, dbStall)
	}
	cmd := exec.Command(rig, dir, r.statusPath, socket,
		strconv.FormatInt(clock.offset.Load()/int64(time.Second), 10), strconv.FormatInt(stall.Milliseconds(), 10), sparing,
		c.listen, strconv.FormatInt(c.askWait.Milliseconds(), 10))
	cmd.Env = os.Environ()
	if c.askPolicy { // of the tests' console service, not of the rig
		cmd.Env = append(cmd.Env, "UP_RIG_ASKS=yes")
	}
	cmd.Stderr = os.Stderr // the sanitizers'
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r.pid = cmd.Process.Pid
	clock.moved = func(offset time.Duration) { fmt.Fprintf(in, "%d\n", int64(offset/time.Second)) }
	read := make(chan struct{})
	go func() {
		defer close(read)
		for s := bufio.NewScanner(out); s.Scan(); {
			var ms int64
			if n, _ := fmt.Sscanf(s.Text(), "wait backoff %d", &ms); n == 1 {
				clock.after("backoff", time.Duration(ms)*time.Millisecond) // told, not waited for here
				continue
			}
			if s.Text() == "wait poll 10" {
				if clock.looks {
					clock.after("poll", 10*time.Millisecond)
				}
				continue
			}
			r.logf("%s", s.Text())
		}
	}()
	var once sync.Once
	r.stop = func() {
		once.Do(func() {
			cmd.Process.Signal(syscall.SIGTERM)
			late := time.AfterFunc(wait, func() { cmd.Process.Kill() })
			<-read
			if err := cmd.Wait(); err != nil {
				t.Errorf("the C con-uplink: %v", err)
			}
			late.Stop()
			if t.Failed() {
				r.logMu.Lock()
				defer r.logMu.Unlock()
				for _, l := range r.logs {
					t.Log("uplink: " + l)
				}
			}
		})
	}
	t.Cleanup(r.stop)
	return r
}

// The C con-uplink keeps a tag database of at most 160 KiB (console-c/src/tags.h): all of
// mothership's 1024 tags with ordinary comments fit. A longer one is refused in words that
// tell mothership not to send it again (linkserver's finalRefusal), the one held stays, and
// so does the link.
func TestRigTagsOverTheUnitsLimit(t *testing.T) {
	if os.Getenv("CON_UPLINK_RIG") == "" {
		t.Skip("for the C con-uplink")
	}
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	f := e.fake()
	pointAt(t, dir, f.addr)
	r := start(t, dir, newClock(0))
	var l *fakeLink
	select {
	case l = <-f.links:
	case <-time.After(wait):
		t.Fatal("the unit did not link to the fake mothership")
	}
	line := func(ver uint64, comment int) []byte {
		tg := link.TagDB{Version: ver, Generation: 1, Issued: time.Now().UTC()}
		for i := range 1024 {
			tg.TagList = append(tg.TagList, link.Tag{ID: uint16(i + 1), Name: fmt.Sprintf("tag-%04d", i), Color: "#c0392b",
				Comment: strings.Repeat("c", comment)})
		}
		s, err := unitdb.SignTags(e.ca, tg)
		if err != nil {
			t.Fatal(err)
		}
		return dbLine(t, &s)
	}
	good, long := line(2, 40), line(3, 128)
	if len(good) < 135<<10 || len(good) > 160<<10 || len(long) < 200<<10 {
		t.Fatalf("lines of %d and %d bytes", len(good), len(long))
	}
	if err := dbStreamOf(t, l, link.DBKindTags, good); err != nil {
		t.Fatalf("%d bytes: %v", len(good), err)
	}
	var ref *link.RefusedError
	err := dbStreamOf(t, l, link.DBKindTags, long)
	if !errors.As(err, &ref) || ref.Reason != "unreadable by this unit, which has room for 160 KiB: it is longer; the one held stays" {
		t.Fatalf("%d bytes: %v", len(long), err)
	}
	if tg, ok := readTags(t, e.ca, dir); !ok || tg.Version != 2 || len(tg.TagList) != 1024 {
		t.Fatalf("held: version %d, %d tags", tg.Version, len(tg.TagList))
	}
	// the next one is taken
	if err := dbStreamOf(t, l, link.DBKindTags, line(4, 10)); err != nil {
		t.Fatalf("after the refusal: %v", err)
	}
	r.waitStatus("tags version 4", func(s Status) bool { return s.TagsVersion == 4 })
}

// What no mothership says, in a message can to the unit: 60 KB of it, one word a thousand times,
// bytes that are no text, words of another type. It is ignored, and kept nowhere.
func TestRigCanOfNoSense(t *testing.T) {
	if os.Getenv("CON_UPLINK_RIG") == "" {
		t.Skip("for the C con-uplink")
	}
	x := startLinked(t, 0)
	for i := range 40 {
		for _, can := range []string{
			`["` + strings.Repeat("x", 60<<10) + `"]`,
			`["restart"` + strings.Repeat(`,"restart"`, 1000) + `]`,
			"[\"\xff\xfe\x80\"]", `{"restart":true}`, `7`, `null`,
		} {
			if _, err := x.l.ctl.Write([]byte(`{"id":0,"op":"can","can":` + can + "}\n")); err != nil {
				t.Fatal(err)
			}
		}
		x.send(t, link.Msg{ID: 100 + i, Op: "ports", User: "alice", Level: "use"})
		if m := nextOp(t, x.ms, "ports"); m.ID != 100+i {
			t.Fatalf("answered %+v", m)
		}
	}
}

// The certificate of mothership's CA lies beside the status, for the Opengear's console service, which
// cannot read con-uplink's folder.
func TestRigShowsTheCA(t *testing.T) {
	if os.Getenv("CON_UPLINK_RIG") == "" {
		t.Skip("for the C con-uplink")
	}
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	f := e.fake()
	pointAt(t, dir, f.addr)
	r := start(t, dir, newClock(0))
	select {
	case <-f.links:
	case <-time.After(wait):
		t.Fatal("no link")
	}
	p := filepath.Join(filepath.Dir(r.statusPath), "mothership-ca.der")
	b, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(b, e.ca.Cert().Raw) {
		t.Errorf("%d bytes, %v", len(b), err)
	}
	if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o644 {
		t.Errorf("%v %v", st, err)
	}
}
