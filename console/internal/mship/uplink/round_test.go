// SPDX-License-Identifier: GPL-2.0-only

package uplink

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/mship/link"
)

// reserved reads a file of the link package's testdata/round/reserved: NAME, then what follows.
func reserved(t *testing.T, file string) [][2]string {
	t.Helper()
	b, err := os.ReadFile(roundFiles + "reserved/" + file)
	if err != nil {
		t.Fatal(err)
	}
	var out [][2]string
	for l := range strings.Lines(string(b)) {
		name, rest, _ := strings.Cut(strings.TrimSuffix(l, "\n"), "\t")
		out = append(out, [2]string{name, rest})
	}
	return out
}

const roundFiles = "../link/testdata/round/"

// What later designs will say is harmless to a unit that does not know them: a stream is
// refused in the words that say so, a message is ignored, and the link goes on.
func TestReservedFormsHarmless(t *testing.T) {
	x := startLinked(t, 0)
	for _, h := range reserved(t, "headers.txt") {
		if strings.HasPrefix(h[0], "control") {
			continue
		}
		c, err := x.l.sess.Open()
		if err != nil {
			t.Fatalf("%s: the link: %v", h[0], err)
		}
		c.Write([]byte(h[1] + "\n"))
		c.SetReadDeadline(time.Now().Add(wait))
		var ref *link.RefusedError
		if err := link.ReadAnswer(c); !errors.As(err, &ref) || ref.Reason != "unknown stream type" {
			t.Errorf("%s: %v", h[0], err)
		}
		c.Close()
	}
	for _, m := range reserved(t, "messages.txt") {
		if _, err := x.l.ctl.Write([]byte(m[1] + "\n")); err != nil {
			t.Fatalf("%s: %v", m[0], err)
		}
	}
	// It is the same link, and it answers.
	x.send(t, link.Msg{ID: 77, Op: "ports", User: "alice", Level: "use"})
	if m := nextOp(t, x.ms, "ports"); m.ID != 77 {
		t.Fatalf("answered %+v", m)
	}
}

// A frame of the kind that is reserved for logins, on a port's stream: what is in it is never in
// the unit's log, and the link and the other streams go on. (The console service, to which it
// is handed on like any frame, ends that stream: "a frame of unknown kind 5".)
func TestLoginFrameOnAPortStream(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	other, err := x.openPort(2, "bob", "use")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	s.next(t)
	for _, f := range reserved(t, "frames.txt") {
		h, _, _ := strings.Cut(f[1], "\t")
		raw, _ := hex.DecodeString(h)
		if raw[0] != link.FrameLogin {
			continue
		}
		c, err := x.openPort(1, "alice", "use")
		if err != nil {
			t.Fatalf("%s: %v", f[0], err)
		}
		s.next(t)
		c.Write(raw)
		link.WriteFrame(c, link.Frame{Kind: link.FrameEnd, Data: []byte("done")})
		s.end(t)
		c.Close()
	}
	x.r.logMu.Lock()
	for _, l := range x.r.logs {
		if strings.Contains(l, "operator1") || strings.Contains(l, "example\"") {
			t.Errorf("logged: %s", l)
		}
	}
	x.r.logMu.Unlock()
	x.send(t, link.Msg{ID: 78, Op: "ports", User: "alice", Level: "use"})
	nextOp(t, x.ms, "ports")
	link.WriteFrame(other, link.Frame{Kind: link.FrameEnd, Data: []byte("bye")})
	if why := s.end(t); why != "bye" {
		t.Fatalf("the other stream ended with %q", why)
	}
}

// The lines of this version, mothership's half, to a unit: none ends the link.
func TestRoundMessagesHarmless(t *testing.T) {
	x := startLinked(t, 0)
	b, err := os.ReadFile(roundFiles + "messages.txt")
	if err != nil {
		t.Fatal(err)
	}
	sent := 0
	for s := bufio.NewScanner(bytes.NewReader(b)); s.Scan(); sent++ {
		_, line, _ := strings.Cut(s.Text(), "\t")
		if _, err := x.l.ctl.Write([]byte(line + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	x.send(t, link.Msg{ID: 79, Op: "ports", User: "alice", Level: "use"})
	for {
		if m := nextOp(t, x.ms, "ports"); m.ID == 79 {
			break
		}
	}
	if sent < 20 {
		t.Fatalf("%d lines", sent)
	}
}
