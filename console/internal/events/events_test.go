// SPDX-License-Identifier: GPL-2.0-only

package events

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func fill(r *Ring, n int) {
	for i := 0; i < n; i++ {
		r.Add(Event{Kind: Service, Text: "x"})
	}
}

func next(t *testing.T, rd *Reader) Event {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	e, err := rd.Next(ctx)
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	return e
}

func TestRingWraps(t *testing.T) {
	r := NewRing(2000)
	fill(r, 2005)
	rd, f := r.Follow(r.Run(), 0)
	defer rd.Close()
	if f.First != 6 || f.Next != 2006 || f.Run != r.Run() {
		t.Fatalf("first = %+v", f)
	}
	if e := next(t, rd); e.Seq != 6 {
		t.Fatalf("seq = %d", e.Seq)
	}
	if len(r.Run()) != 16 {
		t.Fatalf("run = %q", r.Run())
	}
}

func TestFollowFrom(t *testing.T) {
	r := NewRing(2000)
	fill(r, 20)
	rd, f := r.Follow(r.Run(), 10)
	defer rd.Close()
	if f.First != 1 || f.Next != 21 {
		t.Fatalf("first = %+v", f)
	}
	if e := next(t, rd); e.Seq != 10 {
		t.Fatalf("seq = %d", e.Seq)
	}
	if e := next(t, rd); e.Seq != 11 {
		t.Fatalf("seq = %d", e.Seq)
	}
}

func TestFollowOtherRun(t *testing.T) {
	r := NewRing(2000)
	fill(r, 20)
	rd, _ := r.Follow("0000000000000000", 10)
	defer rd.Close()
	if e := next(t, rd); e.Seq != 1 {
		t.Fatalf("seq = %d", e.Seq)
	}
}

func TestFollowTooOld(t *testing.T) {
	r := NewRing(2000)
	fill(r, 2005)
	rd, f := r.Follow(r.Run(), 1)
	defer rd.Close()
	if f.First != 6 {
		t.Fatalf("first = %+v", f)
	}
	if e := next(t, rd); e.Seq != 6 {
		t.Fatalf("seq = %d", e.Seq)
	}
}

func TestFollowLive(t *testing.T) {
	r := NewRing(2000)
	rd, _ := r.Follow(r.Run(), 0)
	defer rd.Close()
	go func() {
		time.Sleep(50 * time.Millisecond)
		r.Add(Event{Kind: Alert, Port: 3, Text: "late"})
	}()
	e := next(t, rd)
	if e.Text != "late" || e.Seq != 1 {
		t.Fatalf("event = %+v", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := rd.Next(ctx); err != context.DeadlineExceeded {
		t.Fatalf("err = %v", err)
	}
}

func TestRingSlowReaderCut(t *testing.T) {
	r := NewRing(2000)
	rd, _ := r.Follow(r.Run(), 0)
	defer rd.Close()
	start := time.Now()
	fill(r, 2001)
	if _, err := rd.Next(context.Background()); err != ErrCut {
		t.Fatalf("err = %v", err)
	}
	r2 := NewRing(2000)
	rd2, _ := r2.Follow(r2.Run(), 0)
	defer rd2.Close()
	start = time.Now()
	fill(r2, 100000)
	if d := time.Since(start); d > time.Second {
		t.Fatalf("100000 adds took %v", d)
	}
	_ = start
}

func TestTextCleaned(t *testing.T) {
	r := NewRing(10)
	r.Add(Event{Kind: Alert, Text: "a\x00b\tc\r\nd\x7fe"})
	r.Add(Event{Kind: Alert, Text: strings.Repeat("y", 400)})
	r.Add(Event{Kind: Alert, Text: strings.Repeat("é", 200)})
	rd, _ := r.Follow(r.Run(), 0)
	defer rd.Close()
	if e := next(t, rd); e.Text != "a b c  d e" {
		t.Fatalf("text = %q", e.Text)
	}
	e := next(t, rd)
	if len(e.Text) != 300 || !strings.HasSuffix(e.Text, "...") {
		t.Fatalf("len = %d", len(e.Text))
	}
	e = next(t, rd)
	if len(e.Text) > 300 || !strings.HasSuffix(e.Text, "...") || strings.ContainsRune(e.Text, 0xFFFD) {
		t.Fatalf("text = %q", e.Text)
	}
}

func TestJSON(t *testing.T) {
	e := Event{Seq: 7, Time: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC), Kind: Ack, User: "bob", Count: 2, Text: "t"}
	b, _ := json.Marshal(e)
	want := `{"seq":7,"time":"2026-12-08T10:00:00Z","kind":"ack","user":"bob","text":"t","count":2}`
	if string(b) != want {
		t.Fatalf("got %s", b)
	}
	b, _ = json.Marshal(First{Run: "r", First: 1, Next: 2})
	if string(b) != `{"run":"r","first":1,"next":2}` {
		t.Fatalf("got %s", b)
	}
}
