// SPDX-License-Identifier: GPL-2.0-only

package msock

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/events"
	"con-ng/console/internal/mpolicy"
)

// sysRing is a ring holding what the unit records about its systems, marked as their
// writers mark them, among events about nothing of the kind.
func sysRing() *events.Ring {
	ring := events.NewRing(50)
	for _, e := range []events.Event{
		{Kind: events.Service, Text: "the service started"},
		{Kind: events.Activity, User: "alice", Text: "system NET-A defined: rtr, rtr.example, admin, key k1",
			System: 101, Safe: "system NET-A defined: rtr"},
		{Kind: events.Activity, User: "alice", Text: "key k1 made (ecdsa-p384, SHA256:x) by alice", UnitOnly: true},
		{Kind: events.Activity, User: "alice", Text: "user bob changed: role user, systems NET-A use",
			Plain: "user bob changed: role user"},
		{Kind: events.Alert, Port: 101, Text: "link down", System: 101},
		{Kind: events.Activity, Text: "system NET-A connected", System: 101, Safe: "system NET-A connected"},
		{Kind: events.Activity, Text: "system NET-A host key accepted: SHA256:abc", System: 101}, // no safe text
		{Kind: events.Activity, User: "alice", Text: "terminal on port 2"},
	} {
		ring.Add(e)
	}
	return ring
}

// sysEvents reads what an events request with systems (or without) gives: the texts of the
// events that come within the wait, in order.
func sysEvents(t *testing.T, f *fixture, withSystems bool, want int) []string {
	t.Helper()
	c, br, r := f.ask(t, map[string]any{"op": "events", "systems": withSystems})
	if !r.OK {
		t.Fatalf("refused: %s", r.Error)
	}
	var first events.First
	readLineOf(t, c, br, &first)
	var got []string
	for len(got) < want {
		var e events.Event
		readLineOf(t, c, br, &e)
		got = append(got, e.Text)
	}
	// nothing more comes
	c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if line, err := br.ReadBytes('\n'); err == nil {
		t.Fatalf("more: %s", line)
	}
	c.Close()
	return got
}

func setupEvents(t *testing.T, ring *events.Ring) *fixture {
	t.Helper()
	return setupWith(t, func(s *Server) {
		s.Events = ring
		s.Systems = defs{101: {N: 101, Name: "rtr", Host: "rtr.example", Username: "admin"}}
		s.SystemsPolicy = filepath.Join(filepath.Dir(s.Policy), mpolicy.SystemsFile)
	})
}

// The events stream gives a mothership what is about the unit's systems only when it
// knows systems and the unit's setting lets it see them: below manage without hosts, user
// names and key names; at manage in full. The key store's lines never go; a line naming
// systems without being about one goes without them to a mothership not let see them.
func TestEventsAboutSystems(t *testing.T) {
	notAllowed := []string{"the service started", "user bob changed: role user", "terminal on port 2"}
	// A system's alert is the device's text: no safe text, so not below manage.
	below := []string{"the service started", "system NET-A defined: rtr", "user bob changed: role user, systems NET-A use",
		"system NET-A connected", "terminal on port 2"}
	full := []string{"the service started", "system NET-A defined: rtr, rtr.example, admin, key k1",
		"user bob changed: role user, systems NET-A use", "link down", "system NET-A connected",
		"system NET-A host key accepted: SHA256:abc", "terminal on port 2"}
	for _, c := range []struct {
		name        string
		setting     string // "" for no file
		withSystems bool
		want        []string
	}{
		{"setting not set", "", true, notAllowed},
		{"setting none", "none", true, notAllowed},
		{"old mothership, setting use", "use", false, notAllowed},
		{"old mothership, setting manage", "manage", false, notAllowed},
		{"setting watch", "watch", true, below},
		{"setting use", "use", true, below},
		{"setting manage", "manage", true, full},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := setupEvents(t, sysRing())
			if c.setting != "" {
				if err := mpolicy.SaveSystems(f.srv.SystemsPolicy, c.setting); err != nil {
					t.Fatal(err)
				}
			}
			got := sysEvents(t, f, c.withSystems, len(c.want))
			if !slices.Equal(got, c.want) {
				t.Fatalf("got\n%q\nwant\n%q", got, c.want)
			}
			for _, g := range got {
				if strings.Contains(g, "key k1 made") {
					t.Fatal("a key store line went out")
				}
			}
		})
	}
}

// The mark is not trusted alone: an event whose Port is a system's number is about that
// system whatever its writer marked (a writer that forgot the mark leaks nothing): not sent
// to a mothership not let see systems, and below manage only with a safe text.
func TestEventsWithASystemsPortWithoutAMark(t *testing.T) {
	mk := func() *events.Ring {
		ring := events.NewRing(20)
		ring.Add(events.Event{Kind: events.Alert, Port: 102, Text: "%LINK-DOWN rtr.example"})                             // no mark, no safe text
		ring.Add(events.Event{Kind: events.Activity, Port: 103, Text: "x admin@h", Safe: "x"})                            // no System, a safe text
		ring.Add(events.Event{Kind: events.Ack, Port: 104, Text: "acknowledged 2 alerts", Safe: "acknowledged 2 alerts"}) // as acks are written
		ring.Add(events.Event{Kind: events.Alert, Port: 3, Text: "serial"})
		return ring
	}
	for _, c := range []struct {
		setting     string
		withSystems bool
		want        []string
	}{
		{"manage", false, []string{"serial"}},
		{"none", true, []string{"serial"}},
		{"watch", true, []string{"x", "acknowledged 2 alerts", "serial"}},
		{"use", true, []string{"x", "acknowledged 2 alerts", "serial"}},
		{"manage", true, []string{"%LINK-DOWN rtr.example", "x admin@h", "acknowledged 2 alerts", "serial"}},
	} {
		f := setupEvents(t, mk())
		mpolicy.SaveSystems(f.srv.SystemsPolicy, c.setting)
		if got := sysEvents(t, f, c.withSystems, len(c.want)); !slices.Equal(got, c.want) {
			t.Errorf("%s, systems %v: got %q, want %q", c.setting, c.withSystems, got, c.want)
		}
	}
}

// Events added while the stream is open are filtered as the ring's replay is; a change of
// the setting is followed.
func TestEventsAboutSystemsLive(t *testing.T) {
	ring := events.NewRing(50)
	f := setupEvents(t, ring)
	if err := mpolicy.SaveSystems(f.srv.SystemsPolicy, "watch"); err != nil {
		t.Fatal(err)
	}
	f.srv.Recheck = 20 * time.Millisecond
	c, br, r := f.ask(t, map[string]any{"op": "events", "systems": true})
	if !r.OK {
		t.Fatal(r.Error)
	}
	var first events.First
	readLineOf(t, c, br, &first)
	ring.Add(events.Event{Kind: events.Activity, Text: "system NET-A connection closed: admin@rtr.example: Permission denied (password).",
		System: 101, Safe: "system NET-A connection closed"})
	ring.Add(events.Event{Kind: events.Activity, Text: "key k2 removed", UnitOnly: true})
	ring.Add(events.Event{Kind: events.Activity, Text: "one"})
	var e events.Event
	readLineOf(t, c, br, &e)
	if e.Text != "system NET-A connection closed" {
		t.Fatalf("got %+v", e)
	}
	readLineOf(t, c, br, &e)
	if e.Text != "one" {
		t.Fatalf("got %+v", e)
	}
	if err := mpolicy.SaveSystems(f.srv.SystemsPolicy, "none"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	ring.Add(events.Event{Kind: events.Activity, Text: "system NET-A connected", System: 101})
	ring.Add(events.Event{Kind: events.Activity, Text: "two"})
	readLineOf(t, c, br, &e)
	if e.Text != "two" {
		t.Fatalf("after the setting went to none: %+v", e)
	}
}
