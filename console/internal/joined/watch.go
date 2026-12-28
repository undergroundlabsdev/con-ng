// SPDX-License-Identifier: GPL-2.0-only

package joined

import (
	"context"
	"time"
)

// Every is how often Watch looks. Times are counted in looks: a clock that steps changes nothing.
const (
	Every  = 10 * time.Second
	settle = 3   // looks in a row that agree: a cable moved to another port in between is no loss
	pause  = 360 // looks, an hour, between two alerts of one kind; what changes meanwhile is recorded only
)

// Watch tells when the joined sockets are down to one cable, and when they could not be joined.
type Watch struct {
	Files  Files
	Alert  func(text, detail string)
	Record func(text string)

	trouble string // told last; "" for none
	next    string // seen, and not told yet
	seen    int
	quiet   int // looks until the next alert may be told
	used    string
}

// Run looks until ctx ends.
func (w *Watch) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		w.look(w.Files.Read())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// trouble is what is wrong with it, "" for nothing.
func trouble(s State) string {
	switch {
	case s.Mode == "" || s.Busy:
		return ""
	case !s.Joined && s.Failed != "":
		return "eth0 and eth1 could not be bonded (" + s.Failed + "): eth0 is used alone"
	case !s.Joined:
		return ""
	}
	for _, k := range s.Sockets {
		if !k.Link {
			return "the " + Bond + " has one cable left: " + k.Name + " has no link"
		}
	}
	for _, k := range s.Sockets {
		switch k.Text {
		case notTried, notSince, justLink, beingTried:
			continue
		}
		if !k.Good {
			return "the " + Bond + " has one good cable: " + k.Name + ": " + k.Text
		}
	}
	return ""
}

func (w *Watch) look(s State) {
	if w.quiet > 0 {
		w.quiet--
	}
	if s.Busy {
		return
	}
	for _, k := range s.Sockets {
		if k.Used && k.Name != w.used {
			if w.used != "" {
				w.Record(Bond + ": " + k.Name + " is used now, no longer " + w.used)
			}
			w.used = k.Name
		}
	}
	if !s.Joined {
		w.used = ""
	}
	if s.Joined && !s.Sockets[0].Link && !s.Sockets[1].Link {
		return // the network is gone altogether: what was told stands until one is back
	}
	t := trouble(s)
	if t != w.next {
		w.next, w.seen = t, 0
	}
	if w.seen++; w.seen < settle || t == w.trouble {
		return
	}
	switch {
	case t == "" && s.Joined:
		w.Record("both members of the " + Bond + " work again")
	case t == "": // taken apart
	case w.quiet == 0:
		w.Alert(t, "")
		w.quiet = pause
	default:
		w.Record(t)
	}
	w.trouble = t
}
