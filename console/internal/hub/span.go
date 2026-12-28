// SPDX-License-Identifier: GPL-2.0-only

package hub

// Positions in what the device sent: a count of its bytes since the start. The alert snapshots
// (package snapshot) are taken from the scrollback by them.

// maxGaps is the most stretches a hub knows in which its output was not to be kept; with more, the
// two oldest become one with what was between them.
const maxGaps = 8

// gap is a stretch that no snapshot may hold: the port's log was off, or (from == to) the port
// became another device's there.
type gap struct{ from, to uint64 }

// forever is the end of a gap that goes on.
const forever = ^uint64(0)

// Pos is how many bytes the device has sent. It takes no lock, so a Logger may ask it: during
// Data it is where that piece begins.
func (h *Hub) Pos() uint64 { return h.pos.Load() }

// Logged says whether the port's log is on in its settings (a new hub's is off), whether there is
// a storage for it or not: where it is off nothing of the port's output is kept.
func (h *Hub) Logged(on bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	last := len(h.gaps) - 1
	off := last >= 0 && h.gaps[last].to == forever
	switch {
	case on && off:
		h.gaps[last].to = h.bytesIn
	case !on && !off:
		h.addGap(gap{h.bytesIn, forever})
	}
}

// addGap is called with h.mu held.
func (h *Hub) addGap(g gap) {
	if len(h.gaps) == maxGaps {
		h.gaps[1].from = h.gaps[0].from
		h.gaps = append(h.gaps[:0], h.gaps[1:]...)
	}
	h.gaps = append(h.gaps, g)
}

// cut is where the port became another device's. Called with h.mu held.
func (h *Hub) cut() {
	if last := len(h.gaps) - 1; last < 0 || h.gaps[last].to != forever {
		h.addGap(gap{h.bytesIn, h.bytesIn})
	}
}

// Span is how things are with a port for a snapshot of what stands at a position.
type Span struct {
	Kept     bool   // the position may be kept
	From, To uint64 // and what is around it: nothing before From, nothing from To on
	Over     bool   // To is where it ended (else: To is how far the device has come)
	Off      bool   // the port is turned off now
	Open     bool   // the port is open now
	OpenedAt uint64 // where it was opened last
}

// Span is for the position at.
func (h *Hub) Span(at uint64) Span {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := Span{Kept: true, To: h.bytesIn, Off: h.off, Open: h.port != nil, OpenedAt: h.openedAt}
	for _, g := range h.gaps {
		switch {
		case g.to <= at:
			s.From = g.to
		case g.from <= at:
			s.Kept = false
			return s
		default:
			s.To, s.Over = g.from, true
			return s
		}
	}
	return s
}

// ReadAt copies what the device sent from position at on, as far as it is still in the scrollback:
// n bytes, after skipping lost that are no more.
func (h *Hub) ReadAt(buf []byte, at uint64) (n int, lost uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if at >= h.bytesIn {
		return 0, 0
	}
	first := h.bytesIn - uint64(len(h.sb))
	if at < first {
		lost, at = first-at, first
	}
	return copy(buf, h.sb[at-first:]), lost
}
