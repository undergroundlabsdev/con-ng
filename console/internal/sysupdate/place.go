// SPDX-License-Identifier: GPL-2.0-only

package sysupdate

import "sync"

// Place is the one place for an update of the unit, the page's or a mothership's: who has it
// writes or restarts, everybody else is refused (ErrBusy).
type Place struct {
	mu   sync.Mutex
	last Progress
}

// Progress is what is under way there, or was last, as the page shows it.
type Progress struct {
	Busy  bool   `json:"busy"`
	Kind  string `json:"kind"` // "kernel", "rootfs", "restart"; "" for nothing yet
	Size  int64  `json:"size"`
	Sent  int64  `json:"sent"`
	Text  string `json:"text"`  // con-update's words when it was done
	Error string `json:"error"` // why it was not
}

// Begin takes the place; false if it is taken.
func (p *Place) Begin(kind string, size int64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.last.Busy {
		return false
	}
	p.last = Progress{Busy: true, Kind: kind, Size: size}
	return true
}

// Sent notes the bytes passed on.
func (p *Place) Sent(n int64) {
	p.mu.Lock()
	p.last.Sent = n
	p.mu.Unlock()
}

// End gives the place back.
func (p *Place) End(text string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.last.Busy, p.last.Text = false, text
	if err != nil {
		p.last.Error = err.Error()
	}
}

// Get is how it stands.
func (p *Place) Get() Progress {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.last
}
