// SPDX-License-Identifier: GPL-2.0-only

package heldbody

import (
	"errors"
	"testing"
)

// The bound over all senders holds beside each one's own.
func TestPool(t *testing.T) {
	no := func() error { return errors.New("cannot be ended") }
	p := Pool{Total: 10, Share: 6}
	take := func(who string, n int64) (*body, bool) { return p.take(who, n, no) }
	a, ok := take("a", 6)
	_, more := take("a", 1)
	_, b := take("b", 4)
	_, c := take("c", 1)
	if !ok || more || !b || c {
		t.Errorf("%+v", p.by)
	}
	p.give(a)
	if _, ok := take("c", 6); !ok || p.all != 10 || len(p.by) != 2 {
		t.Errorf("%+v", p.by)
	}

	// One that Yields: the oldest that can be ended goes, of the same sender if it is that
	// one's share that is full; not one that is here whole.
	ended := ""
	p = Pool{Total: 4, Share: 2, Yields: true}
	hold := func(who, name string) *body {
		t.Helper()
		b, ok := p.take(who, 1, func() error { ended += name; return nil })
		if !ok {
			t.Fatalf("no room for %s", name)
		}
		return b
	}
	a1, _, b1, _ := hold("a", "1"), hold("a", "2"), hold("b", "3"), hold("b", "4")
	if !p.here(a1) {
		t.Error("ended for nothing")
	}
	hold("b", "5") // for 3
	hold("c", "6") // for 2
	if ended != "32" || p.here(b1) || p.all != 4 {
		t.Errorf("ended %q, %+v", ended, p.by)
	}
	p.give(b1)
	p.give(a1)
	if p.all != 3 || p.by["a"] != 0 {
		t.Errorf("%d held, %+v", p.all, p.by)
	}
}
