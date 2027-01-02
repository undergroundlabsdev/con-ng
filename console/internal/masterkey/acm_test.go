// SPDX-License-Identifier: GPL-2.0-only

package masterkey

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// spi is the ACM7000's chip behind its driver: a program clears bits of up to a page at once, an erase
// sets a whole place, and a power cut leaves either of them half done, in any bits. The notes
// of an erase are on the unit's own flash, and a cut can fall before and after each.
type spi struct {
	b     [Places][]byte
	note  [Places]bool
	left  int // steps until the power goes; -1: never
	off   bool
	steps int
	rnd   *rand.Rand
}

func newSpi(fill byte) *spi {
	n := &spi{left: -1, rnd: rand.New(rand.NewPCG(1, 2))}
	for i := range n.b {
		n.b[i] = bytes.Repeat([]byte{fill}, AreaSize)
	}
	return n
}

// step says whether the power goes in this step.
func (n *spi) step() bool {
	n.steps++
	if n.left == 0 {
		n.off = true
		return true
	}
	n.left--
	return false
}

func (n *spi) Read(p, at int, b []byte) error {
	if n.off {
		return errOff
	}
	copy(b, n.b[p][at:])
	return nil
}

func (n *spi) Write(p, at int, b []byte) error {
	if !ours(n.b[p]) { // the driver's: erased, con-ng's mark, or the mark begun
		return errors.New("refused")
	}
	for len(b) > 0 {
		k := min(len(b), 256-at%256)
		if n.off {
			return errOff
		}
		cut := n.step()
		for i := range b[:k] {
			if old := n.b[p][at+i]; old&b[i] != b[i] {
				return errors.New("in use")
			} else if cut {
				n.b[p][at+i] = b[i] | old&byte(n.rnd.Uint32())
			} else {
				n.b[p][at+i] = b[i]
			}
		}
		if cut {
			return errOff
		}
		at, b = at+k, b[k:]
	}
	return nil
}

func (n *spi) Begun(p int) bool { return n.note[p] }
func (n *spi) Erase(p int) error {
	if n.off {
		return errOff
	}
	if bytes.Equal(n.b[p][:len(mark)], mark) {
		panic("a place with con-ng's mark is erased")
	}
	if !n.note[p] && !zeros(n.b[p]) {
		panic("something unknown is erased")
	}
	if n.step() {
		return errOff
	}
	n.note[p] = true
	if n.step() {
		for i := range n.b[p] {
			n.b[p][i] |= byte(n.rnd.Uint32())
		}
		return errOff
	}
	for i := range n.b[p] {
		n.b[p][i] = 0xff
	}
	if n.step() {
		return errOff
	}
	n.note[p] = false
	return nil
}

func (n *spi) start() *Contents { n.off, n.left = false, -1; return Read(n) }

// make is con-key create.
func (n *spi) make(c *Contents) error {
	if err := c.Prepare(n); err != nil {
		return err
	}
	if c = Read(n); len(c.Blank()) > 0 {
		return errors.New("still not erased")
	}
	return c.Create(n, Identity{Make: 2, Model: "Opengear ACM7004-2"})
}

func TestACMFirstKey(t *testing.T) {
	n := newSpi(0)
	c := n.start()
	state(t, c, false, None)
	state(t, c, true, Lost)
	if got := c.Blank(); len(got) != 2 || !strings.Contains(c.Holds(0), "zeros") {
		t.Fatal(got, c.Holds(0))
	}
	if err := c.Create(n, Identity{}); err == nil {
		t.Fatal("written over zeros")
	}
	// A start, and a reset of a unit without a key: nothing is sent.
	c.Repair(n)
	if n.steps != 0 {
		t.Fatal("the chip was written or erased by itself")
	}
	if err := n.make(c); err != nil {
		t.Fatal(err)
	}
	c = n.start()
	state(t, c, true, OK)
	if id := c.Identity(); id.Make != 2 || c.Holds(0) != "the unit's master key" || c.Holds(1) != c.Holds(0) {
		t.Fatal(id, c.Holds(0), c.Holds(1))
	}
	if err := c.Prepare(n); err == nil {
		t.Fatal("erased with a key there")
	}
	// Something else in a place: it stays.
	n = newSpi(0)
	n.b[1][5000] = 7
	c = n.start()
	if len(c.Blank()) != 1 || !strings.Contains(c.Holds(1), "not con-ng's") {
		t.Fatal(c.Blank(), c.Holds(1))
	}
	before := bytes.Clone(n.b[1])
	n.make(c)
	if !bytes.Equal(n.b[1], before) {
		t.Fatal("somebody's place was changed")
	}
	// On the SLC zeros are what they were: not con-ng's, and nothing to erase.
	s := newNor()
	clear(s.b[0])
	if c := s.start(); len(c.Blank()) != 0 || !c.places[0].foreign {
		t.Fatal("zeros on an SLC are taken for a place to erase")
	}
}

// The power goes in each step of create and of a factory reset's new key, several times over with other bits.
func TestACMCuts(t *testing.T) {
	whole := newSpi(0)
	if err := whole.make(whole.start()); err != nil {
		t.Fatal(err)
	}
	cuts, again := 0, 0
	for seed := range uint64(40) {
		for at := range whole.steps {
			n := newSpi(0)
			n.rnd = rand.New(rand.NewPCG(seed, uint64(at)))
			c := n.start()
			n.left = at
			if err := n.make(c); err == nil {
				t.Fatalf("cut %d: no cut", at)
			}
			cuts++
			c = n.start()
			s, why := c.State(false)
			switch s {
			case None: // and it can be run again, with a second cut on the way
				again++
				n.left = int(n.rnd.Uint32N(uint32(whole.steps)))
				n.make(c)
				if c = n.start(); len(c.keys) == 0 {
					if err := n.make(c); err != nil {
						t.Fatalf("seed %d, cut %d: create again: %v; %s; %s", seed, at, err, c.Holds(0), c.Holds(1))
					}
				}
			case OK, Weak:
			default:
				t.Fatalf("seed %d, cut %d: %s (%s); %s; %s", seed, at, s, why, c.Holds(0), c.Holds(1))
			}
			c = n.start()
			key := c.keys[0]
			c.Repair(n)
			if c = n.start(); len(c.keys) == 0 || c.keys[0] != key {
				t.Fatalf("seed %d, cut %d: another key after the repair", seed, at)
			}
		}
	}
	// A new key, in a factory reset: the old one or the new one, never none.
	made := newSpi(0)
	made.make(made.start())
	old := made.start().keys[0]
	for seed := range uint64(40) {
		for at := 0; ; at++ {
			n := newSpi(0)
			n.b = [Places][]byte{bytes.Clone(made.b[0]), bytes.Clone(made.b[1])}
			n.rnd = rand.New(rand.NewPCG(seed, uint64(at)))
			c := n.start()
			n.left = at
			err := c.Renew(n)
			if !n.off {
				if err != nil {
					t.Fatal(err)
				}
				if c = n.start(); c.keys[0] == old {
					t.Fatal("the old key after a reset")
				}
				break
			}
			cuts++
			c = n.start()
			if s, why := c.State(true); s != OK && s != Weak {
				t.Fatalf("seed %d, cut %d of a reset: %s (%s)", seed, at, s, why)
			}
			if err := c.Renew(n); err != nil {
				t.Fatalf("seed %d, cut %d of a reset: again: %v", seed, at, err)
			}
		}
	}
	if again == 0 {
		t.Fatal("no cut left the unit without a key")
	}
	t.Logf("%d cuts; after %d the unit had no key yet, and create was run again", cuts, again)
}

// The note on the unit's own flash, with a file for the chip.
func TestACMDeviceNote(t *testing.T) {
	d := t.TempDir()
	dev, note := filepath.Join(d, "flash"), filepath.Join(d, "key-erase")
	os.WriteFile(dev, make([]byte, Places*AreaSize), 0o600)
	open := func(note, unit string) *ACMDevice {
		a, err := OpenACM(dev, note, unit, true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.Close() })
		return a
	}
	if err := open("", "02:00:00:00:00:01").Erase(0); err == nil {
		t.Fatal("erased by a system that runs from RAM")
	}
	if err := open(note, "").Erase(0); err == nil {
		t.Fatal("erased without knowing the unit")
	}
	os.Remove(note)
	a := open(note, "02:00:00:00:00:01")
	// Cut off in the middle: rubbish, and the note.
	os.WriteFile(note, a.noteText(1), 0o600)
	f, _ := os.OpenFile(dev, os.O_RDWR, 0)
	f.WriteAt([]byte{0x80, 1, 2, 3}, AreaSize+77)
	f.Close()
	if c := Read(a); len(c.Blank()) != 2 || a.Begun(0) || !a.Begun(1) {
		t.Fatal(c.Blank())
	}
	if c := Read(open(note, "02:00:00:00:00:99")); len(c.Blank()) != 1 || !c.places[1].foreign {
		t.Fatal("another unit's note is believed")
	}
	if err := Read(a).Prepare(a); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(note); !os.IsNotExist(err) {
		t.Fatal("the note stays", err)
	}
	if b, _ := os.ReadFile(dev); !erased(b) {
		t.Fatal("not erased")
	}
}
