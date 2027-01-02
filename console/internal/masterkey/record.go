// SPDX-License-Identifier: GPL-2.0-only

package masterkey

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
)

// The two places in the board flash, and the records in them (the design, section 2).
const (
	Places     = 2
	AreaSize   = 0x10000 // what is used of a place, whatever the chip's block
	SlotSize   = 512
	Slots      = AreaSize / SlotSize
	RecordSize = 448

	identitySize = 256
	keySize      = 96
	keepFree     = 16 // slots a repair leaves for factory resets
	tries        = 3  // slots tried in a place that does not take a record
)

var (
	mark    = []byte("con-ng was here\x00")
	keyMark = []byte("CONNGKEY")
)

// Flash is the two places, one after the other, AreaSize bytes each. Write programs: it
// clears bits, and never sets one.
type Flash interface {
	Read(place int, at int, b []byte) error
	Write(place int, at int, b []byte) error
}

// Eraser is the flash of a board whose places must be erased once, before the first record: the
// factory left them full of zeros (the ACM7000). Nothing but Prepare, for the unit's first key, erases.
type Eraser interface {
	Flash
	// Erase erases a place that holds nothing of use, and keeps a note of it until it is done.
	Erase(place int) error
	// Begun says whether such a note is there: the power went while this place was erased, and whatever
	// it holds is what that left.
	Begun(place int) bool
}

// Identity is what a record says of the unit.
type Identity struct {
	Make    byte // 1 Lantronix SLC, 2 Opengear
	UUID    [16]byte
	Born    uint64 // seconds since 1970; 0 if the clock was not set
	Version string
	Model   string
	MAC     [2][6]byte
}

func (id Identity) encode() []byte {
	b := make([]byte, identitySize)
	copy(b, mark)
	b[16], b[17] = 1, id.Make
	copy(b[24:40], id.UUID[:])
	binary.BigEndian.PutUint64(b[40:], id.Born)
	copy(b[48:80], id.Version)
	copy(b[80:112], id.Model)
	copy(b[112:118], id.MAC[0][:])
	copy(b[118:124], id.MAC[1][:])
	sum := sha512.Sum384(b[:208])
	copy(b[208:], sum[:])
	return b
}

func text(b []byte) string {
	b, _, _ = bytes.Cut(b, []byte{0})
	for i, c := range b { // it is shown to people
		if c < 0x20 || c > 0x7e {
			b[i] = '?'
		}
	}
	return string(b)
}

func decodeIdentity(b []byte) (id Identity, ok bool) {
	sum := sha512.Sum384(b[:208])
	if !bytes.Equal(b[:16], mark) || b[16] != 1 || !bytes.Equal(b[208:256], sum[:]) {
		return id, false
	}
	id.Make = b[17]
	copy(id.UUID[:], b[24:40])
	id.Born = binary.BigEndian.Uint64(b[40:])
	id.Version = text(bytes.Clone(b[48:80]))
	id.Model = text(bytes.Clone(b[80:112]))
	copy(id.MAC[0][:], b[112:118])
	copy(id.MAC[1][:], b[118:124])
	return id, true
}

func (k Key) encode() []byte {
	b := make([]byte, 0, keySize)
	b = append(append(append(b, keyMark...), k.Number[:]...), k.secret[:]...)
	sum := sha512.Sum384(b)
	return append(b, sum[:]...)
}

func decodeKey(b []byte) (k Key, ok bool) {
	sum := sha512.Sum384(b[:48])
	if !bytes.Equal(b[:8], keyMark) || !bytes.Equal(b[48:96], sum[:]) {
		return k, false
	}
	copy(k.Number[:], b[8:16])
	copy(k.secret[:], b[16:48])
	return k, true
}

// newKey makes a key of this generation. It waits until the kernel's generator is ready.
func newKey(generation uint16) Key {
	var k Key
	rand.Read(k.Number[:]) // never fails (Go 1.24)
	binary.BigEndian.PutUint16(k.Number[:], generation)
	rand.Read(k.secret[:])
	return k
}

type place struct {
	foreign  bool // begins with something that is not ours
	blank    bool // an Eraser's, to be erased before its first record: zeros, or an erase cut off
	unstable bool // two reads differed
	err      error
	data     []byte
	whole    map[Number]bool // keys with a whole record here
	next     int             // the first slot after the last used one
}

// Contents is what the two places hold.
type Contents struct {
	places [Places]place
	keys   []Key // the one in use first, by generation, then by address
	id     *Identity
	idRaw  []byte
}

func erased(b []byte) bool {
	for _, c := range b {
		if c != 0xff {
			return false
		}
	}
	return true
}

func zeros(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// ours is the driver's own rule (x15_kf_ours): the mark, or nothing but a part of it.
func ours(b []byte) bool {
	for i, c := range mark {
		if b[i]&c != c {
			return false
		}
	}
	return bytes.Equal(b[:len(mark)], mark) || erased(b[len(mark):])
}

// Read reads both places, twice. It never fails as a whole: a place that cannot be read is
// one without a key.
func Read(f Flash) *Contents {
	c := &Contents{}
	eraser, _ := f.(Eraser)
	for i := range c.places {
		p := &c.places[i]
		p.whole = map[Number]bool{}
		p.data = make([]byte, AreaSize)
		again := make([]byte, AreaSize)
		if p.err = f.Read(i, 0, p.data); p.err == nil {
			p.err = f.Read(i, 0, again)
		}
		if p.err != nil {
			continue
		}
		if eraser != nil && !bytes.Equal(p.data[:len(mark)], mark) && (zeros(p.data) || eraser.Begun(i)) {
			p.blank = true
			continue
		}
		p.foreign = !ours(p.data)
		for s := range Slots {
			b := p.data[s*SlotSize:][:SlotSize]
			same := bytes.Equal(b, again[s*SlotSize:][:SlotSize])
			if same && erased(b) {
				continue
			}
			p.next = s + 1
			if !same {
				p.unstable = true
				continue
			}
			id, idOK := decodeIdentity(b)
			k1, ok1 := decodeKey(b[identitySize:])
			k2, ok2 := decodeKey(b[identitySize+keySize:])
			if ok1 {
				c.add(k1)
			}
			if ok2 {
				c.add(k2)
			}
			if idOK && c.id == nil {
				c.id, c.idRaw = &id, bytes.Clone(b[:identitySize])
			}
			if idOK && ok1 && ok2 && k1 == k2 {
				p.whole[k1.Number] = true
			}
		}
		clear(again)
	}
	return c
}

func (c *Contents) add(k Key) {
	at := len(c.keys)
	for i, o := range c.keys {
		if o == k {
			return
		}
		if at == len(c.keys) && k.Number.Generation() > o.Number.Generation() {
			at = i
		}
	}
	c.keys = append(c.keys, Key{})
	copy(c.keys[at+1:], c.keys[at:])
	c.keys[at] = k
}

// Keys are the settings keys of every key found, the one in use first.
func (c *Contents) Keys() (Keys, error) {
	var ks Keys
	for _, k := range c.keys {
		d, err := k.Settings()
		if err != nil {
			return nil, err
		}
		ks = append(ks, d)
	}
	return ks, nil
}

// InUse is the number of the key in use.
func (c *Contents) InUse() (Number, bool) {
	if len(c.keys) == 0 {
		return Number{}, false
	}
	return c.keys[0].Number, true
}

// Identity is the first good one, or nil.
func (c *Contents) Identity() *Identity { return c.id }

// The states (the design, section 2).
const (
	OK       = "ok"
	Weak     = "weak"
	None     = "none"
	Lost     = "lost"
	Unusable = "unusable"
)

// unread says whether a place could not be read, or not twice the same: a key may be there.
func (c *Contents) unread() bool {
	for i := range c.places {
		if c.places[i].err != nil || c.places[i].unstable {
			return true
		}
	}
	return false
}

// State says how the unit stands, and why where that is not plain. sealed says whether
// anything is stored that was sealed.
func (c *Contents) State(sealed bool) (state, why string) {
	var faults [Places]string
	for i := range c.places {
		p := &c.places[i]
		switch {
		case p.err != nil:
			faults[i] = fmt.Sprintf("place %d cannot be read: %v", i+1, p.err)
		case p.foreign:
			faults[i] = fmt.Sprintf("place %d holds something that is not con-ng's", i+1)
		case p.unstable:
			faults[i] = fmt.Sprintf("place %d reads differently each time", i+1)
		}
	}
	for _, f := range faults {
		if f != "" && why != "" {
			why += "; "
		}
		why += f
	}
	if len(c.keys) > 0 {
		n := c.keys[0].Number
		for i := range c.places {
			if !c.places[i].whole[n] {
				if why == "" {
					why = fmt.Sprintf("place %d has no whole copy", i+1)
				}
				return Weak, why
			}
		}
		return OK, why
	}
	switch {
	case sealed && !c.unread():
		return Lost, why
	case why != "":
		return Unusable, why
	}
	return None, ""
}

var (
	errNoRoom   = errors.New("no erased place is left")
	errNotTaken = errors.New("the chip did not take the record")
)

// writeRecord puts a whole record into the place's next erased slot, and reads it back.
func (c *Contents) writeRecord(f Flash, at int, k Key, leave int) error {
	p := &c.places[at]
	switch {
	case p.err != nil:
		return p.err
	case p.blank:
		return errors.New("it was never erased")
	case p.foreign:
		return errors.New("it holds something that is not con-ng's")
	case p.unstable:
		return errors.New("it reads differently each time")
	}
	// The mark first, by itself: a chip that writes 32 bytes at once may be cut off with the bytes
	// after it done and the mark not, and the place would then not be known as ours. One that was cut
	// off is completed.
	if !bytes.Equal(p.data[:len(mark)], mark) {
		if err := f.Write(at, 0, mark); err != nil {
			return err
		}
		copy(p.data, mark)
	}
	rec := bytes.Join([][]byte{c.idRaw, k.encode(), k.encode()}, nil)
	defer clear(rec)
	var err error = errNoRoom
	for try := 0; try < tries && p.next+leave < Slots; try++ {
		off := p.next * SlotSize
		p.next++
		skip := 0
		if off == 0 {
			skip = len(mark)
		}
		if err = f.Write(at, off+skip, rec[skip:]); err != nil {
			continue
		}
		b := p.data[off:][:RecordSize]
		again := make([]byte, RecordSize)
		if err = f.Read(at, off, b); err == nil {
			err = f.Read(at, off, again)
		}
		if err == nil && (!bytes.Equal(b, rec) || !bytes.Equal(again, rec)) {
			err = errNotTaken
		}
		if err == nil {
			p.whole[k.Number] = true
			return nil
		}
	}
	return err
}

func (c *Contents) writeBoth(f Flash, k Key) error {
	var errs []error
	for i := range c.places {
		if err := c.writeRecord(f, i, k, 0); err != nil {
			errs = append(errs, fmt.Errorf("place %d: %w", i+1, err))
		}
	}
	return errors.Join(errs...)
}

// Blank says which places Prepare would erase.
func (c *Contents) Blank() (at []int) {
	for i := range c.places {
		if c.places[i].blank {
			at = append(at, i)
		}
	}
	return at
}

// Prepare erases, for a unit without a key, the places that Blank names, one after the other. Read is to
// be called again before Create. Nothing is erased where a key can be read, or anything unknown is.
func (c *Contents) Prepare(f Flash) error {
	if len(c.keys) > 0 {
		return errors.New("the unit has a master key")
	}
	if state, why := c.State(false); state != None {
		return errors.New(why)
	}
	for _, i := range c.Blank() {
		e, ok := f.(Eraser)
		if !ok {
			return errors.New("there is no way to erase on this unit")
		}
		if err := e.Erase(i); err != nil {
			return fmt.Errorf("place %d could not be erased: %w", i+1, err)
		}
	}
	return nil
}

// Holds says in a few words what a place holds.
func (c *Contents) Holds(place int) string {
	p := &c.places[place]
	switch {
	case p.err != nil:
		return "it cannot be read: " + p.err.Error()
	case p.blank && zeros(p.data):
		return "zeros, as the factory left it (con-key create erases it first)"
	case p.blank:
		return "what was left when the power went while it was erased (con-key create erases it again)"
	case p.foreign:
		return "something that is not con-ng's"
	case p.unstable:
		return "it reads differently each time"
	case erased(p.data):
		return "nothing: erased, and ready for a key"
	}
	if n, ok := c.InUse(); ok && p.whole[n] {
		return "the unit's master key"
	}
	return "con-ng's, but no whole copy of a key in use"
}

// Create makes the unit's first key, or a new one where the old is lost (the caller has
// asked). Both places must take it for anything to be sealed; State says how it went. No
// key is made where one can be read, nor on a chip with something else in either place.
func (c *Contents) Create(f Flash, id Identity) error {
	if len(c.keys) > 0 {
		return errors.New("the unit has a master key")
	}
	if state, why := c.State(false); state != None {
		return errors.New(why)
	}
	if c.idRaw == nil {
		if id.UUID == [16]byte{} {
			rand.Read(id.UUID[:])
			id.UUID[6] = id.UUID[6]&0x0f | 0x40 // a random UUID's version and variant
			id.UUID[8] = id.UUID[8]&0x3f | 0x80
		}
		c.idRaw = id.encode()
		c.id = &id
	}
	k := newKey(1)
	err := c.writeBoth(f, k)
	for i := range c.places {
		if c.places[i].whole[k.Number] {
			c.add(k)
			return err
		}
	}
	return err
}

// Repair gives a place without a whole record of the key in use a new one. done says
// whether anything was written.
func (c *Contents) Repair(f Flash) (done bool, err error) {
	if len(c.keys) == 0 {
		return false, nil
	}
	if c.idRaw == nil {
		return false, errors.New("no copy of the unit's identity can be read")
	}
	var errs []error
	for i := range c.places {
		if c.places[i].whole[c.keys[0].Number] {
			continue
		}
		if err := c.writeRecord(f, i, c.keys[0], keepFree); err != nil {
			errs = append(errs, fmt.Errorf("place %d: %w", i+1, err))
			continue
		}
		done = true
	}
	return done, errors.Join(errs...)
}

// Renew makes the next key (a factory reset): the new one in both places, then the old one
// zeroed. The caller has removed everything that was sealed. With an error the key in use may still be the old one: InUse
// says which.
func (c *Contents) Renew(f Flash) error {
	if len(c.keys) == 0 {
		return ErrNoKey
	}
	if c.idRaw == nil {
		return errors.New("no copy of the unit's identity can be read")
	}
	g := c.keys[0].Number.Generation()
	if g == 0xffff {
		return errors.New("no key number is left")
	}
	k := newKey(g + 1)
	err := c.writeBoth(f, k)
	if c.places[0].whole[k.Number] || c.places[1].whole[k.Number] {
		c.add(k)
		return errors.Join(err, c.ZeroOld(f, nil))
	}
	return err
}

// ZeroOld zeroes every key but the one in use, damaged ones too, unless one of them is
// named (something sealed with it is still there), or the one in use has no whole record.
func (c *Contents) ZeroOld(f Flash, named []Number) error {
	if len(c.keys) == 0 || (!c.places[0].whole[c.keys[0].Number] && !c.places[1].whole[c.keys[0].Number]) {
		return nil
	}
	use := c.keys[0]
	for _, n := range named {
		if n != use.Number {
			return nil
		}
	}
	var errs []error
	zero := make([]byte, 2*keySize)
	for i := range c.places {
		p := &c.places[i]
		if p.err != nil || p.foreign || p.unstable || p.blank {
			continue
		}
		for s := range p.next {
			b := p.data[s*SlotSize+identitySize:][:2*keySize]
			k1, ok1 := decodeKey(b)
			k2, ok2 := decodeKey(b[keySize:])
			if ok1 && k1 == use || ok2 && k2 == use || erased(b) || bytes.Equal(b, zero) {
				continue
			}
			err := f.Write(i, s*SlotSize+identitySize, zero)
			if err == nil {
				err = f.Read(i, s*SlotSize+identitySize, b)
			}
			if err == nil && !bytes.Equal(b, zero) {
				err = errors.New("the chip did not take the zeros")
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("place %d: an old key is not removed: %w", i+1, err))
				break
			}
		}
	}
	if len(errs) == 0 {
		c.keys = c.keys[:1]
	}
	return errors.Join(errs...)
}
