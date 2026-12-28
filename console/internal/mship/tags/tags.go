// SPDX-License-Identifier: GPL-2.0-only

// Package tags is mothership's tag database (design 10): the tags, the tags each device's
// ports carry, and constellations, the saved selections of ports by their tags (design
// 10.1). Who may change what is decided with package rights:
//
//   - Root's admins create, edit and delete tags;
//   - admins of a device's branch (rights flow down, so Root's too) set its ports' tags;
//     a unit's own request (SetPortTagsFromUnit) is taken without mothership's check, since
//     the unit checked its own rights;
//   - Root's admins create, edit and delete any constellation; a branch's admins those
//     scoped to a branch they administer. A constellation grants nothing (MatchingPorts).
//
// Every change to the tags raises Meta.TagDBVersion (the tag database, the same for every
// unit), and every change to the port tags Meta.UnitDBVersion (the units' databases), in
// the same update; constellations are in neither.
package tags

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/unitid"
)

// The limits of design 10 and 10.1.
const (
	MaxTags         = 1024
	MaxName         = 64  // characters
	MaxNameBytes    = 256 // bytes of UTF-8
	MaxComment      = 128
	MaxCommentBytes = 512
	MaxOnPort       = 8 // owner, 2026-12-07 (was 16)
	// MaxPort is the highest port number (three I/O boards of 16, as auth.MaxPorts).
	MaxPort = 48

	// A constellation's name and note have a branch's limits (design 10.1).
	maxConstName = 100
	maxConstNote = 2000
)

var (
	ErrTooMany          = errors.New("tags: there are already 1024 tags, the most there can be")
	ErrBadName          = errors.New("tags: the name is not allowed")
	ErrNameTaken        = errors.New("tags: a tag of that name already exists")
	ErrBadColor         = errors.New("tags: the colour must be #rrggbb")
	ErrBadComment       = errors.New("tags: the comment is not allowed")
	ErrTooManyOnPort    = fmt.Errorf("tags: a port carries at most %d tags", MaxOnPort)
	ErrNoTag            = errors.New("tags: the tag does not exist")
	ErrNoRights         = errors.New("tags: not allowed (administrator rights are needed)")
	ErrNoConstellation  = errors.New("tags: the constellation does not exist")
	ErrNoDevice         = errors.New("tags: the device does not exist")
	ErrNoPort           = errors.New("tags: there is no such port")
	ErrBadConstellation = errors.New("tags: the constellation is not valid")
)

// sentinels are the refusals above, each also given as it is.
var sentinels = []error{ErrTooMany, ErrBadName, ErrNameTaken, ErrBadColor, ErrBadComment, ErrTooManyOnPort,
	ErrNoTag, ErrNoRights, ErrNoConstellation, ErrNoDevice, ErrNoPort, ErrBadConstellation}

// Message gives the reason of one of this package's refusals, for the person who asked it
// (without the "tags: " before it), and false for any other error (a store's, say), whose
// text is not for them. A refusal wrapped in another error gives its own reason only.
func Message(err error) (string, bool) {
	var r *refusal
	if errors.As(err, &r) {
		return strings.TrimPrefix(r.msg, "tags: "), true
	}
	for _, s := range sentinels {
		if err == s {
			return strings.TrimPrefix(s.Error(), "tags: "), true
		}
	}
	return "", false
}

// refusal is an error with its own message that errors.Is matches to one of the Err
// values above.
type refusal struct {
	kind error
	msg  string
}

func (r *refusal) Error() string { return r.msg }
func (r *refusal) Unwrap() error { return r.kind }

func refuse(kind error, format string, a ...any) error {
	return &refusal{kind, "tags: " + fmt.Sprintf(format, a...)}
}

// zwj, the zero-width joiner, is the one format character a tag's text may hold: it
// joins emoji (🏳️‍🌈) and can neither reverse text nor break a line.
const zwj = '\u200D'

var colorRE = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// text checks a name or comment: valid UTF-8, no control characters (nor line or
// paragraph separators, nor invisible format characters such as bidi overrides: the
// text reaches every unit's panel and command line), at most maxChars
// characters and maxBytes bytes. The bytes are checked first, so that a name of few
// characters made of many code points (emoji with a skin tone, say) is told the limit
// that refuses it. what is "name" or "comment".
func text(s, what string, maxChars, maxBytes int, kind error) error {
	if !utf8.ValidString(s) {
		return refuse(kind, "the %s is not valid UTF-8", what)
	}
	if len(s) > maxBytes {
		return refuse(kind, "a tag's %s is at most %d bytes (it is %d)", what, maxBytes, len(s))
	}
	if n := utf8.RuneCountInString(s); n > maxChars {
		return refuse(kind, "a tag's %s is at most %d characters (it is %d)", what, maxChars, n)
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp) || (unicode.Is(unicode.Cf, r) && r != zwj) {
			return refuse(kind, "a tag's %s has no control, separator or invisible formatting characters (U+%04X)", what, r)
		}
	}
	return nil
}

func color(c string) (string, error) {
	if !colorRE.MatchString(c) {
		return "", ErrBadColor
	}
	return strings.ToLower(c), nil
}

// clean checks a tag's fields and returns them as stored.
func clean(name, colour, comment string) (store.Tag, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return store.Tag{}, refuse(ErrBadName, "a tag needs a name")
	}
	if err := text(name, "name", MaxName, MaxNameBytes, ErrBadName); err != nil {
		return store.Tag{}, err
	}
	c, err := color(colour)
	if err != nil {
		return store.Tag{}, err
	}
	if err := text(comment, "comment", MaxComment, MaxCommentBytes, ErrBadComment); err != nil {
		return store.Tag{}, err
	}
	return store.Tag{Name: name, Color: c, Comment: comment}, nil
}

func needRootAdmin(v *store.View, by string) error {
	if rights.LevelOn(v, by, v.Meta().RootID) != rights.Admin {
		return ErrNoRights
	}
	return nil
}

// nameTaken tells whether another tag than self has the name, ignoring case.
func nameTaken(v *store.View, name string, self uint16) bool {
	for _, t := range v.Tags() {
		if t.ID != self && strings.EqualFold(t.Name, name) {
			return true
		}
	}
	return false
}

func raiseUnitDB(tx *store.Tx, m store.Meta) error {
	m.UnitDBVersion++
	return tx.Put(m)
}

func raiseTagDB(tx *store.Tx, m store.Meta) error {
	m.TagDBVersion++
	return tx.Put(m)
}

// Create makes a tag (Root's admins only) and returns its id: the next id after the last
// one issued that is not in use, wrapping after 65535 (design 10).
func Create(db *store.DB, by, name, colour, comment string) (uint16, error) {
	var id uint16
	err := db.Update(by, func(tx *store.Tx) error {
		if err := needRootAdmin(&tx.View, by); err != nil {
			return err
		}
		var err error
		id, err = CreateTx(tx, name, colour, comment)
		return err
	})
	if err != nil {
		return 0, err
	}
	return id, nil
}

// CreateTx makes a tag as a part of a change the caller makes, checked as Create checks it
// but with no check of who acts: for mothership's own command line, whose user is trusted
// as Root's admins are.
func CreateTx(tx *store.Tx, name, colour, comment string) (uint16, error) {
	t, err := clean(name, colour, comment)
	if err != nil {
		return 0, err
	}
	all := tx.Tags()
	if len(all) >= MaxTags {
		return 0, ErrTooMany
	}
	if nameTaken(&tx.View, t.Name, 0) {
		return 0, refuse(ErrNameTaken, "a tag named %q already exists", t.Name)
	}
	used := make(map[uint16]bool, len(all))
	for _, x := range all {
		used[x.ID] = true
	}
	m := tx.Meta()
	next := m.NextTagID
	if next == 0 {
		next = 1
	}
	for used[next] { // ends: at most 1024 of 65535 ids are in use
		next++
		if next == 0 {
			next = 1
		}
	}
	t.ID = next
	if err := tx.Put(t); err != nil {
		return 0, err
	}
	m.NextTagID = next + 1 // 0 after 65535: the search starts again at 1
	return next, raiseTagDB(tx, m)
}

// Edit renames, recolours and re-comments a tag (Root's admins only). Every port keeps it.
func Edit(db *store.DB, by string, id uint16, name, colour, comment string) error {
	return db.Update(by, func(tx *store.Tx) error {
		if err := needRootAdmin(&tx.View, by); err != nil {
			return err
		}
		old, ok := tx.Tag(id)
		if !ok {
			return ErrNoTag
		}
		t, err := clean(name, colour, comment)
		if err != nil {
			return err
		}
		if nameTaken(&tx.View, t.Name, id) {
			return refuse(ErrNameTaken, "a tag named %q already exists", t.Name)
		}
		t.ID = id
		if t == old {
			return nil
		}
		if err := tx.Put(t); err != nil {
			return err
		}
		return raiseTagDB(tx, tx.Meta())
	})
}

// Delete removes a tag (Root's admins only), and in the same update removes it from every
// device's ports and every constellation's rule.
func Delete(db *store.DB, by string, id uint16) error {
	return db.Update(by, func(tx *store.Tx) error {
		if err := needRootAdmin(&tx.View, by); err != nil {
			return err
		}
		return DeleteTx(tx, id)
	})
}

// DeleteTx is Delete as a part of a change the caller makes, with no check of who acts
// (mothership's own command line, as CreateTx). The units' databases change only if a
// port carried the tag.
func DeleteTx(tx *store.Tx, id uint16) error {
	if _, ok := tx.Tag(id); !ok {
		return ErrNoTag
	}
	if err := tx.Delete(store.KindTag, store.TagKey(id)); err != nil {
		return err
	}
	ports := false
	for _, d := range tx.Devices() {
		changed := false
		for port, ids := range d.PortTags {
			if !slices.Contains(ids, id) {
				continue
			}
			changed = true
			if rest := slices.DeleteFunc(ids, func(x uint16) bool { return x == id }); len(rest) > 0 {
				d.PortTags[port] = rest
			} else {
				delete(d.PortTags, port)
			}
		}
		usb := false
		for i := range d.USB {
			if n := len(d.USB[i].Tags); n > 0 {
				d.USB[i].Tags = slices.DeleteFunc(d.USB[i].Tags, func(x uint16) bool { return x == id })
				usb = usb || len(d.USB[i].Tags) < n
			}
		}
		if !changed && !usb {
			continue
		}
		ports = ports || changed
		if len(d.PortTags) == 0 {
			d.PortTags = nil
		}
		d.USB = usbTagged(d.USB)
		if err := tx.Put(d); err != nil {
			return err
		}
	}
	for _, c := range tx.Constellations() {
		if !slices.Contains(c.Tags, id) {
			continue
		}
		c.Tags = slices.DeleteFunc(c.Tags, func(x uint16) bool { return x == id })
		if err := tx.Put(c); err != nil {
			return err
		}
	}
	m := tx.Meta()
	if ports {
		m.UnitDBVersion++
	}
	return raiseTagDB(tx, m)
}

// USBThere says whether a device's USB console can be opened now. One that cannot is shown
// nowhere and counted nowhere; without a USBThere (nil) none is.
type USBThere func(deviceID, usb string) bool

// Uses counts the ports (of every device) that carry a tag, USB consoles as there says, and the
// constellations whose rule names it.
func Uses(v *store.View, id uint16, there USBThere) (ports, constellations int) {
	for _, d := range v.Devices() {
		for _, ids := range d.PortTags {
			if slices.Contains(ids, id) {
				ports++
			}
		}
		for _, p := range d.USB {
			if there != nil && slices.Contains(p.Tags, id) && there(d.ID, p.ID) {
				ports++
			}
		}
	}
	for _, c := range v.Constellations() {
		if slices.Contains(c.Tags, id) {
			constellations++
		}
	}
	return ports, constellations
}

// tagSet checks a list of tag ids (each must exist) and returns it sorted, without
// repeats.
func tagSet(v *store.View, ids []uint16) ([]uint16, error) {
	out := slices.Clone(ids)
	slices.Sort(out)
	out = slices.Compact(out)
	for _, id := range out {
		if _, ok := v.Tag(id); !ok {
			return nil, refuse(ErrNoTag, "there is no tag with the id %d", id)
		}
	}
	return out, nil
}

// SetPortTags sets the tags of a device's port (admins of the device's branch only); an
// empty list removes them all.
func SetPortTags(db *store.DB, by, deviceID string, port int, ids []uint16) error {
	return db.Update(by, func(tx *store.Tx) error {
		// The rights come first: a missing device and one the user has no Admin on are
		// refused alike (DeviceLevel of a missing device is None).
		if rights.DeviceLevel(&tx.View, by, deviceID) != rights.Admin {
			return ErrNoRights
		}
		return SetPortTagsTx(tx, deviceID, port, ids)
	})
}

// SetPortTagsFromUnit sets the tags of a port as the unit asked, with no check of
// mothership's rights: the unit checked that the person may manage the port. who names
// them for the audit (the change log), as "NAME on UNIT". The caller makes sure that
// deviceID is the unit that asked.
func SetPortTagsFromUnit(db *store.DB, deviceID string, port int, ids []uint16, who string) error {
	return db.Update(who, func(tx *store.Tx) error {
		if _, ok := tx.Device(deviceID); !ok {
			return ErrNoDevice
		}
		return SetPortTagsTx(tx, deviceID, port, ids)
	})
}

// SetPortTagsTx sets a port's tags as a part of a change the caller makes, with no check
// of who acts (mothership's own command line, as CreateTx; SetPortTags and
// SetPortTagsFromUnit check what is theirs first).
func SetPortTagsTx(tx *store.Tx, deviceID string, port int, ids []uint16) error {
	d, ok := tx.Device(deviceID)
	if !ok {
		return ErrNoDevice
	}
	if port < 1 || port > MaxPort {
		return refuse(ErrNoPort, "there is no port %d (ports are 1 to %d)", port, MaxPort)
	}
	set, err := tagSet(&tx.View, ids)
	if err != nil {
		return err
	}
	if len(set) > MaxOnPort {
		return refuse(ErrTooManyOnPort, "a port carries at most %d tags (%d were given)", MaxOnPort, len(set))
	}
	if slices.Equal(d.PortTags[port], set) {
		return nil
	}
	if len(set) == 0 {
		delete(d.PortTags, port)
		if len(d.PortTags) == 0 {
			d.PortTags = nil
		}
	} else {
		if d.PortTags == nil {
			d.PortTags = map[int][]uint16{}
		}
		d.PortTags[port] = set
	}
	if err := tx.Put(d); err != nil {
		return err
	}
	return raiseUnitDB(tx, tx.Meta())
}

// usbTagged is ps without those that carry no tag; nil when none is left.
func usbTagged(ps []store.USBPort) []store.USBPort {
	ps = slices.DeleteFunc(ps, func(p store.USBPort) bool { return len(p.Tags) == 0 })
	if len(ps) == 0 {
		return nil
	}
	return ps
}

// USBTags is the tags the device's USB console carries.
func USBTags(d store.Device, usb string) []uint16 {
	for _, p := range d.USB {
		if p.ID == usb {
			return p.Tags
		}
	}
	return nil
}

// SetUSBTags is SetPortTags for a USB console, by its id. Its tags are mothership's alone: they are
// not in the unit's database, whose version so does not rise.
func SetUSBTags(db *store.DB, by, deviceID, usb string, ids []uint16) error {
	return db.Update(by, func(tx *store.Tx) error {
		if rights.DeviceLevel(&tx.View, by, deviceID) != rights.Admin {
			return ErrNoRights
		}
		d, ok := tx.Device(deviceID)
		if !ok {
			return ErrNoDevice
		}
		if unitid.Valid(usb) == "" {
			return refuse(ErrNoPort, "there is no such USB console")
		}
		set, err := tagSet(&tx.View, ids)
		if err != nil {
			return err
		}
		if len(set) > MaxOnPort {
			return refuse(ErrTooManyOnPort, "a port carries at most %d tags (%d were given)", MaxOnPort, len(set))
		}
		if slices.Equal(USBTags(d, usb), set) {
			return nil
		}
		i := slices.IndexFunc(d.USB, func(p store.USBPort) bool { return p.ID == usb })
		switch {
		case i >= 0:
			d.USB[i].Tags = set
		case len(d.USB) >= store.MaxUSBPorts:
			return refuse(ErrNoPort, "%d USB consoles of this unit carry tags already, the most there can be", store.MaxUSBPorts)
		default:
			d.USB = append(d.USB, store.USBPort{ID: usb, Tags: set})
		}
		d.USB = usbTagged(d.USB)
		return tx.Put(d)
	})
}

// KeepUSBTx drops the tags of the device's USB consoles that are not among those known: the ids
// its unit remembers.
func KeepUSBTx(tx *store.Tx, deviceID string, known []string) error {
	d, ok := tx.Device(deviceID)
	if !ok {
		return nil
	}
	n := len(d.USB)
	d.USB = slices.DeleteFunc(d.USB, func(p store.USBPort) bool { return !slices.Contains(known, p.ID) })
	if len(d.USB) == n {
		return nil
	}
	d.USB = usbTagged(d.USB)
	return tx.Put(d)
}

// MayManage tells whether the user may create, edit or delete a constellation with this
// scope: Root's admins any; a branch's admins those scoped to it or below. A scope whose
// branch does not exist is Root's admins' alone (DeleteBranch refuses to leave one; this
// is a second guard), so that others are refused for want of rights before any check of
// what they gave.
func MayManage(v *store.View, by, scope string) bool {
	if _, ok := v.Branch(scope); !ok {
		scope = v.Meta().RootID
	}
	return rights.LevelOn(v, by, scope) == rights.Admin
}

// cleanConstellation checks a constellation's fields and returns it as stored.
func cleanConstellation(v *store.View, c store.Constellation) (store.Constellation, error) {
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" {
		return c, refuse(ErrBadName, "a constellation needs a name")
	}
	if !utf8.ValidString(c.Name) {
		return c, refuse(ErrBadName, "the name is not valid UTF-8")
	}
	if utf8.RuneCountInString(c.Name) > maxConstName {
		return c, refuse(ErrBadName, "a constellation's name is at most %d characters", maxConstName)
	}
	for _, r := range c.Name {
		if unicode.IsControl(r) {
			return c, refuse(ErrBadName, "a constellation's name has no control characters")
		}
	}
	if !utf8.ValidString(c.Note) {
		return c, refuse(ErrBadConstellation, "the note is not valid UTF-8")
	}
	if utf8.RuneCountInString(c.Note) > maxConstNote {
		return c, refuse(ErrBadConstellation, "a constellation's note is at most %d characters", maxConstNote)
	}
	col, err := color(c.Color)
	if err != nil {
		return c, err
	}
	c.Color = col
	if c.Match != "any" && c.Match != "all" {
		return c, refuse(ErrBadConstellation, `a constellation matches "any" or "all" of its tags`)
	}
	if len(c.Tags) == 0 {
		return c, refuse(ErrBadConstellation, "a constellation needs at least one tag")
	}
	if c.Tags, err = tagSet(v, c.Tags); err != nil {
		return c, err
	}
	if c.Scope != "" {
		if _, ok := v.Branch(c.Scope); !ok {
			return c, refuse(ErrBadConstellation, "the constellation's branch does not exist")
		}
	}
	return c, nil
}

// CreateConstellation adds a constellation; c.ID is ignored and the new id returned.
func CreateConstellation(db *store.DB, by string, c store.Constellation) (string, error) {
	err := db.Update(by, func(tx *store.Tx) error {
		if !MayManage(&tx.View, by, c.Scope) {
			return ErrNoRights
		}
		var err error
		c.ID, err = CreateConstellationTx(tx, c)
		return err
	})
	if err != nil {
		return "", err
	}
	return c.ID, nil
}

// CreateConstellationTx adds a constellation as a part of a change the caller makes,
// checked as CreateConstellation checks it but with no check of who acts (mothership's own
// command line, as CreateTx).
func CreateConstellationTx(tx *store.Tx, c store.Constellation) (string, error) {
	c, err := cleanConstellation(&tx.View, c)
	if err != nil {
		return "", err
	}
	c.ID = store.NewID()
	return c.ID, tx.Put(c)
}

// EditConstellation replaces the constellation c.ID; the user needs the rights on its
// scope as it was and as it will be. A missing constellation is refused for want of
// rights to all but Root's admins, as a missing scope is.
func EditConstellation(db *store.DB, by string, c store.Constellation) error {
	return db.Update(by, func(tx *store.Tx) error {
		old, ok := tx.Constellation(c.ID)
		if !MayManage(&tx.View, by, old.Scope) || !MayManage(&tx.View, by, c.Scope) {
			return ErrNoRights
		}
		if !ok {
			return ErrNoConstellation
		}
		var err error
		if c, err = cleanConstellation(&tx.View, c); err != nil {
			return err
		}
		return tx.Put(c)
	})
}

// DeleteConstellation removes a constellation. A missing one is refused for want of
// rights to all but Root's admins.
func DeleteConstellation(db *store.DB, by, id string) error {
	return db.Update(by, func(tx *store.Tx) error {
		c, ok := tx.Constellation(id) // missing: the zero scope, Root's
		if !MayManage(&tx.View, by, c.Scope) {
			return ErrNoRights
		}
		if !ok {
			return ErrNoConstellation
		}
		return tx.Delete(store.KindConstellation, id)
	})
}

// DevicePort is one port of one device; a USB console has its id in USB, and no Port.
type DevicePort struct {
	DeviceID string
	Port     int
	USB      string
}

// MatchingPorts lists the ports that carry any (or all) of the constellation's tags, on
// devices in its scope that the user may see (at least viewer on the device's branch): a
// constellation grants nothing. USB consoles are among them as there says. Ordered by device
// name, then port, the USB consoles after.
func MatchingPorts(v *store.View, userID string, c store.Constellation, there USBThere) []DevicePort {
	return matching(v, c, there, func(d store.Device) bool { return rights.DeviceLevel(v, userID, d.ID) >= rights.Viewer })
}

// AllMatchingPorts is MatchingPorts on every device, whoever may see it: for mothership's
// own command line, whose user is trusted as Root's admins are.
func AllMatchingPorts(v *store.View, c store.Constellation) []DevicePort {
	return matching(v, c, nil, func(store.Device) bool { return true })
}

func matching(v *store.View, c store.Constellation, there USBThere, sees func(d store.Device) bool) []DevicePort {
	var out []DevicePort
	if len(c.Tags) == 0 {
		return out
	}
	for _, d := range v.Devices() { // by name
		if len(d.PortTags)+len(d.USB) == 0 || !inScope(v, d.Branch, c.Scope) || !sees(d) {
			continue
		}
		ports := make([]int, 0, len(d.PortTags))
		for p, ids := range d.PortTags {
			if matches(ids, c.Tags, c.Match == "all") {
				ports = append(ports, p)
			}
		}
		slices.Sort(ports)
		for _, p := range ports {
			out = append(out, DevicePort{DeviceID: d.ID, Port: p})
		}
		for _, p := range d.USB {
			if there != nil && matches(p.Tags, c.Tags, c.Match == "all") && there(d.ID, p.ID) {
				out = append(out, DevicePort{DeviceID: d.ID, USB: p.ID})
			}
		}
	}
	return out
}

func matches(have, want []uint16, all bool) bool {
	for _, w := range want {
		if slices.Contains(have, w) != all {
			return !all // any: one found; all: one missing
		}
	}
	return all
}

// inScope tells whether a branch is the scope or below it; every branch is in "".
func inScope(v *store.View, branchID, scope string) bool {
	if scope == "" {
		return true
	}
	for _, b := range rights.Path(v, branchID) {
		if b.ID == scope {
			return true
		}
	}
	return false
}
