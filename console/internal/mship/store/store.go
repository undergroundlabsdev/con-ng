// SPDX-License-Identifier: GPL-2.0-only

// Package store is mothership's master configuration database: devices, branches, users,
// groups, motherships, tags, constellations and meta. It is a JSON snapshot plus a numbered
// change log; every change is one log entry (so that a secondary mothership can later copy
// the database by replaying the entries), and every record has a permanent id, never its
// name: random for all records but tags, whose ids are 16-bit numbers (design 10).
//
// Only one process writes a given database. The DB is safe for concurrent use by
// goroutines: Update calls are serialised and View sees a consistent state.
package store

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	"con-ng/console/internal/safefile"
	"con-ng/console/internal/unitid"
)

const (
	snapshotName  = "snapshot.json"
	logName       = "changes.log"
	snapshotEvery = 1000
)

// maxFile is the largest snapshot or log the store reads or writes. Nothing is ever cut
// silently: a file over it is refused at Open, and Update refuses to grow past it.
var maxFile int64 = 256 << 20

// Kinds of record, as written in the log and the snapshot.
const (
	KindBranch        = "branch"
	KindDevice        = "device"
	KindUser          = "user"
	KindGroup         = "group"
	KindMothership    = "mothership"
	KindTag           = "tag"
	KindConstellation = "constellation"
	KindMeta          = "meta"
)

// metaID is the id of the one Meta record.
const metaID = "meta"

type Branch struct {
	ID, Name, Note, Color string
	Parent                string // empty only for Root
	Pinned                bool
	Admins                []string // group ids
	Operators             []string
	Viewers               []string
}

type Device struct {
	ID, Name, Branch string
	CertSerial       string
	// PrevSerial is the certificate the unit last presented, while a renewed one
	// (CertSerial) has not been presented yet: the renewal's reply may have been lost.
	PrevSerial  string
	CodeHash    string
	CodeExpires time.Time
	CodeTries   int
	Enrolled    bool
	// PortTags is the tag ids each port carries (port number: ids, sorted, at most 8);
	// a port without tags has no entry. Older records have none.
	PortTags map[int][]uint16 `json:",omitempty"`
	// Joined is when it joined last (Unix seconds); 0: before this was kept.
	Joined int64 `json:",omitempty"`
	// USB is the tags of the unit's USB consoles, by their permanent ids (at most MaxUSBPorts); one
	// without tags has no entry.
	USB []USBPort `json:",omitempty"`
	// Of designs to come, set by nothing yet. SystemPorts are the TCP ports of the unit's systems
	// on mothership; UsersKey and UsersEpoch are of the users that mothership gives to units.
	SystemPorts []SystemPort `json:",omitempty"`
	UsersKey    string       `json:",omitempty"`
	UsersEpoch  uint64       `json:",omitempty"`
}

// SystemPort is a system's TCP port on mothership: the one asked for (0: none) and the one given.
type SystemPort struct {
	System       string // its permanent id
	Asked, Given int
}

// MaxSystemPorts is how many a unit has: one for each system.
const MaxSystemPorts = 16

func checkSystemPorts(ps []SystemPort) error {
	if len(ps) > MaxSystemPorts {
		return fmt.Errorf("store: %d ports of systems on one unit", len(ps))
	}
	for i, p := range ps {
		if unitid.Valid(p.System) == "" || p.Asked < 0 || p.Asked > 65535 || p.Given < 0 || p.Given > 65535 ||
			slices.ContainsFunc(ps[:i], func(o SystemPort) bool { return o.System == p.System }) {
			return fmt.Errorf("store: not a system's port: %+v", p)
		}
	}
	return nil
}

// USBPort is a USB console's tags: by its id, never its number, which another adapter may get.
type USBPort struct {
	ID   string
	Tags []uint16
}

// MaxUSBPorts is how many USB consoles a unit remembers.
const MaxUSBPorts = 16

func checkUSB(ps []USBPort) error {
	if len(ps) > MaxUSBPorts {
		return fmt.Errorf("store: %d USB consoles on one unit", len(ps))
	}
	for i, p := range ps {
		if unitid.Valid(p.ID) == "" || slices.ContainsFunc(ps[:i], func(o USBPort) bool { return o.ID == p.ID }) {
			return fmt.Errorf("store: not a USB console: %+v", p)
		}
	}
	return nil
}

// checkDevice checks what of a device's record comes from its unit.
func checkDevice(d *Device) error {
	if err := checkSystemPorts(d.SystemPorts); err != nil {
		return err
	}
	return checkUSB(d.USB)
}

type User struct {
	ID, Name, Hash string
	Groups         []string
	TOTPSecret     []byte
	TOTPEnabled    bool
	// Bookmarks are the ports the person marked, in the order they were made (at most
	// 256). Older records have none.
	Bookmarks []Bookmark `json:",omitempty"`
	// USBBookmarks are those of USB consoles; with Bookmarks at most 256.
	USBBookmarks []USBBookmark `json:",omitempty"`
	// MustChange: the password is the default one (init's admin); the web UI lets the
	// user do nothing but change it and log out. Older records have none.
	MustChange bool `json:",omitempty"`
	// Of the users that mothership gives to units, a design to come: nothing reads them yet.
	// LongPassword is of the password: whoever sets Hash sets it.
	Keys         []string `json:",omitempty"`
	Number       uint16   `json:",omitempty"`
	LongPassword bool     `json:",omitempty"`
}

// Bookmark is a port a person marked: a device and a port number (1-48).
type Bookmark struct {
	Device string
	Port   int
}

// USBBookmark is a USB console a person marked: a device and the console's id.
type USBBookmark struct {
	Device, USB string
}

type Group struct{ ID, Name string }

type Mothership struct{ ID, Name, Address, Role string }

// Tag is a tag of design 10. Its id is 16 bits (1-65535), since every unit carries the
// whole list; the record is stored under TagKey(ID).
type Tag struct {
	ID                   uint16
	Name, Color, Comment string
}

// TagKey is the record id a tag is stored under.
func TagKey(id uint16) string {
	if id == 0 {
		return ""
	}
	return strconv.Itoa(int(id))
}

// Constellation is a saved selection of ports by their tags (design 10.1).
type Constellation struct {
	ID, Name, Note, Color string
	Pinned                bool
	Tags                  []uint16
	Match                 string // "any" or "all" of Tags
	Scope                 string // a branch id: only devices under it; "" the whole tree
}

// Meta's versions: UnitDBVersion is the units' databases' (motherships, port tags),
// TagDBVersion the tag database's (the tags); an update that changes what either holds
// raises it.
type Meta struct {
	Generation, UnitDBVersion uint64
	TagDBVersion              uint64 `json:",omitempty"`
	RootID                    string
	// NextTagID is where the search for the next tag id starts (0 counts as 1): one past
	// the last id issued, wrapping after 65535. Older records have none.
	NextTagID uint16 `json:",omitempty"`
	// Notice is the login notice, shown before anyone logs in ("" for none): as
	// notice.Check keeps it.
	Notice string `json:",omitempty"`
	// Of the users that mothership gives to units (User.Number).
	NextUserNumber uint16     `json:",omitempty"`
	UsersRuns      []UsersRun `json:",omitempty"`
}

// UsersRun is an opening of the database in which something was changed: a random id, and the
// number of its first entry. The run before ended with the entry in front of that, by this
// database: one put back from a copy so tells what was made after the copy, and is lost.
type UsersRun struct {
	ID    string
	Start uint64
}

// maxRuns is how many runs are kept, the last ones.
const maxRuns = 100

// NewID returns a new permanent record id: 16 random bytes, hex.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("store: no randomness: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

type op struct {
	Kind   string          `json:"kind"`
	ID     string          `json:"id"`
	Record json.RawMessage `json:"record"` // null: deleted
}

type entry struct {
	Seq  uint64    `json:"seq"`
	Time time.Time `json:"time"`
	By   string    `json:"by"`
	Ops  []op      `json:"ops"`
}

type snapshot struct {
	Seq     uint64                                `json:"seq"`
	Records map[string]map[string]json.RawMessage `json:"records"`
}

type state map[string]map[string]json.RawMessage

func newState() state {
	s := state{}
	for _, k := range []string{KindBranch, KindDevice, KindUser, KindGroup, KindMothership, KindTag, KindConstellation, KindMeta} {
		s[k] = map[string]json.RawMessage{}
	}
	return s
}

func (s state) apply(o op) error {
	m, ok := s[o.Kind]
	if !ok {
		return fmt.Errorf("unknown record kind %q", o.Kind)
	}
	if o.ID == "" {
		return errors.New("record without an id")
	}
	if len(o.Record) == 0 || string(o.Record) == "null" {
		delete(m, o.ID)
	} else {
		m[o.ID] = o.Record
	}
	return nil
}

// DB is the master database.
type DB struct {
	*data
	check func(v *View) error // looked at first by each Update (Checked); nil: nothing
}

// Checked is the same database for one who may change it only while check says so: each
// Update runs check first, in the same step as the change and on what the change will be
// made to, and does nothing but return its error if it gives one. check must not call View
// or Update.
func (d *DB) Checked(check func(v *View) error) *DB { return &DB{data: d.data, check: check} }

// Check runs the check of a Checked database on v, by itself (nil without one).
func (d *DB) Check(v *View) error {
	if d.check == nil {
		return nil
	}
	return d.check(v)
}

type data struct {
	dir string

	mu      sync.RWMutex
	st      state
	seq     uint64
	snapSeq uint64
	log     *os.File
	logSize int64
	changed chan struct{}
	run     string // this opening's run (Meta.UsersRuns), once a change has written it
}

// Open opens (creating it if needed) the database in dir: the snapshot, then the entries of
// the log with a higher seq. A torn last line of the log is dropped; any other bad line is
// an error.
func Open(dir string) (*DB, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	d := &DB{data: &data{dir: dir, st: newState(), changed: make(chan struct{})}}

	data, err := readFile(filepath.Join(dir, snapshotName))
	switch {
	case err == nil:
		var sn snapshot
		if err := json.Unmarshal(data, &sn); err != nil {
			return nil, fmt.Errorf("%s: %w", snapshotName, err)
		}
		for k, m := range sn.Records {
			if _, ok := d.st[k]; !ok {
				return nil, fmt.Errorf("%s: unknown record kind %q", snapshotName, k)
			}
			for id, r := range m {
				d.st[k][id] = r
			}
		}
		d.seq, d.snapSeq = sn.Seq, sn.Seq
	case os.IsNotExist(err):
	default:
		return nil, err
	}

	logPath := filepath.Join(dir, logName)
	data, err = readFile(logPath)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	good := 0 // bytes of the log that are complete lines
	for good < len(data) {
		i := bytes.IndexByte(data[good:], '\n')
		if i < 0 {
			break // unterminated last line: a torn write, never acknowledged
		}
		line := data[good : good+i]
		var e entry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("%s: bad entry after seq %d: %w", logName, d.seq, err)
		}
		good += i + 1
		if e.Seq <= d.snapSeq {
			continue // already in the snapshot (crash before the log was restarted)
		}
		if e.Seq != d.seq+1 {
			return nil, fmt.Errorf("%s: entry %d follows %d", logName, e.Seq, d.seq)
		}
		for _, o := range e.Ops {
			if err := d.st.apply(o); err != nil {
				return nil, fmt.Errorf("%s: entry %d: %w", logName, e.Seq, err)
			}
		}
		d.seq = e.Seq
	}

	f, err := os.OpenFile(logPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Truncate(int64(good)); err != nil { // cut a torn tail
		f.Close()
		return nil, err
	}
	if _, err := f.Seek(int64(good), 0); err != nil {
		f.Close()
		return nil, err
	}
	d.log, d.logSize = f, int64(good)
	return d, nil
}

// readFile reads a plain file whole (no symbolic link, one name only), refusing one over
// maxFile. A missing file gives an error os.IsNotExist knows.
func readFile(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if err == syscall.ENOENT {
			return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrNotExist}
		}
		return nil, fmt.Errorf("%s: %w (not a plain file?)", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a plain file", path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		return nil, fmt.Errorf("%s has other names (a hard link)", path)
	}
	if fi.Size() > maxFile {
		return nil, fmt.Errorf("%s is %d bytes, over the limit of %d", path, fi.Size(), maxFile)
	}
	return io.ReadAll(io.LimitReader(f, maxFile+1))
}

// Close closes the log file.
func (d *DB) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.log.Close()
}

// Seq is the number of the last entry.
func (d *DB) Seq() uint64 {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.seq
}

// Changed returns a channel that is closed at the next successful update.
func (d *DB) Changed() <-chan struct{} {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.changed
}

// Tx is an update in progress. It is only valid inside the Update function. The embedded
// View shows the changes made so far.
type Tx struct {
	View
	ops  []op
	undo []undo
}

type undo struct {
	kind, id string
	old      json.RawMessage // nil: did not exist
}

// Put stores a record (Branch, Device, User, Group, Mothership, Tag, Constellation or Meta,
// by value or pointer), replacing the one with the same id.
func (tx *Tx) Put(record any) error {
	var kind, id string
	switch r := record.(type) {
	case Branch:
		kind, id = KindBranch, r.ID
	case *Branch:
		kind, id = KindBranch, r.ID
	case Device:
		kind, id = KindDevice, r.ID
	case *Device:
		kind, id = KindDevice, r.ID
	case User:
		kind, id = KindUser, r.ID
	case *User:
		kind, id = KindUser, r.ID
	case Group:
		kind, id = KindGroup, r.ID
	case *Group:
		kind, id = KindGroup, r.ID
	case Mothership:
		kind, id = KindMothership, r.ID
	case *Mothership:
		kind, id = KindMothership, r.ID
	case Tag:
		kind, id = KindTag, TagKey(r.ID)
	case *Tag:
		kind, id = KindTag, TagKey(r.ID)
	case Constellation:
		kind, id = KindConstellation, r.ID
	case *Constellation:
		kind, id = KindConstellation, r.ID
	case Meta:
		kind, id = KindMeta, metaID
	case *Meta:
		kind, id = KindMeta, metaID
	default:
		return fmt.Errorf("store: cannot put a %T", record)
	}
	if id == "" {
		return fmt.Errorf("store: %s without an id (use NewID)", kind)
	}
	switch r := record.(type) {
	case Device:
		if err := checkDevice(&r); err != nil {
			return err
		}
	case *Device:
		if err := checkDevice(r); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	tx.set(kind, id, raw)
	return nil
}

// Delete removes a record. Deleting one that does not exist is not an error.
func (tx *Tx) Delete(kind, id string) error {
	if _, ok := tx.st[kind]; !ok {
		return fmt.Errorf("store: unknown record kind %q", kind)
	}
	if id == "" {
		return errors.New("store: delete without an id")
	}
	tx.set(kind, id, nil)
	return nil
}

func (tx *Tx) set(kind, id string, raw json.RawMessage) {
	m := tx.st[kind]
	tx.undo = append(tx.undo, undo{kind, id, m[id]})
	if raw == nil {
		delete(m, id)
		tx.ops = append(tx.ops, op{Kind: kind, ID: id, Record: json.RawMessage("null")})
	} else {
		m[id] = raw
		tx.ops = append(tx.ops, op{Kind: kind, ID: id, Record: raw})
	}
}

func (tx *Tx) rollback() {
	for i := len(tx.undo) - 1; i >= 0; i-- {
		u := tx.undo[i]
		if u.old == nil {
			delete(tx.st[u.kind], u.id)
		} else {
			tx.st[u.kind][u.id] = u.old
		}
	}
}

// Update runs fn as one change. If fn returns nil and the entry is appended and synced to
// the log, the changes are kept; otherwise nothing changes. fn must not call View or Update.
// The first one after an opening also begins the opening's run (UsersRun).
func (d *DB) Update(by string, fn func(tx *Tx) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.update(by, fn)
}

// Run is the id of this opening's run. If nothing was changed yet, the run is written now, as a
// change of its own.
func (d *DB) Run() (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.run == "" {
		if err := d.update("start", nil); err != nil {
			return "", err
		}
	}
	return d.run, nil
}

// update is Update with the lock held; without fn it only begins the run.
func (d *DB) update(by string, fn func(tx *Tx) error) error {
	tx := &Tx{View: View{st: d.st, seq: d.seq, run: d.run}}
	committed := false
	defer func() {
		if !committed {
			tx.rollback() // an error, or a panic in fn: nothing was logged
		}
	}()
	if fn != nil {
		if err := d.Check(&tx.View); err != nil {
			return err
		}
	}
	// The first change of an opening begins its run, in the same entry and before all else.
	run, begun := d.run, 0
	if run == "" {
		run = NewID()
		m := tx.Meta()
		m.UsersRuns = append(m.UsersRuns, UsersRun{ID: run, Start: d.seq + 1})
		m.UsersRuns = m.UsersRuns[max(len(m.UsersRuns)-maxRuns, 0):]
		if err := tx.Put(m); err != nil {
			return err
		}
		begun = len(tx.ops)
	}
	if fn != nil {
		if err := fn(tx); err != nil {
			return err
		}
		if len(tx.ops) == begun {
			return nil // nothing changed: no run either
		}
	}
	e := entry{Seq: d.seq + 1, Time: time.Now().UTC(), By: by, Ops: tx.ops}
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if d.logSize+int64(len(line)) > maxFile {
		return fmt.Errorf("store: the change log would pass its limit of %d bytes", maxFile)
	}
	if _, err := d.log.WriteAt(line, d.logSize); err == nil {
		err = d.log.Sync()
		if err != nil {
			d.cutLog()
			return err
		}
	} else {
		d.cutLog()
		return err
	}
	committed = true
	d.run = run
	d.logSize += int64(len(line))
	d.seq = e.Seq
	if d.seq-d.snapSeq >= snapshotEvery {
		// The entry is safe in the log; if the snapshot fails it is tried again at the
		// next update.
		_ = d.snapshot()
	}
	close(d.changed)
	d.changed = make(chan struct{})
	return nil
}

// cutLog removes whatever a failed append may have left.
func (d *DB) cutLog() { _ = d.log.Truncate(d.logSize) }

// snapshot writes snapshot.json (all of the state, with the seq it includes) and then
// restarts the log. A crash in between is harmless: Open skips the entries the snapshot has.
func (d *DB) snapshot() error {
	data, err := json.Marshal(snapshot{Seq: d.seq, Records: d.st})
	if err != nil {
		return err
	}
	if int64(len(data)) > maxFile {
		return fmt.Errorf("store: the snapshot would pass its limit of %d bytes", maxFile)
	}
	if err := d.writeFile(snapshotName, data); err != nil {
		return err
	}
	d.snapSeq = d.seq
	// Restart the log in place; if this fails the old log is still valid, because Open
	// skips entries the snapshot has.
	if err := d.log.Truncate(0); err != nil {
		return err
	}
	d.logSize = 0
	return d.log.Sync()
}

func (d *DB) writeFile(name string, data []byte) error {
	f, err := os.CreateTemp(d.dir, name+".tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := safefile.Rename(tmp, filepath.Join(d.dir, name)); err != nil {
		return err
	}
	ok = true
	return nil
}

// View is a consistent, read-only look at the database, valid only inside the function
// given to DB.View (or, as part of a Tx, inside Update). Everything it returns is a copy.
type View struct {
	st  state
	seq uint64
	run string
}

// Run is the id of this opening's run, "" until a change has written it.
func (v *View) Run() string { return v.run }

// Seq is the number of the last entry that is in this look (in a Tx, the last one before it).
func (v *View) Seq() uint64 { return v.seq }

// View runs fn with a consistent look at the database. fn must not call Update.
func (d *DB) View(fn func(v *View)) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	fn(&View{st: d.st, seq: d.seq, run: d.run})
}

func get[T any](v *View, kind, id string) (T, bool) {
	var t T
	raw, ok := v.st[kind][id]
	if !ok {
		return t, false
	}
	if err := json.Unmarshal(raw, &t); err != nil {
		panic("store: corrupt record in memory: " + err.Error())
	}
	return t, true
}

func list[T any](v *View, kind string, name func(T) string) []T {
	out := make([]T, 0, len(v.st[kind]))
	ids := make([]string, 0, len(v.st[kind]))
	for id := range v.st[kind] {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		t, _ := get[T](v, kind, id)
		out = append(out, t)
	}
	sort.SliceStable(out, func(i, j int) bool { return name(out[i]) < name(out[j]) })
	return out
}

func (v *View) Branches() []Branch {
	return list(v, KindBranch, func(b Branch) string { return b.Name })
}
func (v *View) Branch(id string) (Branch, bool) { return get[Branch](v, KindBranch, id) }
func (v *View) Devices() []Device {
	return list(v, KindDevice, func(x Device) string { return x.Name })
}
func (v *View) Device(id string) (Device, bool) { return get[Device](v, KindDevice, id) }

func (v *View) DeviceByName(name string) (Device, bool) {
	for _, x := range v.Devices() {
		if x.Name == name {
			return x, true
		}
	}
	return Device{}, false
}

func (v *View) Users() []User               { return list(v, KindUser, func(x User) string { return x.Name }) }
func (v *View) User(id string) (User, bool) { return get[User](v, KindUser, id) }

func (v *View) UserByName(name string) (User, bool) {
	for _, x := range v.Users() {
		if x.Name == name {
			return x, true
		}
	}
	return User{}, false
}

func (v *View) Groups() []Group               { return list(v, KindGroup, func(x Group) string { return x.Name }) }
func (v *View) Group(id string) (Group, bool) { return get[Group](v, KindGroup, id) }
func (v *View) Motherships() []Mothership {
	return list(v, KindMothership, func(x Mothership) string { return x.Name })
}

func (v *View) Tags() []Tag               { return list(v, KindTag, func(x Tag) string { return x.Name }) }
func (v *View) Tag(id uint16) (Tag, bool) { return get[Tag](v, KindTag, TagKey(id)) }
func (v *View) Constellations() []Constellation {
	return list(v, KindConstellation, func(x Constellation) string { return x.Name })
}
func (v *View) Constellation(id string) (Constellation, bool) {
	return get[Constellation](v, KindConstellation, id)
}

// Meta is the zero Meta until one has been stored.
func (v *View) Meta() Meta {
	m, _ := get[Meta](v, KindMeta, metaID)
	return m
}
