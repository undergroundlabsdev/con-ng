// SPDX-License-Identifier: GPL-2.0-only

// Package snapshot keeps what a port showed around an alert: the lines before it, the alert and
// what came after it. Nothing is ever sent to a device.
//
// The hub's scrollback is the queue: a recording is a position in the port's output, and a writer
// takes what is new from there twice a second. So no port waits for the storage, and a storm of
// alerts costs no memory. Three parts share a Keeper:
//   - Alert, called while the port's hub is locked, only notes (it never asks the hub);
//   - the poller (poll.go) notes where each recording stands and where it ends, and says which may
//     begin; it never touches a storage;
//   - a writer for each place (writer.go), at most two: the storage's, and the run-time folder's in
//     memory, used while there is no storage or it does not answer.
package snapshot

import (
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/hub"
)

// Hub is what the keeper asks a port's hub. (*hub.Hub is one: no method of it that sends is here.)
type Hub interface {
	Pos() uint64 // without a lock
	Span(at uint64) hub.Span
	ReadAt(buf []byte, at uint64) (n int, lost uint64)
	Presence() []hub.Presence
}

// limits are a place's, in bytes, but for how many are recorded at once.
type limits struct {
	before, tail, one, all int
	atOnce                 int
}

var (
	onStorage = limits{before: 32 << 10, tail: 8 << 10, one: 256 << 10, all: StorageMost, atOnce: 1 << 10}
	inMemory  = limits{before: 16 << 10, tail: 8 << 10, one: 64 << 10, all: 2 << 20, atOnce: 16}
)

const (
	// StorageMost is the most the snapshots take in the log storage: the port logs get that less.
	StorageMost = 32 << 20

	syncEvery = 5 * time.Second

	badFor    = time.Minute // a storage that failed is not tried again for
	hour      = time.Hour
	manyHour  = 24 // so many begun on the unit in the hour: no port gets a second one of its own
	lateEvery = 10 * time.Minute
	silence   = time.Minute
	maxNotes  = 32
	maxStamps = 64
	readers   = 4
	chunk     = 16 << 10
	quoteMax  = 200
	noteMost  = 80
)

// every is the poller's and the writers' round; slowAfter is how long a call may take before the
// storage is said not to answer (variables for the tests).
var (
	every     = 500 * time.Millisecond
	slowAfter = 10 * time.Second
)

// ID is what a snapshot is called.
var ID = regexp.MustCompile(`^[0-9]{6,11}-[0-9a-f]{8}$`)

var fileName = regexp.MustCompile(`^([0-9]{6,11})-[0-9a-f]{8}\.(part|txt)$`)

// highestCounted is the highest number of a file that the next ones go on from: one that somebody
// put there with a higher one must not have them get a number that an id has no room for.
const highestCounted = 9_999_999_999

// Why a snapshot cannot be had.
var (
	ErrNone    = errors.New("no such snapshot")
	ErrSlow    = errors.New("the storage does not answer")
	ErrRunning = errors.New("it is still being recorded")
)

// Info is a snapshot, for a list.
type Info struct {
	ID      string    `json:"id"`
	Port    int       `json:"port"`
	At      time.Time `json:"at"`
	Alert   string    `json:"alert"`
	Bytes   int64     `json:"bytes"`
	Running bool      `json:"running,omitempty"`
	Memory  bool      `json:"memory,omitempty"`
}

// Status is how the snapshots are kept.
type Status struct {
	Config
	Where   string `json:"where"`   // "storage" or "memory"
	Reading bool   `json:"reading"` // the storage's list is still being made
	Slow    bool   `json:"slow"`    // the storage does not answer
	Count   int    `json:"count"`
	Bytes   int64  `json:"bytes"`
	Most    int64  `json:"most"`
	After   int64  `json:"after"` // the most of one's first part after the alert; then only its end
}

// entry is one on a storage.
type entry struct {
	id      string
	num     uint64
	name    string // of its file
	port    int
	owner   string
	at      time.Time
	alert   string
	head    int64 // the machine's line
	size    int64
	running bool
	in      *place
}

// portState is a port the keeper knows.
type portState struct {
	n      int
	hub    Hub
	label  string
	owner  string
	system bool

	run, wait *rec // being recorded, and the next one
	shown     *rec // the last alert's
	latest    *entry
	lateAt    time.Duration // when the last "latest" began (zero: none)
	hourFrom  time.Duration
	inHour    int
	moved     time.Duration // when the port last sent something, as the poller saw
	seen      uint64
}

// Keeper keeps the unit's snapshots.
type Keeper struct {
	logf func(string, ...any)

	now   func() time.Time     // the clock on the wall, which may be set
	clock func() time.Duration // and one that only goes on

	mu       sync.Mutex // everything below; never held for a hub or a storage
	cfg      Config
	ports    map[int]*portState
	disk     *place // nil: no storage
	mem      *place
	entries  []*entry
	num      uint64 // the highest number
	hourFrom time.Duration
	inHour   int
	ending   bool
	started  bool
	over     chan struct{}
	left     int // goroutines
	stopped  bool

	wake chan struct{} // the poller's
}

// New makes a keeper; Start starts it. run is the service's run-time folder.
func New(run string, cfg Config, logf func(string, ...any)) *Keeper {
	from := time.Now()
	k := &Keeper{logf: logf, now: time.Now, clock: func() time.Duration { return time.Since(from) + time.Hour }, cfg: cfg,
		ports: map[int]*portState{}, over: make(chan struct{}), wake: make(chan struct{}, 1)}
	k.mem = newPlace(k, folder{run, true}, true, inMemory)
	return k
}

// OwnerOf is the mark of a port that changes hands, from what tells one owner from another.
func OwnerOf(facts ...string) string {
	h := sha512.New384()
	for _, f := range facts {
		h.Write([]byte(f))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Title is a port's line in a snapshot's head: "port 3 (core-sw1), 9600 8N1".
func Title(called, name, line string) string {
	if name != "" {
		called += " (" + name + ")"
	}
	if line != "" {
		called += ", " + line
	}
	return called
}

// Serial is the owner of a serial port, which is always the same.
const Serial = "-"

// Port tells of a port, or of its new label. system: its connection ends a recording. An owner
// other than before is another's port: its former owner's snapshots are not shown, and what waits
// to be recorded is dropped.
func (k *Keeper) Port(n int, h Hub, label, owner string, system bool) {
	if k == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	p := k.ports[n]
	if p == nil || p.hub != h {
		if p != nil {
			k.leave(p)
		}
		p = &portState{n: n, hub: h}
		k.ports[n] = p
	}
	if p.owner != owner {
		p.latest, p.shown, p.wait = nil, nil, nil
	}
	p.label, p.owner, p.system = label, owner, system
}

// Adopt gives port n's snapshots to its new owner: a USB console that another adapter got keeps
// them, as it keeps its log. Those on a storage that is not there stay the former one's.
func (k *Keeper) Adopt(n int, owner string) {
	if k == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	p := k.ports[n]
	if p == nil || p.owner == owner {
		return
	}
	old := p.owner
	p.owner = owner
	for _, r := range []*rec{p.run, p.wait} {
		if r != nil && r.owner == old {
			r.owner = owner
		}
	}
	for _, pl := range k.places() {
		pl.do(func() { pl.adopt(n, old, owner) })
	}
	k.own(n, old, owner)
}

func (k *Keeper) own(n int, old, owner string) (out []*entry) {
	for _, e := range k.entries {
		if e.port == n && e.owner == old {
			e.owner = owner
			out = append(out, e)
		}
	}
	return out
}

// Remove is for a port that is gone, and its snapshots with it.
func (k *Keeper) Remove(n int) {
	if k == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	p := k.ports[n]
	if p == nil {
		return
	}
	k.leave(p)
	delete(k.ports, n)
	owner := p.owner
	for _, pl := range k.places() {
		pl.do(func() { pl.removeOwned(n, owner) })
	}
}

// leave ends what is recorded on p, which nobody will see. Called with k.mu held.
func (k *Keeper) leave(p *portState) {
	for _, r := range []*rec{p.run, p.wait} {
		if r != nil {
			r.gone = true
		}
	}
	p.wait = nil
	k.kick()
}

func (k *Keeper) places() (out []*place) {
	if k.disk != nil {
		out = append(out, k.disk)
	}
	return append(out, k.mem)
}

func (k *Keeper) kick() {
	select {
	case k.wake <- struct{}{}:
	default:
	}
}

// Storage says that the log storage is in dir; "": there is none.
func (k *Keeper) Storage(dir string) {
	if dir == "" {
		return
	}
	k.storage(folder{dir, false})
}

func (k *Keeper) storage(f files) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.disk != nil || k.ending {
		return
	}
	k.disk = newPlace(k, f, false, onStorage)
	if k.started {
		k.disk.start()
	}
}

// Start begins: every port there is must be known by now (what belongs to nobody goes first when
// room is needed).
func (k *Keeper) Start() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.started || k.ending { // two pollers would share one wake-up, and End wait for the one not woken
		return
	}
	k.started = true
	k.left++
	go k.poller()
	k.mem.start()
	if k.disk != nil {
		k.disk.start()
	}
}

// End ends every recording and has the writers finish; what it returns is closed once they have.
// No call may come after it but the lists'.
func (k *Keeper) End() <-chan struct{} {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.started && !k.stopped {
		k.stopped = true
		close(k.over)
	}
	k.ending = true
	k.kick()
	return k.over
}

// done is a goroutine's end. Called with k.mu held.
func (k *Keeper) done() {
	if k.left--; k.left == 0 && k.ending && !k.stopped {
		k.stopped = true
		close(k.over)
	}
}

// Config is the setting.
func (k *Keeper) Config() Config {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.cfg
}

// Set changes it. Off ends what is recorded; what is kept stays, up to how many are to be kept.
func (k *Keeper) Set(c Config) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.cfg = c
	for _, pl := range k.places() {
		pl.do(pl.trim)
	}
	k.kick()
}

// Alert is an alert on port n, whose line begins at position line. It may be called with the hub
// locked.
func (k *Keeper) Alert(n int, line uint64, text string) {
	if k == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	p := k.ports[n]
	if p == nil || k.ending {
		return
	}
	at := k.clock()
	heard := p.hub.Pos()
	r := &rec{p: p, owner: p.owner, label: p.label, at: line, heard: heard, to: line, text: clean(text), when: k.now(), began: at, conf: k.cfg}
	if !k.cfg.On {
		r.none = "the snapshots are turned off"
		p.shown = r
		return
	}
	if p.run != nil && !p.run.ended && p.run.owner == p.owner {
		p.run.note(line, heard, r.text, r.when)
		if at-p.run.began <= time.Duration(p.run.conf.Seconds)*time.Second/2 {
			p.shown = p.run
			return
		}
	}
	if p.wait != nil && p.wait.kind != latest {
		p.wait.note(line, heard, r.text, r.when)
		p.shown = p.wait
		return
	}
	if at-p.hourFrom >= hour || p.inHour == 0 {
		p.hourFrom, p.inHour = at, 0
	}
	if at-k.hourFrom >= hour || k.inHour == 0 {
		k.hourFrom, k.inHour = at, 0
	}
	if p.inHour++; p.inHour > 2 || p.inHour == 2 && k.inHour >= manyHour {
		r.kind = latest
	} else {
		k.inHour++
	}
	r.stamps = append(r.stamps, stamp{line, r.when})
	p.wait, p.shown, p.moved = r, r, at
	k.kick()
}

// Seen says that port n's alerts have been acknowledged.
func (k *Keeper) Seen(n int) {
	if k == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if p := k.ports[n]; p != nil {
		p.shown = nil
	}
}

// Of is the snapshot of port n's last alert, or why there is none (yet); both "" when there was no
// alert.
func (k *Keeper) Of(n int) (id, why string) {
	if k == nil {
		return "", ""
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	p := k.ports[n]
	if p == nil || p.shown == nil {
		return "", ""
	}
	switch r := p.shown; {
	case r.none != "":
		return "", r.none
	case r.entry != nil && slices.Contains(k.entries, r.entry):
		return r.entry.id, ""
	case r.entry != nil:
		return "", "it has been removed"
	case k.disk != nil && k.disk.slow():
		return "", ErrSlow.Error()
	case r.kind == latest:
		return "", "it is written once the port has been silent for a minute, or ten minutes after the last one"
	}
	return "", "it is not written yet"
}

// visible says whether e may be shown: the port has the owner it had. Called with k.mu held.
func (k *Keeper) visible(e *entry) bool {
	p := k.ports[e.port]
	return p != nil && p.owner == e.owner
}

// List is the snapshots of the ports that may says yes to, the newest first.
func (k *Keeper) List(may func(n int) bool) []Info {
	k.mu.Lock()
	out := make([]Info, 0, len(k.entries))
	for _, e := range k.entries {
		if k.visible(e) {
			out = append(out, Info{e.id, e.port, e.at, e.alert, max(e.size-e.head, 0), e.running, e.in.memory})
		}
	}
	k.mu.Unlock()
	out = slices.DeleteFunc(out, func(i Info) bool { return !may(i.Port) }) // may asks others: without the lock
	slices.SortFunc(out, func(a, b Info) int { return strings.Compare(number(b.ID), number(a.ID)) })
	return out
}

// number has an id sort by its number.
func number(id string) string {
	return strings.Repeat("0", max(21-len(id), 0)) + id
}

// Status says how the snapshots are kept.
func (k *Keeper) Status() Status {
	k.mu.Lock()
	defer k.mu.Unlock()
	s := Status{Config: k.cfg, Where: "memory", Most: int64(k.mem.limits.all), Count: len(k.entries)}
	if k.disk != nil {
		s.Where, s.Most, s.Slow, s.Reading = "storage", int64(k.disk.limits.all), k.disk.slow(), !k.disk.scanned
	}
	l := k.mem.limits
	if k.disk != nil {
		l = k.disk.limits
	}
	s.After = int64(l.one - l.before - l.tail - 4<<10)
	for _, e := range k.entries {
		s.Bytes += e.size
	}
	return s
}

// find is port n's snapshot id. Called with k.mu held.
func (k *Keeper) find(n int, id string) (*entry, error) {
	for _, e := range k.entries {
		if e.id == id && e.port == n && k.visible(e) {
			return e, nil
		}
	}
	if k.disk != nil && !k.disk.scanned {
		return nil, ErrSlow
	}
	return nil, ErrNone
}

// Read gives port n's snapshot id from byte at on, at most b's length and chunk; 0 at its end (or
// where a recording has come to).
func (k *Keeper) Read(n int, id string, b []byte, at int64) (int, error) {
	k.mu.Lock()
	e, err := k.find(n, id)
	if err != nil {
		k.mu.Unlock()
		return 0, err
	}
	if e.in.readers >= readers {
		k.mu.Unlock()
		return 0, ErrSlow
	}
	e.in.readers++ // until the storage has answered, not until we give up
	type answer struct {
		b   []byte
		err error
	}
	got := make(chan answer, 1)
	size := min(len(b), chunk)
	in := e.in
	in.do(func() {
		k.mu.Lock()
		name, head := e.name, e.head
		size = int(min(int64(size), e.size-head-at))
		k.mu.Unlock()
		a := answer{}
		if size > 0 {
			a.b = make([]byte, size)
			var n int
			if e.in != in { // moved to the storage meanwhile: asked for again
				a.err = ErrSlow
			} else if n, a.err = in.readAt(name, a.b, head+at); a.err == nil {
				a.b = a.b[:n]
			}
		}
		k.mu.Lock()
		in.readers--
		k.mu.Unlock()
		got <- a
	})
	k.mu.Unlock()
	t := time.NewTimer(slowAfter)
	defer t.Stop()
	select {
	case a := <-got:
		if a.err != nil {
			return 0, a.err
		}
		return copy(b, a.b), nil
	case <-t.C:
		return 0, ErrSlow
	}
}

// Delete removes port n's snapshot id. Nobody waits for the storage.
func (k *Keeper) Delete(n int, id string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	e, err := k.find(n, id)
	if err != nil {
		return err
	}
	if e.running {
		return ErrRunning
	}
	k.forget(e)
	e.in.do(func() { e.in.remove(e.name) })
	return nil
}

// forget takes e from the list. Called with k.mu held.
func (k *Keeper) forget(e *entry) {
	k.entries = slices.DeleteFunc(k.entries, func(x *entry) bool { return x == e })
}

// clean makes an alert's text fit for one line.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	for len(s) > quoteMax+40 {
		_, size := lastRune(s)
		s = s[:len(s)-size]
	}
	return s
}
