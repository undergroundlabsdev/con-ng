// SPDX-License-Identifier: GPL-2.0-only

package snapshot

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// place is a folder of snapshots and its writer: alone it touches the folder.
type place struct {
	k      *Keeper
	files  files
	memory bool
	limits limits
	wake   chan struct{}

	// Under k.mu.
	jobs    []func() // run by the writer, in turn, without k.mu
	recs    []*rec   // its recordings
	scanned bool     // its list is made
	callAt  time.Duration
	calls   bool          // it is in a call, since callAt
	badTo   time.Duration // it failed: not tried again before
	last    bool          // the writer ends when there is nothing left to do
	readers int           // texts being read

	// The writer's own.
	dirty    bool
	syncedAt time.Duration
	said     bool // the storage's failure is in the log
	buf, raw []byte
}

func newPlace(k *Keeper, f files, memory bool, l limits) *place {
	return &place{k: k, files: f, memory: memory, limits: l, wake: make(chan struct{}, 1)}
}

// start is called with k.mu held.
func (pl *place) start() {
	pl.k.left++
	go pl.write()
}

// do has the writer do something. Called with k.mu held.
func (pl *place) do(f func()) {
	pl.jobs = append(pl.jobs, f)
	pl.nudge()
}

func (pl *place) nudge() {
	select {
	case pl.wake <- struct{}{}:
	default:
	}
}

// slow says whether the storage does not answer. Called with k.mu held.
func (pl *place) slow() bool { return pl.calls && pl.k.clock()-pl.callAt >= slowAfter }

// call is every use of the folder: how long it takes is seen.
func (pl *place) call(f func() error) error {
	k := pl.k
	k.mu.Lock()
	pl.calls, pl.callAt = true, k.clock()
	k.mu.Unlock()
	err := f()
	k.mu.Lock()
	pl.calls = false
	k.mu.Unlock()
	return err
}

func (pl *place) readAt(name string, b []byte, at int64) (n int, err error) {
	err = pl.call(func() (err error) { n, err = pl.files.ReadAt(name, b, at); return })
	return n, err
}

func (pl *place) remove(name string) {
	if err := pl.call(func() error { return pl.files.Remove(name) }); err != nil {
		pl.failed(err)
	}
	pl.dirty = true
}

// failed says once that the folder cannot be used, until it can again.
func (pl *place) failed(err error) {
	if !pl.said {
		pl.said = true
		pl.k.logf("alert snapshots: %v", err)
	}
}

// write is the writer.
func (pl *place) write() {
	k := pl.k
	t := time.NewTicker(every)
	defer t.Stop()
	pl.scan()
	for {
		k.mu.Lock()
		jobs, recs := pl.jobs, slices.Clone(pl.recs)
		pl.jobs = nil
		k.mu.Unlock()
		for _, f := range jobs {
			f()
		}
		var made []*rec
		for _, r := range recs { // the lines before are what may be lost first
			if r.next == 0 && !pl.isMade(r) {
				if pl.make(r) {
					made = append(made, r)
				}
			}
		}
		for _, r := range recs {
			pl.more(r)
		}
		moved := pl.takeOver()
		k.mu.Lock()
		all := len(pl.recs) == 0
		k.mu.Unlock()
		if pl.dirty && (len(made) > 0 || moved || all || k.clock()-pl.syncedAt >= syncEvery) {
			for _, r := range recs { // it may take seconds
				pl.more(r)
			}
			if err := pl.call(pl.files.Sync); err != nil {
				pl.failed(err)
			}
			pl.dirty, pl.syncedAt = false, k.clock()
			for _, r := range made {
				pl.replace(r)
			}
		}
		k.mu.Lock()
		idle := len(pl.jobs) == 0 && len(pl.recs) == 0
		if idle && !pl.dirty && pl.last {
			k.done()
			k.mu.Unlock()
			return
		}
		again := len(pl.jobs) > 0 || pl.dirty && idle
		held := !pl.memory && slices.ContainsFunc(k.entries, func(e *entry) bool { return e.in == k.mem })
		k.mu.Unlock()
		switch {
		case again:
		case idle:
			pl.buf, pl.raw = nil, nil
			if !held {
				<-pl.wake
				continue
			}
			select { // what is in memory is tried again
			case <-pl.wake:
			case <-time.After(syncEvery):
			}
		default:
			select {
			case <-pl.wake:
			case <-t.C:
			}
		}
	}
}

func (pl *place) isMade(r *rec) bool {
	pl.k.mu.Lock()
	defer pl.k.mu.Unlock()
	return r.entry != nil
}

const machine = "con-ng-snapshot 1 "

// machineLine is a file's first line: whose it is, and what the list shows of it.
func machineLine(port int, owner string, at time.Time, alert string) string {
	return fmt.Sprintf("%s%d %s %d %s\n", machine, port, owner, at.Unix(), alert)
}

// parseMachine reads it; at is where the owner stands in it.
func parseMachine(b string) (e entry, at int64, ok bool) {
	line, _, whole := strings.Cut(b, "\n")
	rest, mine := strings.CutPrefix(line, machine)
	f := strings.SplitN(rest, " ", 4)
	if !whole || !mine || len(f) != 4 || f[1] == "" {
		return e, 0, false
	}
	port, err := strconv.Atoi(f[0])
	when, err2 := strconv.ParseInt(f[2], 10, 64)
	if err != nil || err2 != nil {
		return e, 0, false
	}
	return entry{port: port, owner: f[1], at: time.Unix(when, 0).UTC(), alert: f[3], head: int64(len(line)) + 1},
		int64(len(machine) + len(f[0]) + 1), true
}

const (
	cutShort = "\n[cut short: the console service ended]\n"
	endMark  = "[end: "
)

// scan makes the list, and ends what the service's end cut short.
func (pl *place) scan() {
	k := pl.k
	var names []string
	err := pl.call(func() (err error) { names, err = pl.files.List(); return })
	if err != nil && !(pl.memory && errors.Is(err, os.ErrNotExist)) {
		pl.failed(err)
	}
	var found []*entry
	var highest uint64
	head := make([]byte, 1024)
	for _, name := range names {
		m := fileName.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		num, _ := strconv.ParseUint(m[1], 10, 64)
		if num <= highestCounted {
			highest = max(highest, num)
		}
		id := strings.TrimSuffix(name, "."+m[2])
		n, err := pl.readAt(name, head, 0)
		if err != nil {
			pl.failed(err)
			continue
		}
		e, _, _ := parseMachine(string(head[:n])) // not one of ours: nobody's, the first to go
		e.id, e.num, e.name, e.in = id, num, name, pl
		if m[2] == "part" {
			pl.call(func() error { return pl.files.Append(name, []byte(cutShort)) })
			if pl.call(func() error { return pl.files.Rename(name, id+".txt") }) == nil {
				e.name = id + ".txt"
			}
			pl.dirty = true
		}
		if err := pl.call(func() (err error) { e.size, err = pl.files.Size(e.name); return }); err != nil {
			pl.failed(err)
			continue
		}
		found = append(found, &e)
	}
	k.mu.Lock()
	k.entries = append(k.entries, found...)
	k.num = max(k.num, highest)
	pl.scanned = true
	for _, x := range k.places() { // the storage's writer waits for both lists
		x.nudge()
	}
	k.mu.Unlock()
	pl.trim()
}

// room removes what has to go before one more is made, and says whether there is room then.
func (pl *place) room(more int) bool {
	k := pl.k
	for !pl.fits(more) {
		k.mu.Lock()
		e := k.first(pl)
		if e == nil {
			k.mu.Unlock()
			return false
		}
		k.forget(e)
		k.mu.Unlock()
		pl.remove(e.name)
	}
	return true
}

func (pl *place) fits(more int) bool {
	k := pl.k
	k.mu.Lock()
	defer k.mu.Unlock()
	n, bytes := more, int64(more)*int64(pl.limits.one)
	for _, e := range k.entries {
		switch {
		case e.in != pl:
			continue
		case e.running:
			bytes += int64(pl.limits.one)
		default:
			bytes += e.size
		}
		n++
	}
	return n <= k.cfg.Keep && bytes <= int64(pl.limits.all)
}

func (pl *place) trim() { pl.room(0) }

// first is who goes first: the oldest of those that nobody has any more, then the oldest of the
// port that has the most (so that a device that keeps shouting pushes out its own, not the first
// of an outage). nil: all are being recorded. Called with k.mu held.
func (k *Keeper) first(pl *place) (out *entry) {
	many := map[int]int{}
	for _, e := range k.entries {
		if e.in == pl && k.visible(e) {
			many[e.port]++
		}
	}
	has := func(e *entry) int { // nobody's: before all
		if !k.visible(e) {
			return 1 << 30
		}
		return many[e.port]
	}
	for _, e := range k.entries {
		if e.in == pl && !e.running && (out == nil || has(e) > has(out) || has(e) == has(out) && e.num < out.num) {
			out = e
		}
	}
	return out
}

func (pl *place) adopt(n int, old, owner string) {
	k := pl.k
	k.mu.Lock()
	k.own(n, old, owner)
	var all []*entry
	for _, e := range k.entries {
		if e.in == pl && e.port == n && e.owner == owner {
			all = append(all, e)
		}
	}
	k.mu.Unlock()
	head := make([]byte, 1024)
	for _, e := range all {
		got, err := pl.readAt(e.name, head, 0)
		if err != nil {
			continue
		}
		if m, at, ok := parseMachine(string(head[:got])); ok && m.owner == old && len(old) == len(owner) {
			if err := pl.call(func() error { return pl.files.Patch(e.name, []byte(owner), at) }); err != nil {
				pl.failed(err)
			}
			pl.dirty = true
		}
	}
}

// removeOwned removes all of a port that is gone.
func (pl *place) removeOwned(n int, owner string) {
	k := pl.k
	k.mu.Lock()
	var all []*entry
	for _, e := range k.entries {
		if e.in == pl && e.port == n && e.owner == owner && !e.running {
			all = append(all, e)
		}
	}
	for _, e := range all {
		k.forget(e)
	}
	k.mu.Unlock()
	for _, e := range all {
		pl.remove(e.name)
	}
}

// drop ends a recording without a snapshot. why "": its port is gone.
func (pl *place) drop(r *rec, why string) {
	k := pl.k
	k.mu.Lock()
	r.none = why
	pl.letGo(r)
	k.mu.Unlock()
}

// letGo is a recording's end. Called with k.mu held.
func (pl *place) letGo(r *rec) {
	pl.recs = slices.DeleteFunc(pl.recs, func(x *rec) bool { return x == r })
	if r.p.run == r {
		r.p.run = nil
	}
	pl.k.kick()
}

// make begins a recording: its file, with the lines before the alert. false: there is none.
func (pl *place) make(r *rec) bool {
	k := pl.k
	k.mu.Lock()
	gone := r.gone
	k.mu.Unlock()
	if gone {
		pl.drop(r, "")
		return false
	}
	if !pl.fits(1) && r.kind == latest { // the one it replaces goes now
		k.mu.Lock()
		old := r.p.latest
		if old != nil && old.in == pl && !old.running && slices.Contains(k.entries, old) {
			k.forget(old)
		} else {
			old = nil
		}
		k.mu.Unlock()
		if old != nil {
			pl.remove(old.name)
		}
	}
	if !pl.room(1) {
		pl.drop(r, "there is no room")
		return false
	}
	var random [4]byte
	rand.Read(random[:])
	k.mu.Lock()
	k.num++
	e := &entry{num: k.num, port: r.p.n, owner: r.owner, at: r.when.UTC().Truncate(time.Second), alert: r.text, running: true, in: pl}
	e.id = fmt.Sprintf("%06d-%s", e.num, hex.EncodeToString(random[:]))
	e.name = e.id + ".part"
	k.mu.Unlock()
	line := machineLine(e.port, e.owner, e.at, e.alert)
	e.head = int64(len(line))
	pl.buf = append(pl.buf[:0], line...)
	pl.buf = pl.before(pl.buf, r, e.id, r.label)
	size := int64(len(pl.buf))
	err := pl.call(func() error { return pl.files.Make(e.name) })
	if err == nil {
		if err = pl.call(func() error { return pl.files.Append(e.name, pl.buf) }); err != nil {
			pl.call(func() error { return pl.files.Remove(e.name) })
		}
	}
	if err != nil {
		pl.failed(err)
		if pl.memory {
			pl.drop(r, "the memory for it could not be had")
			return false
		}
		k.mu.Lock() // to the one in memory, by the poller
		pl.badTo = k.clock() + badFor
		pl.recs = slices.DeleteFunc(pl.recs, func(x *rec) bool { return x == r })
		if r.p.run == r { // (not when memory's writer has it by now)
			r.p.run = nil
		}
		if r.p.wait == nil && !r.gone && r.owner == r.p.owner {
			r.p.wait, r.in = r, nil
		} else {
			r.none = "the storage is full, or fails"
		}
		k.kick()
		k.mu.Unlock()
		return false
	}
	pl.said, pl.dirty = false, true
	k.mu.Lock()
	if r.gone { // its port is, or memory has it now
		k.mu.Unlock()
		pl.remove(e.name)
		pl.drop(r, "")
		return false
	}
	r.next, r.left = r.at, pl.limits.one-int(size-e.head)-pl.limits.tail-4<<10
	e.size, e.owner = size, r.owner // (adopted meanwhile: the file is marked by adopt, which comes after this)
	r.entry = e
	k.entries = append(k.entries, e)
	k.mu.Unlock()
	return true
}

// before is the text's head and the lines before the alert.
func (pl *place) before(out []byte, r *rec, id, label string) []byte {
	k := pl.k
	k.mu.Lock()
	from, conf, who := r.from, r.conf, people(r.people)
	k.mu.Unlock()
	var all []byte
	most := uint64(pl.limits.before - 2<<10) // the head is in it
	at := from
	if r.at > most && r.at-most > from {
		at = r.at - most
	}
	lost := uint64(0)
	cut := at > from
	for at < r.at {
		pl.raw = grown(pl.raw, chunk)
		n, gone := r.p.hub.ReadAt(pl.raw[:min(chunk, r.at-at)], at)
		if gone > 0 {
			all, cut = all[:0], true
			lost += gone
			if at += gone; at >= r.at {
				lost -= at - r.at
				break
			}
			n = min(n, int(r.at-at))
		}
		if n == 0 {
			break
		}
		all = append(all, pl.raw[:n]...)
		at += uint64(n)
	}
	lines := 0
	for i := len(all) - 1; i >= 0; i-- {
		if all[i] == '\n' {
			if lines == conf.Lines {
				all, cut = all[i+1:], false
				break
			}
			lines++
		}
	}
	if cut { // it begins within a line
		if i := slices.Index(all, '\n'); i >= 0 {
			all = all[i+1:]
		}
	}
	lines = strings.Count(string(all), "\n")
	out = fmt.Appendf(out, "con-ng snapshot %s\nport:      %s\nalert:     %s UTC  %s\nconnected: %s\nkept:      %d lines before, up to %d s after\n",
		id, label, r.when.UTC().Format("2006-01-02 15:04:05"), r.text, who, lines, conf.Seconds)
	out = append(out, "\n--- before (no times are known for these lines) ---\n"...)
	if lost > 0 {
		out = fmt.Appendf(out, "[%s bytes were overwritten before they could be saved]\n", thousands(lost))
	}
	out = append(out, all...)
	if len(all) > 0 && all[len(all)-1] != '\n' {
		out = append(out, '\n')
	}
	return append(out, "--- the alert, and what came after it ---\n"...)
}

func grown(b []byte, n int) []byte {
	if cap(b) < n {
		return make([]byte, n)
	}
	return b[:n]
}

func thousands(n uint64) string {
	s := strconv.FormatUint(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// view is what the writer needs of a recording's shared part.
type view struct {
	to     uint64
	ended  bool
	gone   bool
	why    string
	stamps []stamp
	notes  []note
	more   int
}

// more writes what has come since the last time, and the end.
func (pl *place) more(r *rec) {
	k := pl.k
	k.mu.Lock()
	if r.entry == nil || !r.entry.running {
		k.mu.Unlock()
		return
	}
	notes := r.notes
	if !r.ended { // not yet those of which it is not known that they came with the log on
		if i := slices.IndexFunc(notes, func(n note) bool { return n.heard >= r.to }); i >= 0 {
			notes = notes[:i]
		}
	}
	v := view{r.to, r.ended, r.gone, r.why, slices.Clone(r.stamps), slices.Clone(notes), r.more}
	k.mu.Unlock()
	if v.gone {
		k.mu.Lock()
		k.forget(r.entry)
		pl.letGo(r)
		k.mu.Unlock()
		pl.remove(r.entry.name)
		return
	}
	pl.buf = pl.buf[:0]
	for !r.full && r.next < v.to {
		pl.raw = grown(pl.raw, chunk)
		n, lost := r.p.hub.ReadAt(pl.raw[:min(chunk, v.to-r.next)], r.next)
		pl.skipped(r, &v, lost)
		n = min(n, int(v.to-r.next))
		if n <= 0 {
			break
		}
		had := len(pl.buf)
		used := pl.format(r, &v, pl.raw[:n], r.left)
		r.next += uint64(used)
		if r.left -= len(pl.buf) - had; used < n || r.left <= 0 {
			r.full = true
		}
		if len(pl.buf) >= chunk && !pl.put(r) {
			return
		}
	}
	if !v.ended {
		pl.put(r)
		return
	}
	if r.next < v.to {
		pl.tail(r, &v)
	}
	if r.mid {
		pl.buf = append(pl.buf, '\n')
	}
	for ; r.noted < len(v.notes); r.noted++ {
		pl.buf = appendNote(pl.buf, v.notes[r.noted])
	}
	if v.more > 0 {
		pl.buf = fmt.Appendf(pl.buf, "[%d more alerts]\n", v.more)
	}
	pl.buf = fmt.Appendf(pl.buf, "%s%s]\n", endMark, v.why)
	if !pl.put(r) {
		return
	}
	pl.finish(r)
}

// skipped says what was overwritten in the scrollback before it was read.
func (pl *place) skipped(r *rec, v *view, lost uint64) {
	if lost = min(lost, v.to-r.next); lost == 0 {
		return
	}
	if r.mid {
		pl.buf = append(pl.buf, '\n')
	}
	pl.buf = fmt.Appendf(pl.buf, "[%s bytes were overwritten before they could be saved]\n", thousands(lost))
	r.next, r.mid = r.next+lost, true // what follows is the middle of a line
}

// tail writes the last of what the device sent: a crash's end is always there.
func (pl *place) tail(r *rec, v *view) {
	had := len(pl.buf)
	was := *r
	for keep := uint64(pl.limits.tail); ; keep = keep * 3 / 4 { // the times make it longer
		if left := v.to - r.next; left > keep {
			if r.mid {
				pl.buf = append(pl.buf, '\n')
			}
			pl.buf = fmt.Appendf(pl.buf, "[%s bytes left out]\n", thousands(left-keep))
			r.next, r.mid = r.next+left-keep, true
		}
		from := len(pl.buf)
		for r.next < v.to {
			pl.raw = grown(pl.raw, chunk)
			n, lost := r.p.hub.ReadAt(pl.raw[:min(chunk, v.to-r.next)], r.next)
			pl.skipped(r, v, lost)
			if n = min(n, int(v.to-r.next)); n <= 0 {
				r.next = v.to
				break
			}
			pl.format(r, v, pl.raw[:n], 1<<30)
			r.next += uint64(n)
		}
		if len(pl.buf)-from <= pl.limits.tail+quoteMax || keep < 1<<9 {
			return
		}
		pl.buf = pl.buf[:had]
		r.next, r.mid, r.noted = was.next, was.mid, was.noted
	}
}

// format appends raw, which stands at r.next, with the time before each line and the other alerts
// where they were; at most room bytes more or less. It gives how much of raw it took.
func (pl *place) format(r *rec, v *view, raw []byte, room int) int {
	from, s := len(pl.buf), 0
	for i, c := range raw {
		if len(pl.buf)-from >= room {
			return i
		}
		if !r.mid {
			at := r.next + uint64(i)
			for r.noted < len(v.notes) && v.notes[r.noted].pos <= at {
				pl.buf = appendNote(pl.buf, v.notes[r.noted])
				r.noted++
			}
			for s+1 < len(v.stamps) && v.stamps[s+1].pos <= at {
				s++
			}
			pl.buf = v.stamps[s].at.UTC().AppendFormat(pl.buf, "15:04:05 ")
			r.mid = true
		}
		pl.buf = append(pl.buf, c)
		if c == '\n' {
			r.mid = false
		}
	}
	return len(raw)
}

func appendNote(b []byte, n note) []byte {
	return fmt.Appendf(b, "%s [another alert: %s]\n", n.at.UTC().Format("15:04:05"), n.text)
}

// put writes what is ready. false: the storage took it not, and the recording is over, with what
// was written until then.
func (pl *place) put(r *rec) bool {
	if len(pl.buf) == 0 {
		return true
	}
	err := pl.call(func() error { return pl.files.Append(r.entry.name, pl.buf) })
	k := pl.k
	k.mu.Lock()
	defer k.mu.Unlock()
	if err != nil {
		pl.failed(err)
		pl.badTo = k.clock() + badFor
		r.entry.running = false
		pl.letGo(r)
		return false
	}
	r.entry.size += int64(len(pl.buf))
	pl.buf, pl.dirty = pl.buf[:0], true
	return true
}

// finish gives a recording that is whole its name.
func (pl *place) finish(r *rec) {
	name := r.entry.id + ".txt"
	err := pl.call(func() error { return pl.files.Rename(r.entry.name, name) })
	if err != nil {
		pl.failed(err)
	}
	k := pl.k
	k.mu.Lock()
	defer k.mu.Unlock()
	if err == nil {
		r.entry.name = name
	}
	r.entry.running = false
	pl.dirty = true
	pl.letGo(r)
}

// replace removes the "latest" of the port that r, whose first lines are on the storage, takes the
// place of.
func (pl *place) replace(r *rec) {
	k := pl.k
	k.mu.Lock()
	defer k.mu.Unlock()
	if r.kind != latest || r.entry == nil || !k.visible(r.entry) {
		return
	}
	if old := r.p.latest; old != nil && old != r.entry && !old.running && slices.Contains(k.entries, old) {
		k.forget(old)
		old.in.do(func() { old.in.remove(old.name) })
	}
	r.p.latest = r.entry
}

// takeOver copies what is whole in memory to the storage (this one), and removes it there.
func (pl *place) takeOver() (moved bool) {
	k := pl.k
	if pl.memory {
		return false
	}
	for {
		k.mu.Lock()
		var e *entry
		if k.clock() >= pl.badTo && k.mem.scanned {
			for _, x := range k.entries {
				if x.in == k.mem && !x.running && (e == nil || x.num < e.num) {
					e = x
				}
			}
		}
		k.mu.Unlock()
		if e == nil {
			return moved
		}
		err := error(nil)
		if !pl.room(1) {
			err = errors.New("no room for what was kept in memory")
		} else if err = pl.copy(e); err == nil {
			moved, pl.dirty = true, true
		}
		if err != nil {
			pl.failed(err)
			k.mu.Lock()
			pl.badTo = k.clock() + badFor
			k.mu.Unlock()
		}
	}
}

func (pl *place) copy(e *entry) error {
	k := pl.k
	part, whole := e.id+".part", e.id+".txt"
	if err := pl.call(func() error { return pl.files.Make(part) }); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		pl.remove(part)
		return err
	}
	b := make([]byte, chunk)
	for at := int64(0); ; {
		n, err := k.mem.files.ReadAt(e.name, b, at) // memory: it answers
		if err == nil && n > 0 {
			err = pl.call(func() error { return pl.files.Append(part, b[:n]) })
		}
		if err != nil {
			pl.call(func() error { return pl.files.Remove(part) })
			return err
		}
		if n == 0 {
			break
		}
		at += int64(n)
	}
	if err := pl.call(func() error { return pl.files.Rename(part, whole) }); err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if !slices.Contains(k.entries, e) { // removed meanwhile
		pl.do(func() { pl.remove(whole) })
		return nil
	}
	old := e.name
	e.in, e.name = pl, whole
	k.mem.files.Remove(old) // (its writer may have ended; one reading it is told to ask again)
	return nil
}
