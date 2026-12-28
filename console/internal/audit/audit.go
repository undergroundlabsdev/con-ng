// SPDX-License-Identifier: GPL-2.0-only

// Package audit is the unit's record of who did what: logins, sessions on the ports,
// changes to ports, users and the network. One line an event, in the service's state:
// "2026-12-03 09:15:00 USER FROM WHAT" (UTC). Past its size the file becomes FILE.1 (the
// one before is dropped).
//
// FILE has every line, in the order they were written. What must not be pushed out of it by
// sessions, alerts and the like, which come in any number (logins, and changes to users,
// rights and settings), is also in a second file, FILE.keep (then FILE.keep.1).
// Tail puts the two together: the kept lines that FILE no longer has, then FILE. So an image
// that knows only FILE shows a whole record too. In all the files take at most four
// times Size: 512 KiB.
//
// Every line in the second file is of a Kind, and every kind has a share of it a day that all
// users together do not pass, so that whatever they do a week of administrators' changes stays
// (TestAWeekStays). A quarter of a share is only for the first line of each user that day, so
// that nobody uses up another's; and one user has a limit too. The kinds without a share are
// named (rules): what an administrator changes, a reset, a restore. Refused logins, which
// anyone on the network can cause, are counted by where they came from; logins by user, those
// of administrators apart. The last of a user's logins are only for sources the user has no
// line from that day. A source is an IPv4 address or an IPv6 /64 (srckey.Of).
//
// Past its limits a line is counted. The count is one line at the first of them, then after
// 1, 2, 4 and 8 h more if it grew (so that a power cut does not hide it), and for the whole
// day at its end or at the stop:
//
//	refused logins not kept one by one so far, in 3 h: 412, the last from 192.0.2.7
//	refused logins not kept one by one in the last 24 h: 900 from 192.0.2.7, 3 others
//
// One goroutine writes the lines, in order (queue.go). Whoever records waits until the line is
// written, but 2 s at most: a storage that hangs holds up no login. The line is written when
// the storage goes on; at most 64 KiB wait, and lines past that are counted in the record:
//
//	12 activity lines were lost: the storage was too slow
package audit

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"con-ng/console/internal/mship/srckey"
	"con-ng/console/internal/portlabel"
)

// The most bytes of a line's fields: what is longer is cut between characters and ends in
// "...". No request makes a longer line.
const (
	MaxWho  = 128
	MaxFrom = 256
	MaxWhat = 1536
)

// Size is the most bytes of each of the files: FILE, FILE.1, and the two of the second.
const Size = 128 << 10

// The limits of the second file, for each Day from the first line that counts. The shares
// and the counts of all kinds are less than a seventh of Size a day.
const (
	Day           = 24 * time.Hour
	refusedDay    = 1536 // bytes of refused logins
	changesDay    = 1536 // bytes of changes of ports
	loginsDay     = 3072 // bytes of logins of those who are no administrators
	adminsDay     = 2048 // bytes of administrators' logins
	stopsDay      = 2048 // bytes of systems' logs that stopped
	ownDay        = 512  // bytes of changes of the own password
	otherDay      = 1024 // bytes of lines of no kind of their own
	restartNoDay  = 768  // bytes of restarts refused at the front panel
	changesEach   = 8    // changes by one user on one port
	loginsEach    = 24   // logins by one user ...
	loginsAny     = 16   // ... of which the later ones are only from other sources than those before
	stopsEach     = 2    // stops of one system's log: it tells one a day (UTC), so two in 24 h
	ownEach       = 5    // changes by one user of the own password
	otherEach     = 12   // lines of no kind of their own, by one user
	restartNoEach = 3    // restarts refused at the front panel
	countMax      = 200  // bytes of a day's count, but for the last name in it
)

// Kind is what a line is about, for the second file.
type Kind int

const (
	Other       Kind = iota // anything not named below
	OwnPassword             // a user changed the own password
	AdminChange             // a setting, user or right changed by an administrator, or by root on the unit
	Reset                   // a factory reset, or one of the users
	Restore                 // settings restored
	event                   // Event
	refused                 // Refused
	change                  // Change
	login                   // Login
	adminLogin              // Login of an administrator
	logStop                 // LogStop
	restartNo               // RestartRefused
	count                   // the counts of the lines past their limits
	kinds
)

// rule is what the second file takes of a kind: all of it (free says why that is safe), nothing
// (never), or what the limits allow.
type rule struct {
	free  string
	never bool
	name  string // of its lines, in their count
	bytes int    // the most in a day, a quarter of it only for users' first lines
	each  int    // the most for one label, which is a user, a source, ... (0: no such limit)
	any   int    // past so many, only from a source the label has no line from (0: no such limit)
	slots int    // the most labels kept apart
}

var rules = [kinds]rule{
	Other:       {name: "other lines", bytes: otherDay, each: otherEach, slots: 64},
	OwnPassword: {name: "changes of the own password", bytes: ownDay, each: ownEach, slots: 64},
	AdminChange: {free: "an administrator can do more than push lines out"},
	Reset:       {free: "a factory reset removes the record itself; one of the users, from the front panel, takes somebody standing there for each line"},
	Restore:     {free: "only an administrator restores, and the service starts again"},
	event:       {never: true},
	refused:     {name: "refused logins", bytes: refusedDay, slots: 16},
	change:      {name: "changes of ports", bytes: changesDay, each: changesEach, slots: 64},
	login:       {name: "logins", bytes: loginsDay, each: loginsEach, any: loginsAny, slots: 64},
	adminLogin:  {name: "administrators' logins", bytes: adminsDay, each: loginsEach, any: loginsAny, slots: 64},
	logStop:     {name: "logs that stopped", bytes: stopsDay, each: stopsEach, slots: 16},
	restartNo:   {name: "refused restarts", bytes: restartNoDay, each: restartNoEach, slots: 4},
	count:       {free: "a few a day for each kind, and short"},
}

// limit is what one kind may take of the second file in a day.
type limit struct {
	rule
	open  bool
	since time.Time
	users map[string]bool // who had a line today
	spent int
	by    []counted
	other int       // left out, their label not kept apart
	left  int       // left out in all, and
	last  string    // the last of them
	told  int       // how many of left were told so far
	next  time.Time // when the next are, if there are more
	gap   time.Duration
	unit  bool // a line left out never leaves the unit: nor does the count
}

type counted struct {
	label      string
	kept, left int
	from       []string // the sources of the kept ones
}

// let says whether a line of n bytes by who, from source, is kept; one that is not is counted.
func (l *limit) let(who, label, source string, n int, now time.Time) bool {
	if !l.open {
		l.open, l.since, l.next, l.gap, l.users = true, now, now, time.Hour, map[string]bool{}
	}
	first := !l.users[who]
	l.users[who] = true
	label = cut(label, 96)
	i := slices.IndexFunc(l.by, func(c counted) bool { return c.label == label })
	if i < 0 && len(l.by) < l.slots {
		i = len(l.by)
		l.by = append(l.by, counted{label: label})
	}
	share := l.bytes
	if !first {
		share -= share / 4
	}
	keep := l.spent+n <= share
	if i < 0 {
		keep = keep && first
	} else if c := &l.by[i]; !first {
		keep = keep && (l.each == 0 || c.kept < l.each) &&
			(l.any == 0 || c.kept < l.any || !slices.Contains(c.from, source))
	}
	if keep {
		l.spent += n
		if i >= 0 {
			l.by[i].kept++
			if l.any > 0 && !slices.Contains(l.by[i].from, source) {
				l.by[i].from = append(l.by[i].from, source)
			}
		}
		return true
	}
	if i >= 0 {
		l.by[i].left++
	} else {
		l.other++
	}
	l.left++
	if l.last = label; source != "" && l.any > 0 {
		l.last = cut(label+" from "+source, 96)
	}
	return false
}

// hours is d in hours, rounded up, at least one.
func hours(d time.Duration) int { return max(1, int((d+time.Hour-1)/time.Hour)) }

// end ends the day if it is over, or anyway, and gives the text of its count; or that of the count
// so far, if it is time for it. "" for none.
func (l *limit) end(now time.Time, anyway bool) string {
	took := now.Sub(l.since)
	switch {
	case !l.open:
		return ""
	case !anyway && took < Day:
		if l.left == l.told || now.Before(l.next) {
			return ""
		}
		l.told, l.next, l.gap = l.left, now.Add(l.gap), 2*l.gap
		return fmt.Sprintf("%s not kept one by one so far, in %d h: %d, the last %s", l.name, hours(took), l.left, l.last)
	}
	var b strings.Builder
	other := l.other
	for _, c := range l.by {
		switch {
		case c.left == 0:
		case b.Len() > countMax:
			other += c.left
		default:
			fmt.Fprintf(&b, ", %d %s", c.left, c.label)
		}
	}
	if other > 0 {
		fmt.Fprintf(&b, ", %d others", other)
	}
	*l = limit{rule: l.rule}
	if b.Len() == 0 {
		return ""
	}
	return fmt.Sprintf("%s not kept one by one in the last %d h: %s", l.name, hours(took), b.String()[2:])
}

// Audit writes the record.
type Audit struct {
	path string
	max  int64 // 0: another program's record (Outside)
	now  func() time.Time
	mu   sync.Mutex
	// under mu
	limits  [kinds]limit
	unsaved bool // the last line could not be written, or not yet
	queue   queue

	// Tap, if set, is called for each line Record writes (after cleaning; "-" is passed as
	// ""): the event ring's copy of the activity. It must not wait. A marked line
	// (RecordMarked) never goes to it: its mark would be lost.
	Tap func(who, from, what string)
	// Of, if set, says what is written after a user's name in the record (" (from mothership)").
	// The tap is given the name alone. Set it before the first line of a user.
	Of func(who string) string
	// TapMarked, if set, is called in Tap's place, with the line's mark (RecordMarked; an
	// empty one for a line Record writes).
	TapMarked func(who, from, what string, m Mark)
}

// Mark says what a line of the record is about, for those outside the unit who read the
// event ring (mothership, through the console service's mothership socket). The record
// itself is the same for every line: the unit's own activity page shows each in full.
type Mark struct {
	// System is the defined system (101-116) the line is about; 0 for none. Such a line
	// goes only to a mothership the unit lets see its systems.
	System int
	// Safe is the text of a line about a system for a mothership let see the systems below
	// manage: what happened, without the system's host, its user name and anything else only
	// an administrator sees (key names, fingerprints, algorithms, the words of the device or
	// of the SSH client). "": the line is not for such a mothership at all.
	Safe string
	// Plain is the text of a line that names systems without being about one (a user's
	// grants), without them, for a mothership not let see the systems; "" for none.
	Plain string
	// Outside is the text of a line that names USB consoles without being about one (a
	// user's grants), without them: what goes to the ring in the line's place (TapMarked
	// gets it as the text).
	Outside string
	// USB is the USB console (201-216) the line is about; 0 for none. UnitOnly is set with it:
	// the line goes only to a mothership the unit lets see its USB consoles, and only as Safe
	// says it: without the adapter's serial number, socket, vendor and own words. "": not at all.
	USB int
	// UnitOnly: the line never leaves the unit (the key store's, the USB consoles' but for USB).
	UnitOnly bool
}

// UnitOnly marks a line that never leaves the unit.
var UnitOnly = Mark{UnitOnly: true}

// About marks a line about port n: a defined system's mark for 101-116, a USB console's for
// 201-216 (without a Safe text no mothership gets it), none for a serial port. Its text must hold no host or user name.
func About(n int) Mark {
	if portlabel.IsSystem(n) {
		return Mark{System: n}
	}
	if portlabel.IsUSB(n) {
		return Mark{USB: n, UnitOnly: true}
	}
	return Mark{}
}

// AboutWith is About for a line whose text holds what only an administrator sees, safe
// being the text without it.
func AboutWith(n int, safe string) Mark {
	m := About(n)
	if m.System != 0 || m.USB != 0 {
		m.Safe = safe
	}
	return m
}

// New writes the record to path, keeping it and the one before it under max bytes each, and
// the second file and the one before it too.
func New(path string, max int64) *Audit {
	a := &Audit{path: path, max: max, now: time.Now}
	a.queue.write = add
	for k, r := range rules {
		a.limits[k].rule = r
	}
	return a
}

// Outside is the record at path for a program outside the service that runs on: the front panel
// (con-consoled panel). Its lines are added as Append adds them, and it has limits as the service
// has, of its own: whoever runs it calls Count now and then, and Close at its end.
func Outside(path string, now func() time.Time) *Audit {
	a := New(path, 0)
	a.now = now
	return a
}

// keepPath is the second file of the record at path.
func keepPath(path string) string { return path + ".keep" }

// clean keeps a field to one line of printable text.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// cut is clean, with at most max bytes kept: a longer one ends in "...".
func cut(s string, max int) string {
	if s = clean(s); len(s) <= max {
		return s
	}
	n := max - 3
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

// dash gives "-" (nobody, nowhere) as "".
func dash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

// Record adds a line of kind k: who (a user, or "-"), from where (an address, or ""), and what.
// A record that cannot be written is not an error for the caller: the event happened. The line
// is kept from being pushed out, within its kind's limit. Event, Login, Refused and Change
// have kinds of their own.
func (a *Audit) Record(k Kind, who, from, what string) {
	a.record(who, from, what, true, Mark{}, k, "", "")
}

// TryRecord is Record for a caller that says when the line could not be written, or not yet (ErrLate).
func (a *Audit) TryRecord(k Kind, who, from, what string) error {
	return a.record(who, from, what, true, Mark{}, k, "", "")
}

// RecordMarked is Record for a line with a mark (see Mark).
func (a *Audit) RecordMarked(k Kind, who, from, what string, m Mark) {
	a.record(who, from, what, true, m, k, "", "")
}

// Event adds a line that later ones may push out: sessions, transfers, what the unit itself
// sees.
func (a *Audit) Event(who, from, what string, m Mark) {
	a.record(who, from, what, true, m, event, "", "")
}

// TryEvent is Event for a caller that says when the line could not be written.
func (a *Audit) TryEvent(who, from, what string) error {
	return a.record(who, from, what, true, Mark{}, event, "", "")
}

// RecordOnly is Event without the tap: for events that reach the ring in their own kind
// (alerts, acknowledgements).
func (a *Audit) RecordOnly(who, from, what string) {
	a.record(who, from, what, false, Mark{}, event, "", "")
}

// Refused adds a refused login, tried from source: kept within the refusals' limit.
func (a *Audit) Refused(who, from, source, what string) {
	a.record(who, from, what, true, Mark{}, refused, "from "+srckey.Of(source), "")
}

// Login adds an accepted login, made from source, of an administrator or not: kept within the
// limits for its user, and for all of them.
func (a *Audit) Login(admin bool, who, from, source, what string) {
	k := login
	if admin {
		k = adminLogin
	}
	a.record(who, from, what, true, Mark{}, k, "by "+who, srckey.Of(source))
}

// Change adds a change of port n that whoever manages it may make: kept within a limit, but
// for an administrator's (admin), which the others' leave their room.
func (a *Audit) Change(admin bool, n int, who, from, what string, m Mark) {
	k := change
	if admin {
		k = AdminChange
	}
	at := fmt.Sprintf("port %d", n)
	if portlabel.IsUSB(n) {
		at = portlabel.Label(n)
	}
	a.record(who, from, what, true, m, k, "by "+who+" on "+at, "")
}

// LogStop adds that defined system n's log keeps nothing more that day: kept, as somebody who may
// use the system can bring it about and nothing of the others' sessions is kept then. It is
// limited by system, not by user.
func (a *Audit) LogStop(n int, what string) {
	a.record("-", "", what, true, About(n), logStop, "of "+portlabel.Label(n), "")
}

// RestartRefused adds that a restart asked for at the front panel was refused (what says why).
// Anyone standing there can bring it about, every few seconds: kept within a limit.
func (a *Audit) RestartRefused(what string) error {
	return a.record("", "panel", what, true, Mark{}, restartNo, "at the front panel", "")
}

// Count records the counts that are due. Every line does that too; a program that seldom has
// one calls it.
func (a *Audit) Count() {
	a.count(false)
	if l := a.last(); l != nil {
		a.wait(l)
	}
}

// Close records what is counted so far, and waits for the lines not written yet, 2 s at most: at
// the service's stop. The record may still be written after it.
func (a *Audit) Close() {
	if a != nil {
		a.count(true)
		a.mu.Lock()
		if a.queue.lost > 0 && a.queue.busy { // not only once the writer comes to it: nobody waits for that
			a.queue.push(a.countLost())
		}
		a.mu.Unlock()
		if l := a.last(); l != nil {
			a.waitFor(l, patience)
		}
	}
}

// Unsaved says that the record misses its last line: it could not be written.
func (a *Audit) Unsaved() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.unsaved
}

// count records the counts of the days that are over, or all. It does not wait for them.
func (a *Audit) count(all bool) {
	a.mu.Lock()
	now := a.now()
	var texts [kinds]string
	var unit [kinds]bool
	for k := range a.limits {
		unit[k] = a.limits[k].unit // end may begin a new day
		texts[k] = a.limits[k].end(now, all)
	}
	a.mu.Unlock()
	for k, t := range texts {
		m := Mark{}
		if Kind(k) == logStop || unit[k] {
			m = UnitOnly // it names systems, several maybe, or a USB console
		}
		if t != "" {
			a.add("-", "-", t, true, m, count, "", "")
		}
	}
}

func (a *Audit) record(who, from, what string, tap bool, m Mark, k Kind, label, source string) error {
	if a == nil {
		return nil
	}
	a.count(false)
	l := a.add(who, from, what, tap, m, k, label, source)
	if a.over(k) {
		a.count(false)
	}
	return a.wait(l)
}

// over says whether a line of kind k was left out today and none is told yet: that is at once.
func (a *Audit) over(k Kind) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.limits[k].left > 0 && a.limits[k].told == 0
}

// add puts a line with those to be written, or counts it if they are too many, and tells the tap.
func (a *Audit) add(who, from, what string, tap bool, m Mark, k Kind, label, source string) *waiting {
	if who = cut(who, MaxWho); who == "" {
		who = "-"
	}
	if from = cut(from, MaxFrom); from == "" {
		from = "-"
	}
	named := who
	if a.Of != nil && who != "-" {
		named += a.Of(who)
	}
	what = cut(what, MaxWhat)
	m.Safe, m.Plain = cut(m.Safe, MaxWhat), cut(m.Plain, MaxWhat)
	switch {
	case tap && a.TapMarked != nil:
		told := what
		if m.Outside != "" {
			told, m.Outside = cut(m.Outside, MaxWhat), ""
		}
		defer func() { a.TapMarked(dash(who), dash(from), told, m) }()
	case tap && a.Tap != nil && m == (Mark{}):
		// the plain tap cannot carry a mark: a marked line never goes through it
		defer func() { a.Tap(dash(who), dash(from), what) }()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	line := lineOf(now, named, from, what)
	if label == "" {
		label = "by " + who
	}
	by := who
	if k == logStop {
		by = label // each system's first is one, as each user's
	}
	most := queueBytes
	if low[k] {
		most -= queueBytes / 4
	}
	if !a.queue.room(len(line), most) {
		a.queue.lost++
		a.unsaved = true
		return lost
	}
	l := &waiting{line: line, done: make(chan struct{})}
	if r := &rules[k]; r.never || r.free == "" && !a.limits[k].let(by, label, source, len(line), now) {
		a.limits[k].unit = a.limits[k].unit || m.UnitOnly
	} else {
		l.keep = true
	}
	a.put(l)
	return l
}

// add writes a line at the end of the file at path, which is moved aside first if the line
// would take it past max (0: the service does that, not this program).
func add(path string, max int64, line string) error {
	if max == 0 {
		return appendLine(path, line)
	}
	// Lstat and rename act on the names alone: a link there is moved, never followed.
	if fi, err := os.Lstat(path); err == nil && fi.Size()+int64(len(line)) > max {
		os.Rename(path, path+".1")
	}
	f, err := open(path)
	if err != nil {
		return err
	}
	_, err = f.WriteString(line)
	return errors.Join(err, f.Close())
}

// open opens a file of the record to add to it. Root writes it too (the commands on the unit), in a
// directory the service's account owns: whatever that account puts under the name, no link
// is followed and only a plain file with no other name is written. All of it is checked on
// the file opened, so there is nothing to race. A file root writes is given to the
// directory's owner (a new one would be root's, and the service could not add to it).
func open(path string) (*os.File, error) {
	// O_NONBLOCK: a FIFO there must not hold the caller.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); !fi.Mode().IsRegular() || !ok || st.Nlink != 1 {
			err = fmt.Errorf("%s is not a plain file", path)
		}
	}
	if err == nil && os.Geteuid() == 0 {
		var di os.FileInfo
		if di, err = os.Lstat(filepath.Dir(path)); err == nil {
			if st, ok := di.Sys().(*syscall.Stat_t); ok {
				err = f.Chown(int(st.Uid), int(st.Gid))
			}
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// lineOf is a line of the record, its fields already clean.
func lineOf(at time.Time, who, from, what string) string {
	return fmt.Sprintf("%s %s %s %s\n", at.UTC().Format("2006-01-02 15:04:05"), who, from, what)
}

// Append adds an event to the record at path from outside the service: root's programs,
// the commands run with doas (the front panel, which runs on, has Outside). The line is the one
// Record writes (who "" is "-", as from), added at the end of the file as it is; the service
// moves the file aside past its size at its next line, as ever. The record is in the
// service's own directory, so root never follows a link there, never writes to a file with
// another name (a hard link to one of root's) or to anything but a plain file, and as root
// writes only to a file of the directory's owner. With no record yet one is made (mode
// 0600), given to the directory's owner. Its lines do not reach the event ring (mothership's
// copy of the activity): only the running service's do. The second file gets the line only if
// its kind has no limit: what others wrote today is not known here.
func Append(path string, k Kind, who, from, what string, at time.Time) error {
	if who = cut(who, MaxWho); who == "" {
		who = "-"
	}
	if from = cut(from, MaxFrom); from == "" {
		from = "-"
	}
	line := lineOf(at, who, from, cut(what, MaxWhat))
	err := appendLine(path, line)
	if rules[k].free != "" {
		err = errors.Join(err, appendLine(keepPath(path), line))
	}
	return err
}

func appendLine(path, line string) error {
	di, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return err
	}
	dst, ok := di.Sys().(*syscall.Stat_t)
	if !ok || !di.IsDir() {
		return fmt.Errorf("%s: not a directory", filepath.Dir(path))
	}
	root := os.Geteuid() == 0
	flags := os.O_WRONLY | os.O_APPEND | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	f, err := os.OpenFile(path, flags, 0)
	if errors.Is(err, os.ErrNotExist) {
		f, err = os.OpenFile(path, flags|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil && root {
			if err = f.Chown(int(dst.Uid), int(dst.Gid)); err != nil {
				f.Close()
				return err
			}
		}
	}
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.Mode().IsRegular() || !ok:
		return fmt.Errorf("%s: not a plain file", path)
	case st.Nlink != 1:
		return fmt.Errorf("%s: a file with another name", path)
	case root && st.Uid != dst.Uid:
		return fmt.Errorf("%s: not the directory owner's", path)
	}
	_, err = f.WriteString(line)
	return err
}

// Tail gives the last n lines of the record, or with q the last n lines that hold q (case
// ignored): the kept lines that the record no longer has, then the record (both files).
func Tail(path string, n int, q string) (string, error) {
	q = strings.ToLower(q)
	var lines []string
	for _, l := range together(read(path), read(keepPath(path))) {
		if q == "" || strings.Contains(strings.ToLower(l), q) {
			lines = append(lines, l)
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	if len(lines) == 0 {
		return "", nil
	}
	return strings.Join(lines, "\n") + "\n", nil
}

// read gives the lines of the file at path, those of the one before it first. One that
// cannot be read has none.
func read(path string) (lines []string) {
	for _, p := range []string{path + ".1", path} {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			lines = append(lines, sc.Text())
		}
		f.Close()
	}
	return lines
}

// together puts the kept lines that log does not have in their places. Both are in the order
// written, whatever the clock said then, and log has every line since its first: a kept line
// it does not have is older than all of it, or (its writing failed) comes after the kept
// line before it.
func together(log, keep []string) []string {
	if len(keep) == 0 {
		return log
	}
	at := make(map[string][]int, len(keep)) // where log has each kept line
	for _, l := range keep {
		at[l] = nil
	}
	for i, l := range log {
		if p, ok := at[l]; ok {
			at[l] = append(p, i)
		}
	}
	// From the last back, so that of lines alike the newest are taken as the same.
	in, end := make([]int, len(keep)), len(log)
	for k := len(keep) - 1; k >= 0; k-- {
		in[k] = -1
		p := at[keep[k]]
		for len(p) > 0 && p[len(p)-1] >= end {
			p = p[:len(p)-1]
		}
		if at[keep[k]] = p; len(p) > 0 {
			in[k], end = p[len(p)-1], p[len(p)-1]
		}
	}
	out, from := make([]string, 0, len(log)+len(keep)), 0
	for k, l := range keep {
		if in[k] < 0 {
			out = append(out, l)
		} else {
			out = append(out, log[from:in[k]+1]...)
			from = in[k] + 1
		}
	}
	return append(out, log[from:]...)
}
