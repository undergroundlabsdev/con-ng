// SPDX-License-Identifier: GPL-2.0-only

package usbport

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/alert"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/portlog"
	"con-ng/console/internal/portops"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/snapshot"
)

const (
	every       = 2 * time.Second        // between two looks at sysfs
	gap         = 500 * time.Millisecond // the least between two, when a port asks for one
	limit       = 10 * time.Second       // for what is asked of an adapter
	errorPause  = 5 * time.Second        // before a port that failed is opened again
	stillThere  = time.Second            // an adapter still there so long after a read error has failed, not gone
	stopTime    = time.Second            // Stop waits so long at most
	settleTime  = 10 * time.Second       // for root's half to give the node to the service
	unsteadyIn  = time.Minute            // more than unsteadyMax pluggings within it ...
	unsteadyMax = 4
	unsteadyFor = 30 * time.Second // ... and the adapter is opened only after staying so long
	budgetTime  = 10 * time.Minute // at most budgetMax plug events are recorded in it
	budgetMax   = 20
	pathsEvery  = time.Minute // between two writings of the file for a new socket alone
)

// Refusals. A handler tells what each is by errors.Is.
var (
	ErrNoPort   = errors.New("no such USB console")
	ErrConflict = errors.New("") // wrapped by those the state refuses (conflict)
)

type conflict string

func (c conflict) Error() string        { return string(c) }
func (c conflict) Is(target error) bool { return target == ErrConflict }

// Manager keeps the USB consoles: it follows the adapters and gives each port that is set up
// its hub in the unit's set of ports.
type Manager struct {
	State string // the service's state folder
	Ports *portset.Set
	Sys   string // sysfs ("/sys")
	Dev   string // the nodes ("/dev")

	Change    func(by, text string)             // the activity record's lines of an administrator's changes
	Event     func(n int, text, safe string)    // its lines of what happened by itself: about port n (0: none), safe for a mothership that sees it ("": not for one)
	OnAck     func(n int, by string, count int) // told each acknowledgement (nil: none)
	Alert     func(n int, label, text string)   // told each alert (nil: none)
	Users     func() map[string]int             // the users there are, with their uids (nil: not asked)
	Clash     func(n, sshAt int) error          // whether SSH there would share another port's TCP port (nil: never)
	Syslog    portcfg.Syslog                    // the way to the syslog server (nil: none)
	Logf      func(format string, args ...any)  // the service's log
	Snapshots *snapshot.Keeper                  // what a port shows around its alerts (nil: not kept)
	Ending    *portlog.Ending                   // ends the logs at Stop, and is to be waited for (nil: Stop does both)
	// LogDir is the log storage, "" for none yet; LogsWait: it is being checked, and what
	// comes is kept until SetLogDir.
	LogDir   string
	LogsWait bool

	// For tests: 0 or nil is what the unit has.
	Every, Limit, Pause time.Duration
	Open                func(path string, s port.Settings) (port.Port, error)
	now                 func() time.Time

	ctx    context.Context
	cancel context.CancelFunc
	runs   sync.WaitGroup
	kick   chan struct{}
	alertQ chan func()

	finder *finder

	set sync.Mutex // one change of the ports or of the file at a time; nothing slow under it

	heldW sync.Mutex // one writing of the list of held logs at a time, taken before mu

	mu       sync.Mutex // what follows; taken last, held for nothing that waits
	broken   error
	defs     []Def // by number
	consoles map[int]*console
	adapters []adapter
	ignored  int
	plugs    map[string]*plug // by place
	looked   chan struct{}    // closed at the end of each look
	lookAt   time.Time        // when the last look began
	first    bool             // the first look is done
	blind    bool             // the last look could not be made (look's own)
	frozen   bool             // a restore wrote the file: not written (Freeze)
	unsaved  bool             // a new socket is not on file yet
	savedAt  time.Time
	events   int // recorded since budgetAt
	dropped  int
	budgetAt time.Time
	held     map[int]bool // numbers whose log folder is a former port's (aside.go)
	fresh    map[int]bool // set up while there was no log storage
}

// plug is what is known of a socket's adapter's comings.
type plug struct {
	key   string
	times []time.Time
	since time.Time
	told  bool // that it comes and goes: it is unsteady until it has stayed
}

// console is one port.
type console struct {
	m      *Manager
	n      int
	hub    *hub.Hub
	cancel context.CancelFunc
	op     sync.Mutex // one change of it at a time, taken before m.set; may be held for as long as an adapter lets one wait

	// Under m.mu.
	log     *portlog.Log
	waiting bool // it waits for the storage
	watch   *alert.Watch
	pending portcfg.Pending
	busy    time.Time // since when an open or a close is under way; zero: none
	failed  error     // why it could not be opened, for errorPause
	failAt  time.Time
	failKey string
	key     string        // the adapter it has ("": none)
	left    chan struct{} // closed when that one leaves it; nil until somebody asks (Reach)
}

// sees notes the adapter the port has now, and tells who waits for the former one that it is
// gone. Called with m.mu held.
func (c *console) sees() {
	a, _ := c.m.adapterOf(c.n)
	if c.key != a.key {
		c.leaves()
	}
	c.key = a.key
}

// leaves is sees' telling.
func (c *console) leaves() {
	if c.left != nil {
		close(c.left)
		c.left = nil
	}
}

// Start reads the ports, looks at the adapters, and follows them until Stop. A file that
// cannot be used is the error: there are no USB consoles then, and every change is refused.
func (m *Manager) Start(ctx context.Context) error {
	if m.Every == 0 {
		m.Every = every
	}
	if m.Limit == 0 {
		m.Limit = limit
	}
	if m.Pause == 0 {
		m.Pause = errorPause
	}
	if m.Open == nil {
		m.Open = func(path string, s port.Settings) (port.Port, error) { return port.OpenAdapter(path, s)() }
	}
	if m.now == nil {
		m.now = time.Now
	}
	defs, err := Load(m.State)
	made := err == nil && takeIDs(m.State, defs, false)
	m.mu.Lock() // Label may be asked already
	m.consoles, m.plugs = map[int]*console{}, map[string]*plug{}
	m.held, m.fresh = map[int]bool{}, map[int]bool{}
	m.looked, m.kick = make(chan struct{}), make(chan struct{}, 1)
	m.broken, m.defs = err, defs
	m.mu.Unlock()
	if err != nil {
		return err
	}
	m.finder = &finder{sys: m.Sys}
	m.ctx, m.cancel = context.WithCancel(ctx)
	m.alertQ = make(chan func(), 64)
	m.loadHeld()
	m.keepIDs(defs, made)
	m.look()
	for _, d := range defs {
		m.add(d)
	}
	m.runs.Add(2)
	go func() {
		defer m.runs.Done()
		for {
			select {
			case f := <-m.alertQ:
				f()
			case <-m.ctx.Done():
				return
			}
		}
	}()
	go func() {
		defer m.runs.Done()
		m.follow()
	}()
	return nil
}

// Stop ends the ports, and closes their logs. All that waits for an adapter ends with m.ctx,
// so this is over at once; should something hold it up all the same, it goes on after
// stopTime: the service's end has 25 s in all (S70console).
func (m *Manager) Stop() {
	if m.cancel == nil {
		return
	}
	m.set.Lock()
	m.cancel()
	m.set.Unlock()
	ended := make(chan struct{})
	go func() { m.runs.Wait(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(stopTime):
		m.logf("the USB consoles did not end within %v", stopTime)
	}
	m.set.Lock()
	m.mu.Lock()
	all, defs, unsaved := m.all(), m.defs, m.unsaved && !m.frozen
	m.mu.Unlock()
	if unsaved { // the socket a port was found in last
		if err := m.save(defs); err != nil {
			m.logf("the USB consoles' file could not be written: %v", err)
		}
	}
	m.set.Unlock()
	for _, c := range all {
		c.setLog(false) // from now on for good, whoever is still at it
	}
}

// FileUnsaved says, after Stop, that the file could not be written at the end.
func (m *Manager) FileUnsaved() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.unsaved && !m.frozen && m.broken == nil
}

// Err is why there are no USB consoles, nil while there may be.
func (m *Manager) Err() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.broken
}

func (m *Manager) logf(format string, args ...any) {
	if m.Logf != nil {
		m.Logf(format, args...)
	}
}

func (m *Manager) change(by, text string) {
	if m.Change != nil {
		m.Change(by, text)
	}
}

// told is a line of what happened by itself.
type told struct {
	n          int
	text, safe string // as Manager.Event has them
}

func (m *Manager) event(t told) {
	if m.Event != nil {
		m.Event(t.n, t.text, t.safe)
	}
}

// plain is a line without a port, or for the unit alone.
func plain(text string) told { return told{text: text} }

// all is the consoles. Called with m.mu held.
func (m *Manager) all() []*console {
	out := make([]*console, 0, len(m.consoles))
	for _, c := range m.consoles {
		out = append(out, c)
	}
	return out
}

// Defs is the ports, by number.
func (m *Manager) Defs() []Def {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.defs)
}

// Def is port n; false if it is not set up.
func (m *Manager) Def(n int) (Def, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.def(n)
}

func (m *Manager) def(n int) (Def, bool) {
	for _, d := range m.defs {
		if d.N == n {
			return d, true
		}
	}
	return Def{}, false
}

// follow looks at the adapters every m.Every, and when a port asks for it.
func (m *Manager) follow() {
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-time.After(m.Every):
		case <-m.kick:
			select {
			case <-m.ctx.Done():
				return
			case <-time.After(min(gap, m.Every)):
			}
		}
		m.look()
	}
}

// look finds the adapters there are now, and which port each is.
func (m *Manager) look() {
	began := m.now()
	found, ignored, err := m.finder.scan()
	if err != nil { // what there was is taken to be there still
		if !m.blind {
			m.logf("the USB adapters cannot be looked at: %v", err)
		}
		m.blind = true
		return
	}
	m.blind = false
	m.set.Lock()
	defer m.set.Unlock()
	dropped := m.gone()
	m.mu.Lock()
	defs, shared, moved := match(found, m.defs)
	m.defs = defs
	was := map[string]adapter{}
	for _, a := range m.adapters {
		was[a.place()] = a
	}
	var said []told
	for i := range found {
		a := &found[i]
		p := m.plugs[a.place()]
		if p == nil {
			p = &plug{}
			m.plugs[a.place()] = p
		}
		if p.key != a.key {
			p.key, p.since = a.key, began
			p.times = append(p.times, began)
		}
		p.times = slices.DeleteFunc(p.times, func(t time.Time) bool { return began.Sub(t) > unsteadyIn })
		if n := len(p.times) - unsteadyMax - 2; n > 0 {
			p.times = slices.Delete(p.times, 0, n)
		}
		stayed := began.Sub(p.since)
		switch {
		case stayed < 0 || stayed >= unsteadyFor: // a clock that was set back is no reason to keep it closed
			p.told = false
			if len(p.times) > unsteadyMax {
				p.times = nil
			}
		case p.told || len(p.times) > unsteadyMax:
			a.unsteady = true
			if !p.told {
				p.told = true
				said = append(said, plain(fmt.Sprintf("the USB adapter in socket %s comes and goes: it is opened when it has stayed %d s", a.id.Path, int(unsteadyFor.Seconds()))))
			}
		}
	}
	for at, p := range m.plugs {
		here := slices.ContainsFunc(found, func(a adapter) bool { return a.place() == at })
		if !here && (len(p.times) == 0 || began.Sub(p.times[len(p.times)-1]) > unsteadyIn) {
			delete(m.plugs, at)
		}
	}
	for _, n := range shared {
		said = append(said, told{n, portlabel.Label(n) + " is known by its socket from now on: another adapter has its serial number",
			portlabel.Label(n) + ": another adapter says it is the same one"})
	}
	if m.first {
		said = append(said, m.plugEvents(began, was, found)...)
	}
	m.adapters, m.ignored, m.first = found, ignored, true
	for _, c := range m.consoles {
		c.sees()
	}
	m.unsaved = m.unsaved || moved
	write := !m.frozen && (dropped || len(shared) > 0 || m.unsaved && (m.savedAt.IsZero() || began.Sub(m.savedAt) >= pathsEvery || began.Before(m.savedAt)))
	m.lookAt = began
	close(m.looked)
	m.looked = make(chan struct{})
	m.mu.Unlock()
	if write {
		if err := m.save(defs); err != nil {
			m.logf("the USB consoles' file could not be written: %v", err)
		}
	}
	for _, t := range said {
		m.event(t)
	}
}

// plugEvents is the lines for what came and went since the last look, within the budget.
// Called with m.mu held.
func (m *Manager) plugEvents(at time.Time, was map[string]adapter, found []adapter) (out []told) {
	say := func(t told) {
		if d := at.Sub(m.budgetAt); d < 0 || d >= budgetTime {
			if m.dropped > 0 {
				out = append(out, plain(fmt.Sprintf("%d more pluggings in and out were not recorded", m.dropped)))
			}
			m.budgetAt, m.events, m.dropped = at, 0, 0
		}
		if m.events++; m.events > budgetMax {
			m.dropped++
			return
		}
		out = append(out, t)
	}
	own := func(n int, what string) {
		what = portlabel.Label(n) + what
		say(told{n, what, what})
	}
	is, came := map[int]adapter{}, map[string]bool{}
	for _, a := range found {
		if a.n != 0 {
			is[a.n] = a
		}
		came[a.key] = true
	}
	old := map[string]bool{}
	for _, a := range was {
		old[a.key] = true
	}
	for _, n := range slices.Sorted(func(yield func(int) bool) {
		for _, a := range was {
			if a.n != 0 && !yield(a.n) {
				return
			}
		}
	}) {
		for _, a := range was {
			if a.n == n && is[n].key != a.key {
				own(n, " unplugged")
			}
		}
	}
	for _, a := range found {
		switch {
		case old[a.key]:
		case a.n != 0:
			own(a.n, " plugged in")
		default:
			say(plain("new USB adapter: " + describe(a.what, a.id)))
		}
	}
	return out
}

// save writes the file. Called with m.set held.
func (m *Manager) save(defs []Def) error {
	if m.isFrozen() {
		return auth.ErrRestored
	}
	err := save(m.State, defs)
	if err == nil { // in the second copy alone they would be of ports that do not have them
		if err := writeIDs(m.State, defs); err != nil {
			m.logf("the second copy of the USB consoles' ids could not be written: %v", err)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.savedAt = m.now()
	m.unsaved = err != nil
	return err
}

// Freeze (on) has the ports go on with the settings and rights they have, and nothing be
// written: a restore writes the file (auth.Store.Freeze). Off, as the restore failed, they
// are written back.
func (m *Manager) Freeze(on bool) {
	m.set.Lock() // a change under way is over
	defer m.set.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.frozen, m.unsaved = on, m.unsaved || !on && m.broken == nil
}

func (m *Manager) isFrozen() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.frozen
}

// adapterOf is the adapter port n has now. Called with m.mu held.
func (m *Manager) adapterOf(n int) (adapter, bool) {
	for _, a := range m.adapters {
		if a.n == n {
			return a, true
		}
	}
	return adapter{}, false
}

// lookNow asks for a look soon.
func (m *Manager) lookNow() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

func away(n int) error {
	return &port.NoticeError{Text: portlabel.Label(n) + " is unplugged: this goes on when it is plugged in again"}
}

// add gives port d its hub, and runs it.
func (m *Manager) add(d Def) {
	c := &console{m: m, n: d.N}
	c.hub = hub.New(fmt.Sprintf("usb-%d", d.N-First+1), c.open)
	c.hub.RetryDelay = min(time.Second, m.Every)
	c.hub.Back = portlabel.Label(d.N) + " is plugged in again"
	if err := c.hub.Configure(d.Line, d.Off, ""); err != nil { // the file's settings are checked: not refused
		m.logf("%s: %v", portlabel.Label(d.N), err)
	}
	c.hub.SetIdle(time.Duration(d.IdleMin) * time.Minute)
	c.op.Lock() // nobody has it yet
	defer c.op.Unlock()
	m.mu.Lock()
	m.consoles[d.N] = c
	c.sees()
	m.mu.Unlock()
	c.snapshots(d)
	c.watching(d)
	c.setLog(!d.LogOff)
	if err := m.Ports.Add(d.N, c.hub); err != nil {
		m.logf("%v", err)
	}
	var ctx context.Context
	ctx, c.cancel = context.WithCancel(m.ctx)
	m.runs.Add(1)
	go func() {
		defer m.runs.Done()
		c.hub.Run(ctx)
	}()
}

// open is the port's opener.
func (c *console) open() (port.Port, error) {
	m := c.m
	m.mu.Lock()
	a, there := m.adapterOf(c.n)
	d, _ := m.def(c.n)
	now := m.now()
	var since time.Time
	if p := m.plugs[a.place()]; there && p != nil {
		since = p.since
	}
	var err error
	switch {
	case !there:
		err = away(c.n)
	case a.unsteady:
		err = port.ErrNotYet
	case !c.busy.IsZero(): // the last open or close is still under way: never a second one
		err = port.ErrNotYet
		if late := now.Sub(c.busy); late < 0 || late >= m.Limit {
			err = port.ErrNoAnswer
		}
	case c.failed != nil && c.failKey == a.key && now.Sub(c.failAt) >= 0 && now.Sub(c.failAt) < m.Pause:
		err = c.failed
	default:
		c.busy = now
	}
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	p, err := c.openNode(a, d.Line)
	young := m.now().Sub(since)
	switch {
	case err == nil:
	case !m.still(a):
		m.lookNow()
		return nil, away(c.n)
	case (errors.Is(err, fs.ErrPermission) || errors.Is(err, fs.ErrNotExist)) && young >= 0 && young < settleTime:
		return nil, port.ErrNotYet // root's half has not given the node to the service yet
	default:
		m.mu.Lock()
		c.failed, c.failKey, c.failAt = err, a.key, m.now()
		m.mu.Unlock()
		return nil, err
	}
	if !m.still(a) { // another adapter may have the node by now: never talked to as this port
		p.Close()
		m.lookNow()
		return nil, away(c.n)
	}
	m.mu.Lock()
	c.failed = nil
	m.mu.Unlock()
	return p, nil
}

// still says whether adapter a is still the one at its node.
func (m *Manager) still(a adapter) bool {
	now, ok, _ := m.finder.look(a.node)
	return ok && now.key == a.key && now.id == a.id
}

// openNode opens a's node within the limit. The console is busy until what is opened is
// closed again, or could not be opened: however long either takes.
func (c *console) openNode(a adapter, s port.Settings) (port.Port, error) {
	m := c.m
	free := func() {
		m.mu.Lock()
		c.busy = time.Time{}
		m.mu.Unlock()
	}
	type opened struct {
		p   port.Port
		err error
	}
	got := make(chan opened, 1)
	given := make(chan bool, 1) // whether somebody still wants it
	go func() {
		p, err := m.Open(filepath.Join(m.Dev, a.node), s)
		got <- opened{p, err}
		if err != nil {
			free()
		} else if !<-given {
			p.Close()
			free()
		}
	}()
	t := time.NewTimer(m.Limit)
	defer t.Stop()
	select {
	case r := <-got:
		if r.err != nil {
			return nil, r.err
		}
		given <- true
		g := newGuard(r.p, m.Limit, m.ctx.Done(), func(done <-chan struct{}, err error) error { return m.ended(a, c.n, done, err) }, free)
		return &marked{g, c}, nil
	case <-m.ctx.Done():
		given <- false
		return nil, port.ErrGone
	case <-t.C:
		given <- false
		return nil, port.ErrNoAnswer
	}
}

// marked is a guard whose close is under way from its Close on, as the console's busy says.
type marked struct {
	*guard
	c *console
}

func (p *marked) Close() error {
	p.c.m.mu.Lock()
	if !p.c.busy.IsZero() {
		select {
		case <-p.done:
		default:
			p.c.busy = p.c.m.now()
		}
	}
	p.c.m.mu.Unlock()
	return p.guard.Close()
}

// ended says what a read error of port n's adapter a means: it was unplugged, or, if it is
// still there a while later, it failed.
func (m *Manager) ended(a adapter, n int, done <-chan struct{}, err error) error {
	from := m.now()
	giveUp := time.NewTimer(m.Limit)
	defer giveUp.Stop()
	for {
		m.lookNow()
		m.mu.Lock()
		began, next := m.lookAt, m.looked
		there := slices.ContainsFunc(m.adapters, func(x adapter) bool { return x.key == a.key })
		m.mu.Unlock()
		switch after := began.Sub(from); {
		case after > 0 && !there:
			return away(n)
		case after >= min(stillThere, m.Limit/2):
			return err
		}
		select {
		case <-next:
		case <-done:
			return err
		case <-giveUp.C:
			return err
		}
	}
}

// Status is port n's; hubState is its hub's state, state what is shown. false if it is not
// set up.
func (m *Manager) Status(n int, hubState string) (s portops.USB, state string, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.def(n)
	if !ok {
		return portops.USB{}, "", false
	}
	a, there := m.adapterOf(n)
	s, state = portops.USB{What: d.What, Present: there, By: d.By, Cable: d.Cable, DTR: there && port.HasDTR(a.node)}, hubState
	switch {
	case d.Off:
	case !there:
		state = "unplugged"
	case a.unsteady && hubState != "open":
		state = "unsteady"
	case strings.HasPrefix(hubState, "error: "+portlabel.Label(n)+" is unplugged"): // back, and not open yet
		state = "not open yet"
	}
	return s, state, true
}

// Config is port n's settings.
func (m *Manager) Config(n int) (portcfg.Config, bool) {
	d, ok := m.Def(n)
	return d.Config, ok
}

// Label is what port n is called.
func (m *Manager) Label(n int) string {
	if d, ok := m.Def(n); ok {
		return d.Label()
	}
	return portlabel.Label(n)
}
