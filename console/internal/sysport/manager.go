// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"con-ng/console/internal/alert"
	"con-ng/console/internal/audit"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portlog"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/snapshot"
	"con-ng/console/internal/systems"
)

// Manager keeps a port for each defined system in the unit's set of ports: a hub that
// opens the system on demand (hub.OnDemand), made, changed and removed as the definitions
// are (Store.OnChange). It counts the systems open, at most Max at once.
type Manager struct {
	Store *systems.Store
	Ports *portset.Set
	Run   string // the run-time folder: the clients' known hosts and key files, askpass sockets

	Client     string        // the outbound client (Client if empty)
	Askpass    string        // the askpass helper (Askpass if empty)
	Max        int           // systems open at once (MaxOpen if 0); half of them for motherships' people alone (MaxFromMothership)
	IdleClose  time.Duration // a system's connection stays this long after the last person left (IdleClose if 0)
	RetryDelay time.Duration // the hubs' (the hub's own if 0)
	KillAfter  time.Duration // KillAfter if 0

	LogDir string // the log storage, "" for none: each system's log as a port's
	// LogsMax is what all the logs there may take, in bytes: a system's has a share of it
	// (portlog.NewSystem).
	LogsMax int64
	// LogsHeld is a file of the service's state: the numbers whose former system's log could
	// not be set aside (portlog.SetAside), whose log is not shown (LogHeld) until it is set
	// aside at a later start or definition, or an administrator has moved or deleted the
	// folder by hand. "": kept in memory only.
	LogsHeld string
	Alert    func(n int, label, text string) // told each alert of a system (nil: none)
	Audit    func(by, text string)           // the activity record's unmarked lines (none today)
	// AuditMarked is told each activity line with its mark: every line is about its system,
	// and one with the SSH client's words (which may name the host and the user) has a safe
	// text without them, or never leaves the unit. Without it, marked lines are dropped.
	AuditMarked func(by, text string, m audit.Mark)
	// AuditStop is told the line that system n's log stopped (nil: AuditMarked is).
	AuditStop func(n int, text string)
	Logf      func(format string, v ...any) // the service's log
	Snapshots *snapshot.Keeper              // what a system shows around its alerts (nil: not kept)
	Ending    *portlog.Ending               // ends the logs at Stop, and is to be waited for (nil: Stop does both)

	ctx     context.Context
	cancel  context.CancelFunc
	sync    sync.Mutex // one Sync at a time
	runs    sync.WaitGroup
	alertQ  chan func()
	stopQ   chan logStop // logstop.go
	ready   bool         // the first Sync is done: a system added from now on is new at its number (m.sync)
	heldW   sync.Mutex   // one writing of LogsHeld at a time, taken before mu
	mu      sync.Mutex   // what follows
	open    int
	systems map[int]*system
	held    map[int]bool // LogsHeld's numbers
	defined map[int]bool // the numbers defined while there was no log storage (SetLogDir)
}

// system is one defined system's port.
type system struct {
	m      *Manager
	n      int
	hub    *hub.Hub
	cancel context.CancelFunc
	def    systems.Def  // as last applied
	conn   connection   // what its connection is made from, as last applied
	log    *portlog.Log // nil while it is not logged
	watch  *alert.Watch
	pwGen  uint64 // the store's PasswordGen at the last update (Sync's)
	// Guarded by m.mu (hold.go): the open connection; when a login was refused (held until
	// let go; zero: not held); the failures in a row, and when the last ended.
	cur      session
	place    bool // it has one of the places (takeFor)
	refused  time.Time
	dropped  bool      // refused by hanging up, or lost just then (endDropped)
	changed  time.Time // when the system last showed another host key than the accepted one (zero: it has not since)
	fails    int
	failedAt time.Time
}

// staleFile is a file a client of a former run may have left in the run-time folder (a
// host-key fetch's file among them), or the key store's ssh-keygen (a key being made when
// the service ended: systems.KeygenDir is this folder).
var staleFile = regexp.MustCompile(`^(1[0-9][0-9](-[0-9]+)?\.(known|key|ask)|fetch-[0-9]+\.known|keygen-[0-9]+(\.pub)?)$`)

// Start makes the run-time folder ready (removing what a former run left in it), gives
// each defined system its port, and follows the definitions from then on, until ctx ends
// or Stop.
func (m *Manager) Start(ctx context.Context) error {
	if m.Client == "" {
		m.Client = Client
	}
	if m.Askpass == "" {
		m.Askpass = Askpass
	}
	if m.Max == 0 {
		m.Max = MaxOpen
	}
	if m.IdleClose == 0 {
		m.IdleClose = IdleClose
	}
	logf := func(t string) { m.logf("%s", t) }
	packageLog.Store(&logf)
	if err := prepareRun(m.Run); err != nil {
		return err
	}
	m.ctx, m.cancel = context.WithCancel(ctx)
	m.systems = map[int]*system{}
	m.alertQ = make(chan func(), 64)
	m.stopQ = make(chan logStop, 64)
	go func() {
		for {
			select {
			case l := <-m.stopQ:
				m.recordStop(l)
			case f := <-m.alertQ:
				f()
			case <-m.ctx.Done():
				return
			}
		}
	}()
	m.loadHeld()
	m.Store.OnChange(m.Sync)
	m.Sync()
	m.sync.Lock()
	m.ready = true
	m.sync.Unlock()
	return nil
}

// prepareRun makes the run-time folder, 0700 and this account's, and removes the files a
// former run's clients left there (a private key among them).
func prepareRun(dir string) error {
	if dir == "" || strings.ContainsAny(dir, " \t\n") {
		return fmt.Errorf("the systems' run-time folder %q: none, or with a space (the client cannot be given it)", dir)
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("the systems' run-time folder: %w", err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is not a folder of this account's", dir)
	}
	if fi.Mode().Perm() != 0o700 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if staleFile.MatchString(e.Name()) {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				return fmt.Errorf("a file left from before: %w", err)
			}
		}
	}
	return nil
}

// Stop waits stopTime at most for the clients to end, more than one that is asked to end takes
// (KillAfter); then they are cut off, and it goes on cutTime later at the latest.
const (
	stopTime = 3 * time.Second
	cutTime  = time.Second
)

// Stop ends every system's port and waits for their clients to end; what hangs is not waited
// for beyond stopTime and cutTime: the ports' logs are still to be closed, and the service's end
// has 25 s in all (S70console).
func (m *Manager) Stop() {
	if m.cancel == nil {
		return
	}
	m.sync.Lock()
	m.cancel()
	m.sync.Unlock()
	ended := make(chan struct{})
	go func() { m.runs.Wait(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(stopTime):
		m.cut()
		select {
		case <-ended:
		case <-time.After(cutTime):
			m.logf("the systems' connections did not end within %v", stopTime+cutTime)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.systems {
		s.hub.SetLogger(nil)
		if s.log != nil {
			if m.Ending != nil {
				m.Ending.End(s.n, s.log)
			} else {
				s.log.Close()
			}
			s.log = nil
		}
	}
}

// cut ends the clients still there outright.
func (m *Manager) cut() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.systems {
		if s.cur != nil {
			s.cur.cut()
		}
	}
}

// takeFor takes a place among the systems open for system s, or says why there is none. Who wants a system is asked anew
// for each: a unit's person who joins one that a mothership's opened has it from then on.
func (m *Manager) takeFor(s *system) string {
	m.mu.Lock()
	all := slices.Collect(maps.Values(m.systems))
	m.mu.Unlock()
	theirs := map[*system]bool{} // asked without m.mu, which the hubs' own locks may wait for
	for _, o := range all {
		theirs[o] = o.hub.Mothership()
	}
	mine := !s.hub.Mothership()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.open >= m.Max {
		return fmt.Sprintf("the unit already has %d systems open", m.Max)
	}
	n := 0
	for o, t := range theirs {
		if t && o.place && o != s {
			n++
		}
	}
	if !mine && n >= m.Max/2 {
		return fmt.Sprintf("mothership has %d systems open on this unit already", n)
	}
	m.open++
	s.place = true
	return ""
}

func (m *Manager) giveBackOf(s *system) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.open--
	s.place = false
}

// setCur makes p system s's open connection (the lock released by defer).
func (m *Manager) setCur(s *system, p session) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s.cur = p
}

// giveBack gives back a place among the systems open (the lock released by defer).
func (m *Manager) giveBack() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.open--
}

// Open is the number of systems open.
func (m *Manager) Open() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.open
}

// audit writes a line with its mark through AuditMarked; with none, a marked line is
// dropped, never sent through the plain Audit (which gets unmarked lines only).
func (m *Manager) audit(text string, mk audit.Mark) {
	switch {
	case m.AuditMarked != nil:
		m.AuditMarked("-", text, mk)
	case m.Audit != nil && mk == (audit.Mark{}):
		m.Audit("-", text)
	}
}

func (m *Manager) logf(format string, v ...any) {
	if m.Logf != nil {
		m.Logf(format, v...)
	}
}

// Sync makes the ports match the definitions: a port for each new system, none for one
// removed, and a changed one's settings applied (Store.OnChange calls it).
func (m *Manager) Sync() {
	m.sync.Lock()
	defer m.sync.Unlock()
	if m.ctx == nil || m.ctx.Err() != nil {
		return
	}
	defs := m.Store.Defs()
	seen := map[int]bool{}
	for _, d := range defs {
		seen[d.N] = true
		m.mu.Lock()
		s, ok := m.systems[d.N]
		m.mu.Unlock()
		if ok {
			s.update(d)
		} else {
			m.add(d)
		}
	}
	m.mu.Lock()
	var gone []*system
	for n, s := range m.systems {
		if !seen[n] {
			gone = append(gone, s)
			delete(m.systems, n)
		}
	}
	m.mu.Unlock()
	for _, s := range gone {
		s.remove()
	}
}

// SetLogDir gives the log storage once it is ready, when it was not at the start (the card
// was still being checked: LogDir ""): what a former system left at a number held, or at one
// defined meanwhile, is set aside, and the systems are logged from now on.
func (m *Manager) SetLogDir(dir string) {
	m.sync.Lock()
	defer m.sync.Unlock()
	if m.ctx == nil || m.ctx.Err() != nil {
		return
	}
	m.mu.Lock()
	m.LogDir = dir
	aside := map[int]bool{}
	for n := range m.held {
		aside[n] = true
	}
	for n := range m.defined {
		aside[n] = true
	}
	m.defined = nil
	all := make([]*system, 0, len(m.systems))
	for _, s := range m.systems {
		all = append(all, s)
	}
	m.mu.Unlock()
	for n := range aside {
		m.setAside(n, fmt.Sprintf("system %s: a former system's log at its number", portset.Label(n)), false)
	}
	for _, s := range all {
		s.apply(s.def)
	}
}

// logDir is the log storage now, for those who do not hold m.sync.
func (m *Manager) logDir() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.LogDir
}

// add gives system d its port, and runs its hub.
func (m *Manager) add(d systems.Def) {
	if m.ready {
		// A system new at its number: a log left there by a former one (a removal whose log
		// could not be set aside then) is not its log.
		m.setAside(d.N, fmt.Sprintf("system %s defined: a former system's log at its number", portset.Label(d.N)), false)
	}
	s := &system{m: m, n: d.N, conn: m.connectionOf(d), pwGen: m.Store.PasswordGen(d.N)}
	s.hub = hub.New(fmt.Sprintf("system-%d", d.N), s.open)
	if m.RetryDelay > 0 {
		s.hub.RetryDelay = m.RetryDelay
	}
	s.hub.OnDemand(m.IdleClose)
	s.apply(d)
	if err := m.Ports.Add(d.N, s.hub); err != nil {
		m.logf("system %s: %v", portset.Label(d.N), err)
		s.closeLog()
		return
	}
	var ctx context.Context
	ctx, s.cancel = context.WithCancel(m.ctx)
	m.mu.Lock()
	m.systems[d.N] = s
	m.mu.Unlock()
	m.runs.Add(1)
	go func() {
		defer m.runs.Done()
		s.hub.Run(ctx)
	}()
}

// remove takes the system's port away: it is no longer found by its number, the people
// attached are told and their sessions end, its client ends, and the hub they may still
// hold refuses everything from now on. Its log is set aside: a system defined later at its
// number never shows it.
func (s *system) remove() {
	s.m.Ports.Remove(s.n)
	s.hub.Configure(port.Default, true, fmt.Sprintf("system %s was removed", portset.Label(s.n)))
	s.cancel()
	s.closeLog()
	s.m.Snapshots.Remove(s.n)
	s.m.setAside(s.n, fmt.Sprintf("system %s removed: its log", portset.Label(s.n)), true)
}

// connection is what a client is started from: a change to it ends the connection. Key is
// the key the definition names, with the fingerprint of the key of that name that is here
// ("" if none is): a key made again or pasted under the name is another connection.
type connection struct {
	Protocol string
	Host     string
	TCPPort  int
	Username string
	Algos    systems.Algos
	HostKey  string
	Key      string
	KeyFP    string
}

func (m *Manager) connectionOf(d systems.Def) connection {
	c := connection{d.Proto(), d.Host, d.TCPPort, d.Username, d.Algorithms, d.HostKey, d.Key, ""}
	if d.Key != "" {
		c.KeyFP = m.Store.KeyFingerprint(d.Key)
	}
	return c
}

// update applies a changed definition (or a change of the keys); a change to how the
// system is reached or logged in to with a key ends its connection (the next one is made
// from the new definition).
func (s *system) update(d systems.Def) {
	old, oldGen := s.conn, s.pwGen
	s.conn, s.pwGen = s.m.connectionOf(d), s.m.Store.PasswordGen(d.N)
	// Other credentials (the password, the key named or made again under its name), or
	// another address or user name: a refused login may work now (hold.go).
	c := s.conn
	if oldGen != s.pwGen || old.Protocol != c.Protocol || old.Host != c.Host || old.TCPPort != c.TCPPort || old.Username != c.Username || old.Key != c.Key || old.KeyFP != c.KeyFP {
		s.m.letGo(s)
	}
	if old.Host != c.Host || old.TCPPort != c.TCPPort { // it may be another device
		s.hub.ForgetOutput()
	}
	if old.HostKey != c.HostKey {
		s.m.keyLooked(s)
	}
	s.apply(d)
	if !reflect.DeepEqual(old, s.conn) {
		s.m.mu.Lock()
		p := s.cur
		s.m.mu.Unlock()
		if p != nil {
			p.end("the system's definition changed")
		}
	}
}

// apply gives the hub the definition's idle time, log and alerts. Called by Sync alone.
func (s *system) apply(d systems.Def) {
	m := s.m
	s.def = d
	s.hub.SetIdle(time.Duration(d.IdleMin) * time.Minute)
	s.hub.Logged(!d.LogOff)
	m.Snapshots.Port(d.N, s.hub, snapshot.Title(portset.Called(d.N), d.Name, ""), owner(d), true)
	var old *portlog.Log
	// A held number's folder may hold a former system's sessions: nothing is written there
	// until it is set aside or moved (logaside.go).
	logged := m.LogDir != "" && !d.LogOff && !m.isHeld(d.N)
	switch {
	case logged && s.log == nil:
		s.setLog(portlog.NewSystem(m.LogDir, d.N, m.LogsMax, func(how string) { m.logStopped(s, how) }))
	case !logged && s.log != nil:
		old = s.setLog(nil)
	}
	s.watch.Stop()
	s.watch = nil
	if m.Alert != nil {
		n, label := d.N, d.Name
		s.watch = alert.New(d.Alerts, func(text string) {
			select {
			case m.alertQ <- func() { m.Alert(n, label, text) }:
			default: // a flood of alerts: some are dropped rather than the port waiting
			}
		})
		s.watch.Place(s.hub.Pos, func(line uint64, text string) { m.Snapshots.Alert(n, line, text) })
	}
	var t tee
	if s.log != nil {
		t = append(t, s.log)
	}
	if s.watch != nil {
		t = append(t, s.watch)
	}
	if len(t) == 0 {
		s.hub.SetLogger(nil)
	} else {
		s.hub.SetLogger(t)
	}
	if old != nil {
		old.Close() // the hub let it go first
	}
}

// owner tells the system at a number from another one put there: by all that a definition has of its
// own until it has an id.
func owner(d systems.Def) string {
	return snapshot.OwnerOf("system", strconv.Itoa(d.N), d.Name, d.Host, strconv.Itoa(d.TCPPort))
}

func (s *system) closeLog() {
	s.watch.Stop()
	s.hub.SetLogger(nil)
	if old := s.setLog(nil); old != nil {
		old.Close()
	}
}

// setLog gives s another log, or none, and returns the one it had. Sync alone changes a log,
// so it may read s.log as it is; LogStopped reads it under m.mu.
func (s *system) setLog(l *portlog.Log) (old *portlog.Log) {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	old, s.log = s.log, l
	return old
}

// tee hands a port's bytes and events to several loggers.
type tee []hub.Logger

func (t tee) Data(b []byte) {
	for _, l := range t {
		l.Data(b)
	}
}

func (t tee) Event(s string) {
	for _, l := range t {
		l.Event(s)
	}
}

// Typed and Opened are hub.Typist's.
func (t tee) Typed(b []byte) { hub.TellTyped(b, t...) }
func (t tee) Opened()        { hub.TellOpened(t...) }

// afterStart, if set, is called once a client has started, before it is the system's
// connection (tests).
var afterStart func()

// open is the system's hub's opener: the client started from the definition as it is now,
// if the unit has a place for it and the system, reached by SSH, a pinned host key.
func (s *system) open() (pt port.Port, err error) {
	m := s.m
	var p session
	counted := false // a place among the systems open is held, and not yet handed to p
	defer func() {
		if r := recover(); r != nil {
			logContained(func(t string) { m.logf("%s", t) }, fmt.Sprintf("system %s: its open", portset.Label(s.n)), r)
			switch {
			case p != nil:
				p.Close() // its release gives the place back
			case counted:
				m.giveBackOf(s)
			}
			pt, err = nil, &port.NoticeError{Text: couldNotStart}
		}
	}()
	if beforeOpen != nil {
		beforeOpen(s.n)
	}
	d, ok := m.Store.Def(s.n)
	if !ok {
		return nil, &port.NoticeError{Text: fmt.Sprintf("system %s is not defined", portset.Label(s.n))}
	}
	byTelnet := d.Protocol == systems.Telnet
	switch {
	case !byTelnet && d.NoLogin() != nil:
		return nil, &port.NoticeError{Text: d.NoLogin().Error()}
	case !byTelnet && d.HostKey == "":
		return nil, &port.NoticeError{Text: NoHostKey}
	}
	// Held after a refused login, or too soon after failures in a row: nothing is tried.
	if why := m.mayTry(s); why != "" {
		return nil, &port.NoticeError{Text: why}
	}
	at := m.connectionOf(d)
	// The password, and the private half of the key the definition names: a key that is not
	// on this unit is said, and nothing is started.
	secret, _, err := m.Store.Credentials(s.n)
	if err != nil {
		// the people on the system are not told the key's name: the log is
		m.logf("system %s: %v", portset.Label(s.n), err)
		if errors.Is(err, systems.ErrLoginLost) {
			return nil, &port.NoticeError{Text: LoginLost}
		}
		return nil, &port.NoticeError{Text: KeyNotHere}
	}
	if why := m.takeFor(s); why != "" {
		return nil, &port.NoticeError{Text: why}
	}
	counted = true
	release := func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.open--
		s.place = false
		if s.cur == p {
			s.cur = nil
		}
	}
	what := spec{def: d, secret: secret, run: m.Run, client: m.Client, askpass: m.Askpass,
		event: m.audit, logf: func(s string) { m.logf("%s", s) }, release: release,
		outcome: func(e ending) { m.ended(s, e) }, kill: m.KillAfter}
	if byTelnet {
		p, counted = startTelnet(what), false
	} else {
		started, err := start(what)
		if err != nil {
			counted = false
			m.giveBackOf(s)
			m.logf("system %s: the client did not start: %v", portset.Label(s.n), err)
			return nil, &port.NoticeError{Text: couldNotStart}
		}
		p, counted = started, false
	}
	if afterStart != nil {
		afterStart()
	}
	m.setCur(s, p)
	// A change made while the client was starting found no connection to end: this one,
	// made from the definition as it was, is ended now if the definition is not that.
	if now, ok := m.Store.Def(s.n); !ok || !reflect.DeepEqual(m.connectionOf(now), at) {
		p.end("the system's definition changed")
	}
	m.audit(safely(s.n, "system %s opened by %s", portset.Label(s.n), s.hub.WantedBy()))
	return p, nil
}
