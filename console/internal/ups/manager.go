// SPDX-License-Identifier: GPL-2.0-only

package ups

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/safefile"
)

const (
	againFile = "ups-again" // in the state directory: the starts after a shutdown by the UPS, without mains since
	mostAgain = 3
	runState  = "ups-state.json" // in the run-time folder: State, for a service started again
	runText   = "ups.txt"        // there too: what con-ups prints
)

// Reconnecting: first after firstRetry, then twice as long each time.
const (
	firstRetry = 10 * time.Second
	lastRetry  = 5 * time.Minute
)

// Manager follows the UPSes.
type Manager struct {
	State  string // the service's state directory
	Run    string // its run-time folder
	Uptime func() int64
	Alert  func(text string)
	Note   func(text string) // the activity record
	// Power asks for the shutdown: again, to start again after 30 minutes. PowerState says how that
	// stands: "asked", "going", or "refused" and why.
	Power      func(again bool) error
	PowerState func() (state, why string)

	second time.Duration // a tick; the tests' is shorter

	mu    sync.Mutex
	ctx   context.Context
	cfg   Config
	g     *Engine
	ups   [Most]followed
	gen   int // of the setting: what an earlier one's connections still say is not heard
	stop  context.CancelFunc
	again int
	saved []byte // runState and runText as last written
	text  string
	asked bool // for the shutdown, and no answer yet
	added bool // this shutdown is in again, also while it is refused and asked for once more

	gate map[string]chan struct{}
}

// followed is what is known of an entry beside the engine's.
type followed struct {
	about  about
	offers bool   // the server of a link in clear offers encryption
	login  string // "ok", why not, or "" when it is not tried
	lost   string // why the saved password cannot be read
	seen   string // the fingerprint that a test showed last
	pw     bool
}

// sealedPassword is one of masterkey.UPSFile. Bound to all of these, it opens for no other server.
type sealedPassword struct {
	Server string `json:"server"`
	Port   int    `json:"port"`
	User   string `json:"user"`
	Name   string `json:"name"`
	Sealed string `json:"sealed"`
}

func (p sealedPassword) of(e Entry) bool {
	return p.Server == e.Server && p.Port == e.Port && p.User == e.User && p.Name == e.Name
}

func bind(e Entry) []string { return []string{e.Server, strconv.Itoa(e.Port), e.User, e.Name} }

type sealedFile struct {
	Passwords []sealedPassword `json:"passwords"`
}

// readSealed reads the passwords; a damaged file is as none, for they can be entered again.
func readSealed(dir string) (f sealedFile) {
	b, err := safefile.Read(filepath.Join(dir, masterkey.UPSFile))
	if err != nil || json.Unmarshal(b, &f) != nil {
		return sealedFile{}
	}
	return f
}

func putSealed(dir string, f sealedFile) error {
	p := filepath.Join(dir, masterkey.UPSFile)
	if len(f.Passwords) == 0 {
		return masterkey.Put(p, nil)
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return errors.New("the password could not be written")
	}
	return masterkey.Put(p, append(b, '\n'))
}

// password opens the one of e: "" if there is none, and an error if it cannot be read.
func (m *Manager) password(e Entry) (pw string, err error) {
	masterkey.Locked(m.State, false, func() error {
		for _, p := range readSealed(m.State).Passwords {
			if p.of(e) {
				pw, err = masterkey.OpenText(masterkey.UPSPassword, bind(e), p.Sealed)
			}
		}
		return nil
	})
	return pw, err
}

// Start reads the setting and follows its UPSes until ctx is done.
func (m *Manager) Start(ctx context.Context) error {
	if m.second == 0 {
		m.second = time.Second
	}
	m.ctx, m.gate = ctx, map[string]chan struct{}{}
	cfg, err := Load(m.State)
	b, _ := safefile.ReadMax(filepath.Join(m.State, againFile), 16)
	m.again, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	now := m.Uptime()
	m.mu.Lock()
	m.cfg, m.g = cfg, NewEngine(now, cfg)
	var st State
	if b, err := safefile.ReadMax(filepath.Join(m.Run, runState), 4096); err == nil && json.Unmarshal(b, &st) == nil {
		m.g.Restore(now, st)
	}
	m.passwords()
	for i := range cfg.Entries {
		if why := m.ups[i].lost; why != "" && m.Note != nil {
			m.Note(fmt.Sprintf("the password for UPS %d cannot be read: %s. Enter it again", i+1, why))
		}
	}
	m.follow()
	m.mu.Unlock()
	go m.tick(ctx)
	return err
}

// passwords looks which there are. With mu held.
func (m *Manager) passwords() {
	for i, e := range m.cfg.Entries {
		pw, err := m.password(e)
		m.ups[i].pw, m.ups[i].lost = pw != "", ""
		if err != nil {
			m.ups[i].lost = masterkey.Why(err)
		}
	}
}

// follow starts the connections of the setting in force, and ends the ones before. With mu held.
func (m *Manager) follow() {
	if m.stop != nil {
		m.stop()
	}
	ctx, stop := context.WithCancel(m.ctx)
	m.stop = stop
	m.gen++
	for i, e := range m.cfg.Entries {
		go m.one(ctx, m.gen, i, e, m.cfg.Shutdown)
	}
}

func (m *Manager) tick(ctx context.Context) {
	tk := time.NewTicker(m.second)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
		m.change(func(now int64) { m.g.Tick(now) })
		m.power()
	}
}

// change runs f on the engine, and then tells and keeps what came of it.
func (m *Manager) change(f func(now int64)) {
	m.mu.Lock()
	now := m.Uptime()
	f(now)
	if m.again > 0 && m.g.MainsSeen() {
		m.setAgain(0)
		m.added = false
	}
	if m.added && m.g.phase == Idle { // it was called off
		m.setAgain(m.again - 1)
		m.added = false
	}
	news := m.g.News()
	m.keep(now)
	m.mu.Unlock()
	for _, n := range news {
		m.Alert(n)
	}
}

// keep writes the files in the run-time folder, if they change.
func (m *Manager) keep(now int64) {
	var b []byte
	if len(m.cfg.Entries) > 0 {
		b, _ = json.Marshal(m.g.Save())
	}
	if !bytes.Equal(b, m.saved) {
		m.saved = b
		m.runFile(runState, b, 0o600)
	}
	text := ""
	for _, l := range m.lines(now) {
		text += l + "\n"
	}
	if text != m.text {
		m.text = text
		m.runFile(runText, []byte(text), 0o644)
	}
}

func (m *Manager) runFile(name string, b []byte, mode os.FileMode) {
	p := filepath.Join(m.Run, name)
	if len(b) == 0 {
		os.Remove(p)
		return
	}
	safefile.Write(p, b, mode) //nolint:errcheck // memory; a service started again begins anew without it
}

func (m *Manager) setAgain(n int) error {
	p := filepath.Join(m.State, againFile)
	var err error
	if n == 0 {
		err = safefile.Remove(p)
	} else {
		err = safefile.Write(p, []byte(strconv.Itoa(n)+"\n"), 0o600)
	}
	if err == nil || n == 0 {
		m.again = n
	}
	return err
}

// power asks for the shutdown that is due, and follows how that goes.
func (m *Manager) power() {
	m.mu.Lock()
	phase, asked := m.g.phase, m.asked
	if phase == Asking && !asked {
		m.asked = true
		if m.cfg.Again && !m.added && m.again < mostAgain {
			m.added = m.setAgain(m.again+1) == nil // not counted: it must not go on for ever
		}
	}
	again := m.cfg.Again && m.added
	m.mu.Unlock()
	if phase != Asking && phase != Going {
		m.mu.Lock()
		m.asked = false
		m.mu.Unlock()
		return
	}
	why := ""
	if phase == Asking && !asked {
		if err := m.Power(again); err != nil {
			why = err.Error()
		} else {
			return // the answer takes a moment
		}
	} else if state, w := m.PowerState(); state == "asked" {
		return
	} else if state != "going" {
		if why = w; why == "" {
			why = "it did not come about"
		}
	} else if phase == Going {
		return
	}
	m.change(func(now int64) {
		m.g.Asked(now, why)
		if why != "" {
			m.asked = false
		}
	})
}

// take waits until nobody else is in a handshake with that server.
func (m *Manager) take(ctx context.Context) gates {
	return gates{take: func(server string) (func(), error) {
		m.mu.Lock()
		c := m.gate[server]
		if c == nil {
			c = make(chan struct{}, 1)
			m.gate[server] = c
		}
		m.mu.Unlock()
		select {
		case c <- struct{}{}:
			return func() { <-c }, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(3 * connectTime):
			return nil, context.DeadlineExceeded
		}
	}}
}

// of runs f with mu held if the setting is still the one with the number gen.
func (m *Manager) of(gen, i int, f func(u *followed)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gen == gen {
		f(&m.ups[i])
	}
}

func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// rest waits before UPS i is tried again: d, but no longer than the rules allow just now.
func (m *Manager) rest(ctx context.Context, i int, d time.Duration) bool {
	for past := time.Duration(0); past < d; past += time.Second {
		m.mu.Lock()
		apart := m.g.Apart(i)
		m.mu.Unlock()
		if past >= time.Duration(apart)*time.Second {
			break
		}
		if !pause(ctx, m.second) {
			return false
		}
	}
	return ctx.Err() == nil
}

// seconds is n of the manager's seconds.
func (m *Manager) seconds(d time.Duration) time.Duration { return d / time.Second * m.second }

// one follows entry i.
func (m *Manager) one(ctx context.Context, gen, i int, e Entry, login bool) {
	fail := func(err error) {
		if ctx.Err() == nil {
			m.change(func(now int64) {
				if m.gen == gen {
					m.g.Fail(now, i, err.Error())
				}
			})
		}
	}
	if e.Link == TLS && e.Cert == "" {
		fail(errNotAccepted) // nothing to connect for
		return
	}
	for wait := firstRetry; ; wait = min(2*wait, lastRetry) {
		l, err := open(ctx, e, m.take(ctx), false, false)
		offers := errors.Is(err, errOffersTLS)
		if offers {
			l, err = open(ctx, e, m.take(ctx), false, true)
		}
		if errors.Is(err, errOtherCert) || errors.Is(err, errWeak) {
			// Its handshakes cost both sides seconds, and only an administrator ends that.
			fail(err)
			if !pause(ctx, m.seconds(lastRetry)) {
				return
			}
			continue
		}
		if err != nil {
			fail(err)
		} else {
			m.of(gen, i, func(u *followed) { u.offers = offers })
			end := context.AfterFunc(ctx, l.close)
			good, err := m.session(ctx, gen, i, l, login, offers)
			end()
			l.close()
			if good {
				wait = firstRetry
			}
			fail(err)
		}
		if !m.rest(ctx, i, wait) {
			return
		}
	}
}

// session reads on one connection until it breaks. good: there was a reading.
func (m *Manager) session(ctx context.Context, gen, i int, l *link, login, offers bool) (good bool, err error) {
	word := m.logsIn(l, login, offers)
	m.of(gen, i, func(u *followed) { u.login = word })
	known := false
	for {
		r, err := l.read()
		if err == nil && !known {
			var a about
			if a, err = l.about(); err == nil {
				known = true
				m.of(gen, i, func(u *followed) { u.about = a })
			}
		}
		every := 10
		var no said
		switch {
		case err == nil:
			m.change(func(now int64) {
				if m.gen == gen && ctx.Err() == nil {
					m.g.Take(now, i, r, !good)
					every = m.g.Every(i)
				}
			})
			good = true
		case errors.As(err, &no) || errors.Is(err, errNoState):
			m.change(func(now int64) {
				if m.gen == gen && ctx.Err() == nil {
					m.g.Fail(now, i, err.Error())
				}
			})
		default:
			return good, err
		}
		if !pause(ctx, time.Duration(every)*m.second) {
			return good, ctx.Err()
		}
	}
}

// logsIn logs in if that is wanted and may be: what came of it, in words, "" for not wanted.
func (m *Manager) logsIn(l *link, login, offers bool) string {
	if !login || l.e.User == "" {
		return ""
	}
	pw, err := m.password(l.e)
	switch {
	case err != nil:
		return "not logged in: the password cannot be read: " + masterkey.Why(err)
	case pw == "":
		return ""
	case l.e.Link == Clear && offers:
		return "not logged in: the server offers encryption now, and the password is no longer sent in clear"
	case l.e.Link == Clear && !l.e.ClearPassword:
		return "not logged in: the password does not go over a link in clear"
	}
	if err := l.login(pw); err != nil {
		return "not logged in: " + err.Error()
	}
	return "ok"
}

// Set puts a changed setting in force. A password whose server, port, user or UPS changed is
// forgotten, and so is an accepted certificate whose server or port did.
func (m *Manager) Set(c Config) error {
	if c.Entries == nil {
		c.Entries = []Entry{}
	}
	if err := c.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	for i := range c.Entries { // the page says which it knows; what counts is what was accepted here
		e := &c.Entries[i]
		e.Cert = ""
		for _, o := range m.cfg.Entries {
			if e.Link == TLS && o.Server == e.Server && o.Port == e.Port {
				e.Cert = o.Cert
			}
		}
	}
	err := m.put(c)
	m.mu.Unlock()
	if err == nil {
		m.change(func(int64) {})
	}
	return err
}

// put saves c and follows it. With mu held.
func (m *Manager) put(c Config) error {
	err := masterkey.Locked(m.State, true, func() error {
		f := readSealed(m.State)
		var left sealedFile
		for _, p := range f.Passwords {
			for _, e := range c.Entries {
				if p.of(e) {
					left.Passwords = append(left.Passwords, p)
				}
			}
		}
		if len(left.Passwords) == len(f.Passwords) {
			return nil
		}
		return putSealed(m.State, left)
	})
	if err != nil {
		return err
	}
	if err := Save(m.State, c); err != nil {
		return err
	}
	old, was := m.cfg, m.ups
	m.cfg, m.ups = c, [Most]followed{}
	for i, e := range c.Entries {
		for j, o := range old.Entries {
			if o.Server == e.Server && o.Port == e.Port {
				m.ups[i].seen = was[j].seen
				if o.Name == e.Name {
					m.ups[i].about = was[j].about
				}
			}
		}
	}
	m.g.Set(m.Uptime(), c)
	m.passwords()
	m.follow()
	return nil
}

var errNone = errors.New("there is no such UPS in the setting")

func (m *Manager) entry(n int) (Entry, error) {
	if n < 1 || n > len(m.cfg.Entries) {
		return Entry{}, errNone
	}
	return m.cfg.Entries[n-1], nil
}

// SetPassword keeps the password of UPS n (from 1), "" to forget it. Without a master key none is
// kept: it is never written in clear.
func (m *Manager) SetPassword(n int, pw string) error {
	if len(pw) > MaxPassword || strings.ContainsFunc(pw, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return fmt.Errorf("the password has at most %d bytes and no control character", MaxPassword)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e, err := m.entry(n)
	if err != nil {
		return err
	}
	if pw != "" && e.User == "" {
		return errors.New("set the user first: the password is kept for that one alone")
	}
	sealed, err := masterkey.SealText(masterkey.UPSPassword, bind(e), pw)
	if errors.Is(err, masterkey.ErrNoKey) || errors.Is(err, masterkey.ErrKeyUnread) {
		return errors.New("the password was not kept: this unit has no master key that can be used (con-key status), and it is never written in clear. Reading the UPS needs none")
	}
	if err != nil {
		return err
	}
	err = masterkey.Locked(m.State, true, func() error {
		f := sealedFile{}
		for _, p := range readSealed(m.State).Passwords {
			if !p.of(e) {
				f.Passwords = append(f.Passwords, p)
			}
		}
		if sealed != "" {
			f.Passwords = append(f.Passwords, sealedPassword{e.Server, e.Port, e.User, e.Name, sealed})
		}
		return putSealed(m.State, f)
	})
	m.passwords()
	if err == nil {
		m.follow()
	}
	return err
}

// Accept takes the certificate that Test showed last for UPS n.
func (m *Manager) Accept(n int, fingerprint string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, err := m.entry(n)
	if err != nil {
		return err
	}
	if fingerprint == "" || fingerprint != m.ups[n-1].seen {
		return errors.New("that is not the certificate the server showed: test the connection again")
	}
	c := m.cfg
	c.Entries = append([]Entry{}, c.Entries...)
	e.Link, e.Cert, e.ClearPassword = TLS, fingerprint, false
	c.Entries[n-1] = e
	return m.put(c)
}

// Tested is what a test found.
type Tested struct {
	Error       string       `json:"error"` // "" if it could be read
	Encrypted   bool         `json:"encrypted"`
	Certificate *Certificate `json:"certificate"` // the server's, if it offers encryption
	Accepted    bool         `json:"accepted"`
	Text        string       `json:"text"`  // the reading
	Login       string       `json:"login"` // "ok", or why not; "" if none is set
	Names       []string     `json:"names"` // the UPSes the server has
	about
}

// Test connects to UPS n once, beside the connection there is.
func (m *Manager) Test(ctx context.Context, n int) (Tested, error) {
	m.mu.Lock()
	e, err := m.entry(n)
	gen := m.gen
	m.mu.Unlock()
	t := Tested{Names: []string{}, about: about{LowAt: -1}}
	if err != nil {
		return t, err
	}
	done := func(err error) (Tested, error) {
		if err != nil {
			t.Error = err.Error()
		}
		return t, nil
	}
	l, err := open(ctx, e, m.take(ctx), true, false)
	if err != nil {
		return done(err)
	}
	defer func() { l.close() }()
	if l.cert != nil {
		t.Certificate, t.Accepted = l.cert, l.cert.Fingerprint == e.Cert
		m.of(gen, n-1, func(u *followed) { u.seen = l.cert.Fingerprint })
		if e.Link == Clear { // only looked at: read on as it is set
			l.close()
			again, err := open(ctx, e, m.take(ctx), false, true)
			if err != nil {
				return done(err)
			}
			l = again
		} else if e.Cert == "" {
			return done(errNotAccepted)
		} else if !t.Accepted {
			return done(errOtherCert)
		}
	}
	t.Encrypted = e.Link == TLS
	t.Login = m.logsIn(l, true, t.Certificate != nil && e.Link == Clear)
	if t.Names, err = l.names(); err != nil {
		return done(err)
	}
	r, err := l.read()
	if err == nil {
		t.about, err = l.about()
	}
	if err != nil {
		return done(err)
	}
	g := NewEngine(0, Config{Entries: []Entry{e}})
	g.Take(0, 0, r, true)
	t.Text = g.Views()[0].Text
	l.ask("LOGOUT") //nolint:errcheck // it is over in any case
	return done(nil)
}

// Stop ends the wait before a safe shutdown; Allow lets another begin.
func (m *Manager) Stop() (err error) {
	m.change(func(now int64) {
		switch {
		case m.g.Stop(now):
		case m.g.phase == Idle:
			err = errors.New("no safe shutdown is waiting")
		default:
			err = errors.New("the safe shutdown has just been asked for: it can be stopped here only if it is refused")
		}
	})
	return err
}

func (m *Manager) Allow() (did bool) {
	m.change(func(now int64) { did = m.g.Allow(now) })
	return did
}

// PageEntry is one UPS on the page.
type PageEntry struct {
	Entry
	Now View `json:"now"`
	about
	PasswordSet  bool   `json:"password_set"`
	PasswordLost string `json:"password_lost"`
	Login        string `json:"login"`
	OffersTLS    bool   `json:"offers_tls"`
}

// Page is what administrators see.
type Page struct {
	Config
	Entries []PageEntry  `json:"entries"`
	Down    ShutdownView `json:"down"`
	Starts  int          `json:"starts"` // after shutdowns by the UPS, without mains since
	// LowMemory is what an encrypted link takes, on a unit where that is worth a sentence: never here,
	// the IM4248's own service (console-c) sets it.
	LowMemory string `json:"low_memory,omitempty"`
}

func (m *Manager) Page() Page {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := Page{Config: m.cfg, Entries: []PageEntry{}, Down: m.g.Down(m.Uptime()), Starts: m.again}
	for i, v := range m.g.Views() {
		u := m.ups[i]
		p.Entries = append(p.Entries, PageEntry{Entry: m.cfg.Entries[i], Now: v, about: u.about,
			PasswordSet: u.pw, PasswordLost: u.lost, Login: u.login, OffersTLS: u.offers})
	}
	return p
}

// Config is the setting in force.
func (m *Manager) Config() Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg
}

// Status is for the status line, for everybody who is logged in: nil without a UPS.
type Status struct {
	Text string       `json:"text"`
	List []View       `json:"list"`
	Down ShutdownView `json:"down"`
}

func (m *Manager) Status() *Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.cfg.Entries) == 0 {
		return nil
	}
	s := &Status{List: m.g.Views(), Down: m.g.Down(m.Uptime())}
	for i, v := range s.List {
		text := v.Text
		if m.cfg.Entries[i].Link == Clear {
			text += " (not encrypted)"
		}
		if len(s.List) > 1 {
			text = fmt.Sprintf("%d %s", v.N, text)
		}
		if i > 0 {
			s.Text += "; "
		}
		s.Text += text
	}
	return s
}

// lines are the readings as con-ups prints them.
func (m *Manager) lines(now int64) (out []string) {
	for i, v := range m.g.Views() {
		l := fmt.Sprintf("UPS %d (%s): %s", v.N, v.Name, v.Text)
		if len(v.Notes) > 0 {
			l += "; " + strings.Join(v.Notes, ", ")
		}
		if m.cfg.Entries[i].Link == Clear {
			l += " (link not encrypted)"
		}
		out = append(out, l)
	}
	switch d := m.g.Down(now); {
	case d.Phase == Going:
		out = append(out, "safe shutdown: now")
	case d.Phase == Waiting:
		out = append(out, "safe shutdown: it is under way, unless the mains comes back")
	case d.Stopped:
		out = append(out, "safe shutdown: stopped by an administrator")
	}
	return out
}

// OnBattery is Engine.OnBattery now.
func (m *Manager) OnBattery() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.g == nil {
		return ""
	}
	return m.g.OnBattery()
}
