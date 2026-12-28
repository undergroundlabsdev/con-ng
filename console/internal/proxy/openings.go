// SPDX-License-Identifier: GPL-2.0-only

// Package proxy is who may use the systems that are reached through a TCP port of this unit: a
// click makes an opening (this login, this system, these addresses, this time), and only while
// there is one does the port listen. The bytes go through two programs of their own, which this
// package tells what is open; nothing of them comes here
// (docs/superpowers/specs/2026-12-24-tls-proxy-and-login-guard-design.md, B3, B4 and B7).
package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/systems"
)

// The limits: of the SLC (Limits' zero value).
const (
	maxAddrs   = 4  // of an opening
	perPerson  = 4  // openings
	clicks     = 10 // a minute, of a person
	refusedFor = 2 * time.Minute
	refusedMax = 16 // remembered for a system
	probeWait  = 110 * time.Second
	reasonFor  = 10 * time.Minute // why an opening has ended is told so long
)

// Limits are those that differ by make.
type Limits struct {
	Openings int   // in all
	Systems  int   // open at once
	FreeKB   int64 // MemAvailable needed for a click
}

// SLC is an SLC's.
var SLC = Limits{Openings: 16, Systems: 8, FreeKB: 16 << 10}

// Person is whose click it is: a web login. Session names the login (the cookie's token),
// and is never written anywhere. Stamp is what the account was at the login and End when the
// login ends at the latest: an opening outlives a login that ends by its idle time alone.
type Person struct {
	User, Session, Stamp string
	End                  time.Time
}

// is says whether p and q are the same login.
func (p Person) is(q Person) bool { return p.Session == q.Session && p.User == q.User }

// TLS is what the unit's own side of the ports speaks: the web UI's certificate and settings.
type TLS struct {
	Cert, Key     string // PEM
	Groups        []string
	AES128, TLS12 bool
}

// Manager is the openings. Set the fields before Run.
type Manager struct {
	Dir     string // of the programs' sockets
	Systems *systems.Store
	Limits  Limits
	// Holds says why a login may not have system n open any more: "logged out", ...; "" while it may.
	Holds func(p Person, n int) string
	// TLS is what the ports' TLS is now; an error keeps what is there.
	TLS func() (TLS, error)
	// Audit writes a line of the activity record; Alert raises an alert of a system.
	Audit func(by, from, text string, m audit.Mark)
	Alert func(n int, label, text string)
	Logf  func(format string, v ...any)

	MemInfo string // "": /proc/meminfo
	now     func() time.Time
	wait    time.Duration // for an answer; 0: answerWait
	start   time.Duration // for the programs to be there; 0: startWait

	conn  sync.Mutex // one at a time connects, or tells the programs of changed settings
	front *line
	dev   *line
	sent  string // the list that the dialler has
	tls   TLS    // what the front has

	mu      sync.Mutex
	last    int
	open    map[int]*opening
	ended   map[string]map[int]ending // by the session: why a login's opening of a system has ended
	out     map[string]ending         // sessions that were ended lately: a click of theirs may still wait
	refused map[int]*turnedAway
	changed map[int]string // systems whose device showed another certificate: its SHA-384, or unreadable
	click   map[string][]time.Time
	silent  bool      // that the programs are missing was said
	missing time.Time // since when they are; zero: they are there
}

type opening struct {
	id      int
	who     Person
	person  int         // the same for all openings of the same user
	def     systems.Def // as it was opened
	addrs   []netip.Addr
	until   time.Time
	ready   bool // the port listens
	clicks  int  // requests that wait for it to be
	noted   bool // the record says that it was opened
	conns   int
	all     uint64
	in, out uint64
	failure ending // the last one
	told    bool   // that the device does not answer: once an opening
	why     string // it is being closed: the front has been told, and says its last numbers
	asked   time.Time
}

type ending struct {
	text string
	at   time.Time
}

type turnedAway struct {
	at     map[netip.Addr]time.Time
	line   time.Time // the last line in the record
	others int       // since then
}

// The refusals of a click, for the web UI's status.
var (
	ErrMemory = errors.New("the unit has too little memory for this now: try again later")
	ErrMany   = errors.New("too many are open: close one first")
	ErrOften  = errors.New("too many clicks: wait a minute")
	ErrNone   = errors.New("this is not open")
	ErrAddr   = errors.New("no connection from this address was refused lately")
)

func (m *Manager) time() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

func (m *Manager) answerWait() time.Duration {
	if m.wait > 0 {
		return m.wait
	}
	return answerWait
}

// started does what needs the programs, again for a while if they are due and not there yet.
func (m *Manager) started(ctx context.Context, do func() error) error {
	wait := startWait
	if m.start > 0 {
		wait = m.start
	}
	for end := time.Now().Add(wait); ; {
		err := do()
		if !errors.Is(err, errGone) || !time.Now().Before(end) || !slices.ContainsFunc(m.Systems.Defs(), systems.Def.Proxied) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(startLook):
		}
	}
}

func (m *Manager) logf(format string, v ...any) {
	if m.Logf != nil {
		m.Logf(format, v...)
	}
}

func (m *Manager) audit(by, from, text string, n int) {
	if m.Audit != nil {
		m.Audit(by, from, text, audit.About(n))
	}
}

// label is what the record calls a system: never its host.
func label(n int) string { return "system " + portlabel.Label(n) }

// Run looks after the openings until ctx is over: their time, their logins, the programs.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			m.CloseAll("con-ng's service stops")
			m.conn.Lock()
			for _, l := range []*line{m.front, m.dev} {
				if l != nil {
					l.c.Close()
				}
			}
			m.conn.Unlock()
			return
		case <-t.C:
			m.look(ctx)
		}
	}
}

// look is one round.
func (m *Manager) look(ctx context.Context) {
	now := m.time()
	type gone struct {
		o   *opening
		why string
	}
	var end []gone
	var stuck []*opening
	m.mu.Lock()
	for _, o := range m.open {
		d, ok := m.Systems.Def(o.def.N)
		switch {
		case o.why != "":
			if now.Sub(o.asked) > 3*time.Second { // no answer: the front is not to be waited for
				stuck = append(stuck, o)
			}
		case !now.Before(o.until):
			end = append(end, gone{o, "the time is up"})
		case !ok:
			end = append(end, gone{o, "the system was removed"})
		case !same(d, o.def):
			end = append(end, gone{o, "the system was changed"})
		}
	}
	m.tidy(now)
	left := make([]*opening, 0, len(m.open))
	for _, o := range m.open {
		left = append(left, o)
	}
	m.mu.Unlock()
	for _, o := range left { // (Holds takes locks of its own)
		if why := m.Holds(o.who, o.def.N); why != "" && !slices.ContainsFunc(end, func(g gone) bool { return g.o == o }) {
			end = append(end, gone{o, why})
		}
	}
	for _, g := range end {
		m.end(g.o, g.why)
	}
	for _, o := range stuck {
		m.finish(o, o.why)
	}
	if err := m.connect(ctx); err != nil && m.needed() {
		m.mu.Lock()
		if m.missing.IsZero() {
			m.missing = now
		}
		// (a start that is merely under way is not worth a line)
		say := !m.silent && (!errors.Is(err, errGone) || now.Sub(m.missing) >= silentFor)
		m.silent = m.silent || say
		m.mu.Unlock()
		if say {
			m.logf("the systems' ports: %v", err)
		}
	} else {
		m.mu.Lock()
		m.silent, m.missing = false, time.Time{}
		m.mu.Unlock()
	}
}

// tidy forgets what nobody asks for any more. Called with m.mu held.
func (m *Manager) tidy(now time.Time) {
	for p, by := range m.ended {
		for n, e := range by {
			if now.Sub(e.at) > reasonFor {
				delete(by, n)
			}
		}
		if len(by) == 0 {
			delete(m.ended, p)
		}
	}
	for s, e := range m.out {
		if now.Sub(e.at) > reasonFor {
			delete(m.out, s)
		}
	}
	for n, r := range m.refused {
		for a, at := range r.at {
			if now.Sub(at) > refusedFor {
				delete(r.at, a)
			}
		}
		if len(r.at) == 0 && now.Sub(r.line) > refusedFor {
			delete(m.refused, n)
		}
	}
	for u, c := range m.click {
		if c = slices.DeleteFunc(c, func(t time.Time) bool { return now.Sub(t) > time.Minute }); len(c) == 0 {
			delete(m.click, u)
		} else {
			m.click[u] = c
		}
	}
}

// same says whether an opening of a may go on as b's.
func same(a, b systems.Def) bool {
	return a.Place() == b.Place() && a.PortAt() == b.PortAt() &&
		(a.Cert == nil) == (b.Cert == nil) && (a.Cert == nil || a.Cert.SHA384 == b.Cert.SHA384 && a.Cert.TLS == b.Cert.TLS)
}

// needed says whether there is a system that can be opened: then the programs run.
func (m *Manager) needed() bool {
	return slices.ContainsFunc(m.Systems.Defs(), func(d systems.Def) bool { return d.Proxied() && d.ProxyReady() == nil })
}

// wanted is what the dialler is to know: the systems that are open, and no others. The front, which
// reads what strangers send, can ask for these alone.
func (m *Manager) wanted() []listed {
	defs, open := m.Systems.Defs(), map[int]bool{}
	m.mu.Lock()
	for _, o := range m.open {
		if o.why == "" && slices.ContainsFunc(defs, func(d systems.Def) bool { return d.N == o.def.N && same(d, o.def) }) {
			open[o.def.N] = true
		}
	}
	m.mu.Unlock()
	out := []listed{}
	for _, d := range defs {
		if !open[d.N] || d.ProxyReady() != nil {
			continue
		}
		l := listed{N: d.N, Host: d.Host, Port: d.TCPPort, TLS: d.DeviceTLS()}
		if d.Cert != nil && l.TLS != "none" {
			l.Ver, l.SHA384 = d.Cert.TLS, d.Cert.SHA384
		}
		out = append(out, l)
	}
	return out
}

// connect makes the programs know what they have to: the list, the certificate. An error if one of
// them is not there.
func (m *Manager) connect(ctx context.Context) error {
	m.conn.Lock()
	defer m.conn.Unlock()
	if err := ctx.Err(); err != nil { // it waited for its turn, and nobody waits for it
		return err
	}
	if m.dev != nil && m.dev.over() {
		m.dev, m.sent = nil, ""
	}
	if m.front != nil && m.front.over() {
		m.front = nil
		m.programEnded()
	}
	if !m.needed() && m.dev == nil && m.front == nil {
		return nil // nothing runs on a unit without such a system
	}
	if m.dev == nil {
		l, err := dial(filepath.Join(m.Dir, "dev.sock"), nil)
		if err != nil {
			return err
		}
		m.dev = l
	}
	list := m.wanted()
	if key := fmt.Sprint(list); m.sent != key {
		m.sent = "" // unknown, if this comes to nothing
		e, err := m.dev.ask(ctx, m.answerWait(), &listReq{Op: "systems", List: list})
		if err != nil {
			return err
		}
		if e.Error != "" {
			return fmt.Errorf("the list of systems was refused: %s", e.Text)
		}
		m.sent = key
	}
	fresh := m.front == nil
	if fresh {
		l, err := dial(filepath.Join(m.Dir, "front.sock"), m.news)
		if err != nil {
			return err
		}
		m.front, m.tls = l, TLS{}
	}
	t, err := m.TLS()
	if err != nil {
		if !fresh {
			return nil
		}
		return fmt.Errorf("the unit's certificate: %w", err)
	}
	if t.Cert == m.tls.Cert && t.Key == m.tls.Key && slices.Equal(t.Groups, m.tls.Groups) && t.AES128 == m.tls.AES128 && t.TLS12 == m.tls.TLS12 {
		return nil
	}
	e, err := m.front.ask(ctx, m.answerWait(), &tlsReq{Op: "tls", Cert: t.Cert, Key: t.Key,
		Groups: strings.Join(t.Groups, ":"), AES128: t.AES128, TLS12: t.TLS12})
	if err != nil {
		return err
	}
	if e.Error != "" {
		return errors.New(e.Error)
	}
	m.tls = t
	return nil
}

// programEnded: the front has gone, and with it all that was open. (One that is being opened is not
// yet; whoever opens it sees to it.)
func (m *Manager) programEnded() {
	m.mu.Lock()
	var all []*opening
	for _, o := range m.open {
		if o.ready {
			all = append(all, o)
		}
	}
	m.mu.Unlock()
	for _, o := range all {
		m.finish(o, "the connection program ended and is started again")
	}
}

// news is what the front says by itself.
func (m *Manager) news(e event) {
	now := m.time()
	switch {
	case e.Refused != "":
		m.turned(e.N, e.Refused, now)
	case e.Conn != 0:
		m.mu.Lock()
		if o := m.open[e.Conn]; o != nil {
			o.conns, o.all, o.in, o.out = e.Open, e.All, e.In, e.Out
		}
		m.mu.Unlock()
	case e.Closed != 0:
		// by itself, at the time that it was told: ours may be a moment later
		m.mu.Lock()
		o := m.open[e.Closed]
		if o != nil && !o.ready && o.why == "" {
			o = nil // taken back by a request that was given up, and another one is opening it
		}
		if o != nil {
			o.conns, o.all, o.in, o.out = 0, e.All, e.In, e.Out
		}
		m.mu.Unlock()
		if o != nil {
			m.finish(o, "the time is up")
		}
	case e.Failed != 0:
		m.failed(e, now)
	}
}

func (m *Manager) turned(n int, from string, now time.Time) {
	a, err := netip.ParseAddr(from)
	if err != nil {
		return
	}
	m.mu.Lock()
	r := m.refused[n]
	if r == nil {
		if m.refused == nil {
			m.refused = map[int]*turnedAway{}
		}
		r = &turnedAway{at: map[netip.Addr]time.Time{}}
		m.refused[n] = r
	}
	if _, had := r.at[a]; had || len(r.at) < refusedMax {
		r.at[a] = now
	}
	text := ""
	if r.line.IsZero() || now.Sub(r.line) >= time.Minute {
		text = fmt.Sprintf("%s: a connection from %s was refused", label(n), a)
		if r.others > 0 {
			text += fmt.Sprintf(", and %d before it", r.others)
		}
		r.line, r.others = now, 0
	} else {
		r.others++
	}
	m.mu.Unlock()
	if text != "" {
		m.audit("-", "", text, n)
	}
}

// failed is a user's connection that did not reach the device.
func (m *Manager) failed(e event, now time.Time) {
	m.mu.Lock()
	o := m.open[e.Failed]
	if o == nil {
		m.mu.Unlock()
		return
	}
	n := o.def.N
	text := portlabel.Label(n) + ": " + e.Why
	switch e.Code {
	case "device":
		text = portlabel.Label(n) + " does not answer: " + e.Why
	case "busy":
		text = "all connections of " + portlabel.Label(n) + " are in use"
	}
	o.failure = ending{text, now}
	first := !o.told && e.Code != "busy"
	o.told = o.told || first
	var all []*opening
	alert := ""
	if e.Code == "cert" { // no matter which: nothing opens until somebody has looked at it
		other := e.SHA384
		if !isSHA384(other) || o.def.Cert != nil && other == o.def.Cert.SHA384 {
			other = unreadable
		}
		if was := m.changed[n]; was == "" || was == unreadable && other != unreadable {
			if m.changed == nil {
				m.changed = map[int]string{}
			}
			m.changed[n] = other
			alert = "the device shows another certificate: SHA-384 " + other
			if other == unreadable {
				alert = "the device shows another certificate, and con-ng cannot read it"
			}
		}
		for _, x := range m.open {
			if x.def.N == n {
				all = append(all, x)
			}
		}
	}
	m.mu.Unlock()
	if alert != "" && m.Alert != nil {
		m.Alert(n, portlabel.Label(n), alert)
	}
	if len(all) > 0 {
		go func() { // (end waits for whoever speaks with the front, and that one for what comes after this)
			for _, x := range all {
				m.end(x, changedText)
			}
		}()
	} else if first {
		what := "the device does not answer"
		if e.Code != "device" {
			what = "no connection with the device"
		}
		m.audit("-", "", label(n)+": "+what, n)
	}
}

// unreadable stands for the SHA-384 of a certificate that has none, or a false one.
const unreadable = "unreadable"

func isSHA384(s string) bool {
	return len(s) == 96 && strings.Trim(s, "0123456789abcdef") == ""
}

const changedText = "the device shows another certificate than the accepted one: an administrator has to look at it (Settings › Systems)"

// end closes an opening at the front, and then here.
func (m *Manager) end(o *opening, why string) {
	m.mu.Lock()
	if m.open[o.id] != o || o.why != "" {
		m.mu.Unlock()
		return
	}
	o.why, o.asked = why, m.time()
	m.mu.Unlock()
	m.conn.Lock()
	defer m.conn.Unlock()
	if m.front == nil || m.front.over() {
		m.finish(o, why)
		return
	}
	m.front.tell(closeReq{"close", o.id})
}

// finish takes an opening away and says so, once, if it was one.
func (m *Manager) finish(o *opening, why string) {
	m.mu.Lock()
	if m.open[o.id] != o {
		m.mu.Unlock()
		return
	}
	delete(m.open, o.id)
	if o.why != "" {
		why = o.why
	}
	if m.ended == nil {
		m.ended = map[string]map[int]ending{}
	}
	if m.ended[o.who.Session] == nil {
		m.ended[o.who.Session] = map[int]ending{}
	}
	m.ended[o.who.Session][o.def.N] = ending{why, m.time()}
	was := o.ready
	text := fmt.Sprintf("%s closed for %s: %s; %d connections, %d bytes in, %d bytes out", label(o.def.N), o.who.User, why, o.all, o.in, o.out)
	m.mu.Unlock()
	if was {
		m.audit("-", "", text, o.def.N)
	}
}

// CloseAll ends everything.
func (m *Manager) CloseAll(why string) { m.closeWhere(why, func(*opening) bool { return true }) }

func (m *Manager) closeWhere(why string, is func(*opening) bool) int {
	m.mu.Lock()
	var all []*opening
	for _, o := range m.open {
		if is(o) {
			all = append(all, o)
		}
	}
	m.mu.Unlock()
	for _, o := range all {
		m.end(o, why)
	}
	return len(all)
}

// SessionEnded ends what a login had open, and what a click of it, sent before, would open yet.
func (m *Manager) SessionEnded(session, why string) {
	m.mu.Lock()
	if m.out == nil {
		m.out = map[string]ending{}
	}
	m.out[session] = ending{why, m.time()}
	m.mu.Unlock()
	m.closeWhere(why, func(o *opening) bool { return o.who.Session == session })
}

// Close ends a login's own opening of system n; with all, everybody's.
func (m *Manager) Close(who Person, n int, all bool) error {
	if m.closeWhere("closed by "+who.User, func(o *opening) bool { return o.def.N == n && (all || o.who.is(who)) }) == 0 {
		return ErrNone
	}
	return nil
}

func (m *Manager) freeKB() int64 {
	path := m.MemInfo
	if path == "" {
		path = "/proc/meminfo"
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	for l := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(l, "MemAvailable:"); ok {
			kb, _ := strconv.ParseInt(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "kB")), 10, 64)
			return kb
		}
	}
	return 0
}

func (m *Manager) mine(who Person, n int) *opening {
	for _, o := range m.open {
		if o.def.N == n && o.who.is(who) && o.why == "" {
			return o
		}
	}
	return nil
}

// Open opens system n for a login's address, or, if it has it open, for its whole time again.
func (m *Manager) Open(ctx context.Context, who Person, n int, addr netip.Addr) error {
	d, ok := m.Systems.Def(n)
	if !ok || !d.Proxied() {
		return errors.New("this system has no port to open")
	}
	if err := d.ProxyReady(); err != nil {
		return err
	}
	if by := m.Systems.TakenBy(n, d.PortAt()); by != "" {
		return fmt.Errorf("TCP port %d is used by %s", d.PortAt(), by)
	}
	addr = addr.Unmap().WithZone("")
	now := m.time()
	m.mu.Lock()
	if c := m.click[who.User]; len(c) >= clicks && now.Sub(c[len(c)-clicks]) < time.Minute {
		m.mu.Unlock()
		return ErrOften
	}
	if m.click == nil {
		m.click = map[string][]time.Time{}
	}
	m.click[who.User] = append(m.click[who.User], now)
	if m.changed[n] != "" {
		m.mu.Unlock()
		return errors.New(changedText)
	}
	if e, ok := m.out[who.Session]; ok {
		m.mu.Unlock()
		return errors.New(e.text)
	}
	o := m.mine(who, n)
	longer := o != nil
	if o == nil {
		mine, open, person := 0, map[int]bool{n: true}, m.last+1
		for _, x := range m.open {
			open[x.def.N] = true
			if x.who.User == who.User {
				mine++
				person = x.person
			}
		}
		if mine >= perPerson || len(m.open) >= m.Limits.Openings || len(open) > m.Limits.Systems {
			m.mu.Unlock()
			return ErrMany
		}
		if m.freeKB() < m.Limits.FreeKB {
			m.mu.Unlock()
			return ErrMemory
		}
		m.last++
		o = &opening{id: m.last, who: who, person: person, def: d}
		if m.open == nil {
			m.open = map[int]*opening{}
		}
		m.open[o.id] = o
	}
	was := o.until
	o.until = now.Add(time.Duration(d.OpenFor()) * time.Minute)
	added := o.add(addr)
	delete(m.ended[who.Session], n)
	o.clicks++
	m.mu.Unlock()
	err := m.started(ctx, func() error {
		m.mu.Lock()
		over := m.open[o.id] != o || o.why != ""
		m.mu.Unlock()
		if over { // while it waited
			return ErrNone
		}
		if err := m.connect(ctx); err != nil { // (the list has this system now)
			return err
		}
		return m.tellFront(ctx, o)
	})
	m.mu.Lock()
	o.clicks--
	first := err == nil && !o.noted
	o.noted = o.noted || first
	m.mu.Unlock()
	if err != nil {
		m.mu.Lock()
		if e, ok := m.ended[who.Session][n]; ok && errors.Is(err, ErrNone) {
			err = errors.New(e.text)
		}
		if longer {
			o.until = was
		}
		if !o.ready && o.clicks == 0 && m.open[o.id] == o {
			delete(m.open, o.id) // it never was one, and nobody else is opening it
			if o.why == "" {
				o.why = "-"
			}
		}
		m.mu.Unlock()
		return err
	}
	switch {
	case first:
		m.audit(who.User, addr.String(), fmt.Sprintf("%s opened for %s: TCP port %d, %d minutes", label(n), addr, d.PortAt(), d.OpenFor()), n)
	default:
		m.audit(who.User, addr.String(), fmt.Sprintf("%s stays open for %d minutes from now", label(n), d.OpenFor()), n)
		if added {
			m.addedLine(o, addr, "the login's")
		}
	}
	// That took its time: whether the login and its right are still there is looked at again. (The
	// logout has closed it already, if it came after the first look.)
	if why := m.Holds(who, n); why != "" {
		m.end(o, why)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if o.why != "" {
		return errors.New(o.why)
	}
	return nil
}

func (m *Manager) addedLine(o *opening, a netip.Addr, how string) {
	m.audit(o.who.User, a.String(), fmt.Sprintf("%s is open for one more address, %s: %s", label(o.def.N), a, how), o.def.N)
}

// add puts an address first; the last of more than four goes. false: it was there.
func (o *opening) add(a netip.Addr) bool {
	i := slices.Index(o.addrs, a)
	if i >= 0 {
		o.addrs = slices.Delete(o.addrs, i, i+1)
	}
	o.addrs = slices.Insert(o.addrs, 0, a)
	o.addrs = o.addrs[:min(len(o.addrs), maxAddrs)]
	return i < 0
}

// tellFront gives the front an opening as it is now, and waits until its port listens. If nobody
// waits for the answer any more, a new one is taken back: the front does one thing after the other.
func (m *Manager) tellFront(ctx context.Context, o *opening) error {
	m.conn.Lock()
	defer m.conn.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.front == nil || m.front.over() {
		return errGone
	}
	m.mu.Lock()
	if m.open[o.id] != o || o.why != "" { // it has ended meanwhile
		m.mu.Unlock()
		return ErrNone
	}
	left := o.until.Sub(m.time())
	fresh := !o.ready
	req := &openReq{Op: "open", ID: o.id, N: o.def.N, Who: o.person, Port: o.def.PortAt(), ForS: int((left + time.Second - 1) / time.Second)}
	for _, a := range o.addrs {
		req.Addrs = append(req.Addrs, a.String())
	}
	m.mu.Unlock()
	if req.ForS <= 0 {
		return ErrNone
	}
	e, err := m.front.ask(ctx, m.answerWait(), req)
	m.mu.Lock()
	there := m.open[o.id] == o
	o.ready = o.ready || there && err == nil && e.Error == ""
	m.mu.Unlock()
	if !there || err != nil && fresh { // it went meanwhile: nothing may stay open that nobody here knows of
		m.front.tell(closeReq{"close", o.id})
	}
	switch {
	case err != nil:
		return err
	case e.Error != "":
		return errors.New(e.Error)
	case !there:
		return ErrNone
	}
	return nil
}

// Seen is told of each request of a login that came with its proof: a new address of it is one of its
// openings' too. The oldest goes if there are too many.
// It does not wait for the front.
func (m *Manager) Seen(session string, addr netip.Addr) {
	addr = addr.Unmap().WithZone("")
	var to []*opening
	m.mu.Lock()
	for _, o := range m.open {
		if o.who.Session == session && o.ready && o.why == "" && !slices.Contains(o.addrs, addr) {
			o.add(addr)
			to = append(to, o)
		}
	}
	m.mu.Unlock()
	if len(to) == 0 {
		return
	}
	go func() {
		for _, o := range to {
			if m.tellFront(context.Background(), o) == nil {
				m.addedLine(o, addr, "the login's")
			}
		}
	}()
}

// Allow adds an address that was refused at system n lately, for a login that has it open.
func (m *Manager) Allow(ctx context.Context, who Person, n int, addr netip.Addr) error {
	addr = addr.Unmap().WithZone("")
	m.mu.Lock()
	o := m.mine(who, n)
	if o == nil {
		m.mu.Unlock()
		return ErrNone
	}
	r := m.refused[n]
	if r == nil || m.time().Sub(r.at[addr]) > refusedFor {
		m.mu.Unlock()
		return ErrAddr
	}
	delete(r.at, addr)
	o.add(addr)
	m.mu.Unlock()
	if err := m.tellFront(ctx, o); err != nil {
		return err
	}
	m.addedLine(o, addr, "allowed by "+who.User)
	return nil
}

// State is what a login sees of system n.
type State struct {
	Open        bool      `json:"open"`
	Port        int       `json:"port"`
	Web         bool      `json:"web"`
	Shows       string    `json:"present"`
	UntilS      int       `json:"until_s"` // seconds left
	Addresses   []string  `json:"addresses"`
	Connections int       `json:"connections"`
	All         uint64    `json:"all"`
	In          uint64    `json:"in"`
	Out         uint64    `json:"out"`
	Refused     []Refused `json:"refused"` // lately, while it is open
	Failure     string    `json:"failure"` // the last connection that did not reach the device, or why it is not open any more
	FailureS    int       `json:"failure_s"`
	Others      int       `json:"others"` // openings of others
}

// Refused is an address that was turned away, and how long ago.
type Refused struct {
	Address string `json:"address"`
	AgoS    int    `json:"ago_s"`
}

// State is that login's opening of system n, or why there is none.
func (m *Manager) State(who Person, n int) State {
	d, _ := m.Systems.Def(n)
	s := State{Port: d.PortAt(), Web: d.IsWeb(), Shows: d.Shows(), Addresses: []string{}, Refused: []Refused{}}
	now := m.time()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, o := range m.open {
		if o.def.N == n && !o.who.is(who) && o.why == "" {
			s.Others++
		}
	}
	o := m.mine(who, n)
	if o == nil || !o.ready {
		if e, ok := m.ended[who.Session][n]; ok {
			s.Failure, s.FailureS = e.text, ago(now, e.at)
		} else if m.changed[n] != "" {
			s.Failure = changedText
		}
		return s
	}
	s.Open, s.Port, s.UntilS = true, o.def.PortAt(), max(0, int(o.until.Sub(now)/time.Second))
	s.Connections, s.All, s.In, s.Out = o.conns, o.all, o.in, o.out
	for _, a := range o.addrs {
		s.Addresses = append(s.Addresses, a.String())
	}
	if o.failure.text != "" {
		s.Failure, s.FailureS = o.failure.text, ago(now, o.failure.at)
	}
	if r := m.refused[n]; r != nil {
		for a, at := range r.at {
			if now.Sub(at) <= refusedFor && !slices.Contains(o.addrs, a) {
				s.Refused = append(s.Refused, Refused{a.String(), ago(now, at)})
			}
		}
		slices.SortFunc(s.Refused, func(a, b Refused) int { return a.AgoS - b.AgoS })
	}
	return s
}

func ago(now, at time.Time) int { return max(0, int(now.Sub(at)/time.Second)) }

// Opened says for which systems a login has an opening (the list's marks), and which are open at all.
func (m *Manager) Opened(who Person) (mine, all map[int]bool) {
	mine, all = map[int]bool{}, map[int]bool{}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, o := range m.open {
		if o.why != "" || !o.ready {
			continue
		}
		all[o.def.N] = true
		if o.who.is(who) {
			mine[o.def.N] = true
		}
	}
	return mine, all
}

// Count is how many openings there are, whether or not a connection is running.
func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, o := range m.open {
		if o.why == "" && o.ready {
			n++
		}
	}
	return n
}

// Offer is what a device showed when con-ng looked at it.
type Offer struct {
	SHA384  string `json:"sha384"`
	TLS     string `json:"tls"`
	Cipher  string `json:"cipher"`
	Subject string `json:"subject"`
	Issuer  string `json:"issuer"`
	From    string `json:"from"`
	Until   string `json:"until"`
	Key     string `json:"key"`
}

// Probe looks at d's device: nothing is passed. For plain TCP the offer is empty, and only the
// answer counts.
func (m *Manager) Probe(ctx context.Context, d systems.Def) (o Offer, err error) {
	err = m.started(ctx, func() error { o, err = m.probe(ctx, d); return err })
	return o, err
}

func (m *Manager) probe(ctx context.Context, d systems.Def) (Offer, error) {
	l, err := dial(filepath.Join(m.Dir, "dev.sock"), nil) // of its own: the answer takes its time
	if err != nil {
		return Offer{}, err
	}
	defer l.c.Close()
	e, err := l.ask(ctx, probeWait, &probeReq{Op: "probe", Host: d.Host, Port: d.TCPPort, TLS: d.DeviceTLS()})
	if err != nil {
		return Offer{}, err
	}
	if e.Error != "" {
		return Offer{}, errors.New(e.Text)
	}
	return Offer{e.SHA384, e.Ver, e.Cipher, e.Subject, e.Issuer, e.From, e.Until, e.Key}, nil
}

// Looked is told what a look at system n's own device showed: the accepted certificate again ends
// the state "another certificate". Accepted is told that an administrator accepted one.
func (m *Manager) Looked(n int, o Offer) {
	if d, ok := m.Systems.Def(n); ok && d.Cert != nil && d.Cert.SHA384 == o.SHA384 {
		m.Accepted(n)
	}
}

// Accepted: whatever another certificate had stopped can be opened again.
func (m *Manager) Accepted(n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.changed, n)
}

// Another is the SHA-384 of the other certificate that system n's device showed, "" for none.
func (m *Manager) Another(n int) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.changed[n]
}

// Changed is told that system n was changed or removed: its openings end at once if they are of
// another device now. (The dialler gets the list with the next click, or within a second.)
func (m *Manager) Changed(n int) {
	d, ok := m.Systems.Def(n)
	m.closeWhere("the system was changed", func(o *opening) bool { return o.def.N == n && (!ok || !same(d, o.def)) })
	m.mu.Lock()
	if other := m.changed[n]; other != "" && (!ok || d.Cert == nil || d.Cert.SHA384 == other) {
		delete(m.changed, n)
	}
	m.mu.Unlock()
}
