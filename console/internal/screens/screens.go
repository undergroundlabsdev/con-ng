// SPDX-License-Identifier: GPL-2.0-only

// Package screens keeps the screens that are open: who has which, the places, the tries, the
// rate. A session's bytes go between a browser and a child of con-devtls (Dialler), which makes
// the login at the device and lets through what the browser may send; nothing here reads them.
// (docs/superpowers/specs/2026-12-25-screens-design.md, sections 2, 3, 4, 9 and 14)
package screens

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/systems"
)

// The limits of an SLC (the design's section 9).
const (
	MaxAll     = 4
	MaxOne     = 2
	needKB     = 16 << 10 // free memory for one more
	idGood     = 30 * time.Second
	MaxTries   = 5 // refused logins for a system and a user name there
	triesIn    = 10 * time.Minute
	adminTry   = time.Minute
	loginTime  = 25 * time.Second
	alertAgain = 10 * time.Minute // for the same certificate
)

// Person is who asks: Still is their right on the system now, or why there is none any more
// ("logged out"): it is looked at again and again.
type Person struct {
	Name, Session, From string
	Admin               bool // an administrator of this unit
	Still               func(n int) (auth.Level, string)
}

// Request is what they ask with.
type Request struct {
	User, Domain string
	Password     []byte // cleared here once it is used
	Typed        bool   // a login was typed, however empty
	End          string // administrators: the screen to be ended for this one
	// For, with a typed login: what the page showed of the system (Manager.Shown). The login goes to
	// nothing else.
	For string
}

// ErrNeeded: a login has to be typed.
type ErrNeeded struct {
	User   bool   // a user name too
	As     string // the definition's user name
	Domain string // and its domain (RDP)
	Unread bool   // there is a saved one, and this unit's master key does not open it
	Sec    string
	// For is to be sent with the login (Request.For); Changed: one was typed for what the system
	// was before, and was not sent.
	For     string
	Changed bool
}

func (*ErrNeeded) Error() string { return "this device needs a login" }

// Info is an open screen as others are told of it.
type Info struct {
	ID    string `json:"id"`
	Port  int    `json:"port"`
	Name  string `json:"name"`
	Who   string `json:"who"`
	Since int    `json:"since_s"`
	Idle  int    `json:"idle_s"`
	View  bool   `json:"view"`
}

// Busy: a limit is reached. Which is "screens", "yours", "rdp" (the one
// for RDP) or "web" (the places that screens share
// with systems' web pages). Open has the screens whose end would help, as far as the asker may
// see them; Others is the number of the rest.
type Busy struct {
	Which  string `json:"busy"`
	Open   []Info `json:"open"`
	Others int    `json:"others"`
}

func (b *Busy) Error() string { return "all places for screens are taken" }

// errMemory and the others are refusals before the device is asked.
var (
	errMemory = &DeviceError{Code: "refused", Text: "This unit has too little memory now."}
	errEnd    = &DeviceError{Code: "refused", Text: "That screen is not open any more, or it is not yours to end."}
)

// Manager is the unit's screens. Its fields are set before the first use.
type Manager struct {
	Dialler *Dialler
	Store   *systems.Store
	Rate    *Rate
	// Stuck is how long a device may take nothing of what is sent to it (0: 15 s). Until then the
	// browser's goodbye, which is behind it, is not read, and the place is taken.
	Stuck time.Duration
	// Event records a line of the activity log; Alert raises an alert about a system.
	Event func(who, from, what string, m audit.Mark)
	Alert func(n int, label, text string)
	// MemInfo is /proc/meminfo ("" for that), Recheck how often rights are looked at (0: 2 s).
	MemInfo string
	// MaxRDP is how many of the screens may be RDP (0: 1): it sends the most, and the processor is one.
	MaxRDP  int
	Recheck time.Duration

	mu      sync.Mutex
	open    []*Session // those that have a place, the ones being opened too
	tries   map[try][]time.Time
	alerted map[string]time.Time // a device that is not the accepted one, by system and certificate
	key     []byte               // of Shown
	closed  bool
	wg      sync.WaitGroup
}

type try struct {
	n              int
	user           string
	saved, windows bool
}

// counted is the account that k is for. Windows does not tell Root from root, and takes a domain in
// the name as well: all of it is one count, saved or typed, as it is one account that gets locked.
func (k try) counted() try {
	if !k.windows {
		return k
	}
	name := k.user[strings.LastIndex(k.user, `\`)+1:]
	name, _, _ = strings.Cut(name, "@")
	return try{n: k.n, user: strings.ToLower(strings.ToUpper(strings.TrimSpace(name))), windows: true}
}

// Session is one open screen.
type Session struct {
	ID   string
	N    int
	View bool

	m        *Manager
	who      Person
	def      systems.Def
	access   auth.Level
	began    time.Time
	child    *child // nil: being opened
	powers   int    // power buttons told by the child
	attached bool
	// said is closed when the session is over, and why says it; both by end.
	over chan struct{}
	why  string
	once sync.Once
	mu   sync.Mutex
	last time.Time // a key or the mouse
	in   int64     // bytes from the device
	out  int64     // to it
	saw  string    // the login that the child says
}

func (m *Manager) event(s *Session, what string) {
	if m.Event != nil {
		m.Event(s.who.Name, s.who.From, "screen of "+portlabel.Label(s.N)+" "+what, audit.About(s.N))
	}
}

// Open makes the login at system n's device and gives the screen, which Attach takes within 30 s.
// The errors: *Busy, *ErrNeeded, *DeviceError, or one of package systems. Right, system and places
// are looked at first; only then the login, and only then the device is connected.
func (m *Manager) Open(ctx context.Context, who Person, n int, req Request) (*Session, error) {
	defer clear(req.Password)
	d, ok := m.Store.Def(n)
	if !ok || !d.IsScreen() {
		return nil, errors.New("this system has no screen")
	}
	access, why := who.Still(n)
	if why != "" || access < auth.Watch {
		return nil, errors.New("you may not open this screen")
	}
	if err := d.ScreenReady(); err != nil {
		return nil, err
	}
	if d.Protocol != systems.VNC && d.Protocol != systems.RDP {
		return nil, errors.New("this con-ng cannot show this kind of screen yet")
	}
	if d.Protocol == systems.RDP && access < auth.Use {
		return nil, errors.New("an RDP screen cannot be only watched: con-ng could not enforce it")
	}
	if !enoughMemory(m.MemInfo) {
		return nil, errMemory
	}
	s := &Session{N: n, m: m, who: who, def: d, access: access, View: d.Screen.ViewOnly || access == auth.Watch, began: time.Now(), over: make(chan struct{})}
	s.last = s.began
	id := make([]byte, 16)
	rand.Read(id)
	s.ID = hex.EncodeToString(id)

	if req.End != "" { // nobody's screen is ended for one that then waits for a login
		login, _, err := m.login(who, d, req)
		clear(login)
		if err != nil {
			return nil, err
		}
	}
	if err := m.takePlace(ctx, s, req.End); err != nil {
		return nil, err
	}
	// The place is there. From here on every way out gives it back (end).
	login, key, err := m.login(who, d, req)
	defer clear(login)
	if err != nil {
		s.end("")
		return nil, err
	}
	if err := s.start(ctx, login); err != nil {
		var de *DeviceError
		if errors.Is(err, errBrokenOff) {
			if _, pw := d.Asks(); pw {
				m.refused(key)
			}
			m.event(s, "not opened: "+err.Error())
		} else if errors.As(err, &de) {
			switch de.Code {
			case "login":
				m.refused(key)
				de.For = req.For
				m.event(s, "not opened: the device refused the login")
			case "cert", "weaker":
				if m.Alert != nil && m.news(fmt.Sprintf("%d %s %s", n, de.Code, de.Text)) {
					m.Alert(n, d.Name, map[string]string{"cert": "the device's certificate has changed: accept the new one only if you know why",
						"weaker": "the device no longer offers the accepted login: accept another one only if you know why"}[de.Code])
				}
				m.event(s, "not opened: "+map[string]string{"cert": "the device's certificate has changed", "weaker": "the device no longer offers the accepted login"}[de.Code])
			default:
				m.event(s, "not opened: "+de.Text)
			}
		}
		s.end("")
		return nil, err
	}
	m.accepted(key)
	line := fmt.Sprintf("opened: %s, %s port %d, %s", d.Name, d.Host, d.TCPPort, s.saw)
	if user, pw := d.Asks(); pw {
		line += map[bool]string{true: ", saved login", false: ", typed login"}[key.saved]
		if user {
			line += " as " + strconv.Quote(key.user)
		}
	}
	if s.View {
		line += ", view only"
	}
	m.event(s, line)
	time.AfterFunc(idGood, func() {
		s.mu.Lock()
		gone := !s.attached
		s.mu.Unlock()
		if gone {
			s.end("no browser came for it")
		}
	})
	m.wg.Add(1)
	go s.watch()
	return s, nil
}

// takePlace gives s a place, ending the screen named end for it; or says why there is none.
func (m *Manager) takePlace(ctx context.Context, s *Session, end string) error {
	m.mu.Lock()
	var other *Session
	if end != "" {
		i := slices.IndexFunc(m.open, func(o *Session) bool { return o.ID == end && o.child != nil })
		if i < 0 || !m.mayEnd(s.who, m.open[i]) {
			m.mu.Unlock()
			return errEnd
		}
		other = m.open[i]
	}
	if m.closed {
		m.mu.Unlock()
		return &DeviceError{Code: "refused", Text: "con-ng is ending."}
	}
	which, one, all, rdp := "", 0, 0, 0
	for _, o := range m.open {
		if o == other {
			continue
		}
		all++
		if o.def.Protocol == systems.RDP {
			rdp++
		}
		if o.who.Name == s.who.Name {
			one++
		}
	}
	switch {
	case one >= MaxOne:
		which = "yours"
	case all >= MaxAll:
		which = "screens"
	case s.def.Protocol == systems.RDP && rdp >= max(m.MaxRDP, 1):
		which = "rdp"
	}
	if which != "" {
		b := m.busy(which, s.who)
		m.mu.Unlock()
		return b
	}
	// Both have the place until the other one has gone: nobody gets in between.
	m.open = append(m.open, s)
	m.mu.Unlock()
	if other != nil {
		m.endOther(s.who, other, " to open another")
		if err := other.gone(ctx); err != nil {
			s.end("")
			return err
		}
	}
	return nil
}

// busy is the refusal for which limit; called with m.mu held.
func (m *Manager) busy(which string, who Person) *Busy {
	b := &Busy{Which: which, Open: []Info{}}
	if which == "web" {
		return b
	}
	var list []*Session
	for _, o := range m.open {
		if which == "yours" && o.who.Name != who.Name || which == "rdp" && o.def.Protocol != systems.RDP {
			continue
		}
		if level, _ := who.Still(o.N); level < auth.Watch || o.child == nil {
			b.Others++
			continue
		}
		list = append(list, o)
	}
	for _, o := range list {
		b.Open = append(b.Open, o.info())
	}
	// Those that only look first, then who has not used the keys for the longest time.
	slices.SortStableFunc(b.Open, func(x, y Info) int {
		if x.View != y.View {
			if x.View {
				return -1
			}
			return 1
		}
		return y.Idle - x.Idle
	})
	return b
}

func (s *Session) info() Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Info{ID: s.ID, Port: s.N, Name: s.def.Name, Who: s.who.Name, Since: int(time.Since(s.began).Seconds()), Idle: int(time.Since(s.last).Seconds()), View: s.View}
}

// Open screens of system n, for who may see it.
func (m *Manager) Of(n int) []Info {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Info{}
	for _, o := range m.open {
		if o.N == n && o.child != nil {
			out = append(out, o.info())
		}
	}
	return out
}

func (m *Manager) mayEnd(who Person, o *Session) bool { return who.Admin || who.Name == o.who.Name }

// End ends the screen id: one's own, or as an administrator of the unit another's.
func (m *Manager) End(who Person, n int, id string) error {
	m.mu.Lock()
	i := slices.IndexFunc(m.open, func(o *Session) bool { return o.ID == id && o.N == n && o.child != nil })
	if i < 0 || !m.mayEnd(who, m.open[i]) {
		m.mu.Unlock()
		return errEnd
	}
	o := m.open[i]
	m.mu.Unlock()
	m.endOther(who, o, "")
	return nil
}

func (m *Manager) endOther(who Person, o *Session, what string) {
	if who.Name == o.who.Name {
		o.end("ended by " + who.Name + what)
		return
	}
	if m.Event != nil {
		m.Event(who.Name, who.From, fmt.Sprintf("ended %s's screen of %s%s", o.who.Name, portlabel.Label(o.N), what), audit.About(o.N))
	}
	o.end(fmt.Sprintf("%s (administrator) ended this screen at %s UTC%s", who.Name, time.Now().UTC().Format("15:04"), what))
}

// news says whether what has not been told in the last ten minutes.
func (m *Manager) news(what string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	maps.DeleteFunc(m.alerted, func(_ string, at time.Time) bool { return now.Sub(at) >= alertAgain })
	if _, told := m.alerted[what]; told {
		return false
	}
	if m.alerted == nil {
		m.alerted = map[string]time.Time{}
	}
	if len(m.alerted) < 256 { // more: they are all told
		m.alerted[what] = now
	}
	return true
}

// Shown stands for what a page shows of the system: the device's place, the login and what the device
// proves itself with (systems.Shown). It says none of it: not everybody may see the address.
func (m *Manager) Shown(d systems.Def) string {
	m.mu.Lock()
	if m.key == nil {
		m.key = make([]byte, 48)
		rand.Read(m.key)
	}
	h := hmac.New(sha512.New384, m.key)
	m.mu.Unlock()
	json.NewEncoder(h).Encode(d.Shown())
	return hex.EncodeToString(h.Sum(nil)[:24])
}

// login is what the child is given, and as what a refusal counts.
func (m *Manager) login(who Person, d systems.Def, req Request) ([]byte, try, error) {
	user, pw := d.Asks()
	if !pw {
		return []byte("{}"), try{}, nil
	}
	name, domain, password := req.User, req.Domain, req.Password
	key := try{n: d.N, user: name, windows: d.Protocol == systems.RDP}
	shown := m.Shown(d)
	need := &ErrNeeded{User: user, As: d.Screen.User, Domain: d.Screen.Domain, Sec: d.Screen.Sec, For: shown}
	if req.Typed && req.For != shown {
		need.Changed = true
		return nil, key, need
	}
	if !req.Typed {
		sec, ok, err := m.Store.Credentials(d.N)
		unread := errors.Is(err, systems.ErrLoginLost)
		if err != nil && !unread {
			return nil, key, err
		}
		// The password is for the device as it was looked at when this began: if somebody accepted
		// another certificate since, it is not sent.
		if now, there := m.Store.Def(d.N); !there || !sameDevice(now, d) {
			return nil, key, systems.ErrChanged
		}
		if !ok || sec.Password == "" || user && d.Screen.User == "" { // a login that needs a name was accepted since
			need.Unread = unread
			return nil, key, need
		}
		name, domain, password = d.Screen.User, d.Screen.Domain, []byte(sec.Password)
		defer clear(password)
		key.user, key.saved = name, true
	}
	if !user {
		name, key.user = "", ""
	}
	if err := m.mayTry(key, who.Admin); err != nil {
		return nil, key, err
	}
	out := append([]byte(`{"user":`), quote(name)...)
	out = append(append(out, `,"domain":`...), quote(domain)...)
	was := append(out, `,"password":`...)
	q := quoteBytes(password)
	defer clear(q)
	out = append(append(make([]byte, 0, len(was)+len(q)+1), was...), q...)
	out = append(out, '}')
	if len(out) > 4096 {
		clear(out)
		return nil, key, &DeviceError{Code: "refused", Text: "The login is too long."}
	}
	return out, key, nil
}

// mayTry says whether the device may be asked with key: after five refused logins in ten minutes
// (those broken off count, Open)
// it may not, so that nobody locks an account from here. An administrator may once a minute.
func (m *Manager) mayTry(key try, admin bool) error {
	key = key.counted()
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	t := slices.DeleteFunc(m.tries[key], func(at time.Time) bool { return now.Sub(at) > triesIn })
	if len(t) == 0 {
		delete(m.tries, key)
		return nil
	}
	m.tries[key] = t
	if len(t) < MaxTries {
		return nil
	}
	wait := triesIn - now.Sub(t[len(t)-MaxTries])
	if admin {
		wait = min(wait, adminTry-now.Sub(t[len(t)-1]))
	}
	if wait <= 0 {
		return nil
	}
	return &DeviceError{Code: "refused", Text: fmt.Sprintf("This login was refused or broken off %d times in %d minutes: con-ng does not try it again for %d s, so that the account there is not locked.", MaxTries, triesIn/time.Minute, int(wait/time.Second)+1)}
}

func (m *Manager) refused(key try) {
	key = key.counted()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tries == nil {
		m.tries = map[try][]time.Time{}
	}
	if len(m.tries) >= 256 { // names typed at random do not fill the memory: the oldest goes
		var old try
		var at time.Time
		for k, t := range m.tries {
			if last := t[len(t)-1]; at.IsZero() || last.Before(at) {
				old, at = k, last
			}
		}
		delete(m.tries, old)
	}
	t := append(m.tries[key], time.Now())
	m.tries[key] = t[max(0, len(t)-MaxTries):]
}

func (m *Manager) accepted(key try) {
	key = key.counted()
	m.mu.Lock()
	delete(m.tries, key)
	m.mu.Unlock()
}

// Attach takes the screen id for the browser of the login session: once.
func (m *Manager) Attach(n int, id, session string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.open {
		if s.ID != id || s.N != n || s.child == nil || session == "" || s.who.Session != session {
			continue
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.attached {
			break
		}
		s.attached = true
		return s, nil
	}
	return nil, errors.New("this screen is not there: open it again")
}

// Stop ends all screens, each logged out at its device: within 5 s.
func (m *Manager) Stop() {
	m.mu.Lock()
	m.closed = true
	all := slices.Clone(m.open)
	m.mu.Unlock()
	for _, s := range all {
		s.end("con-ng is ending")
	}
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}

// Count is how many screens are open.
func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.open)
}

// watch looks at the right and the definition again and again, and ends the session with them.
func (s *Session) watch() {
	defer s.m.wg.Done()
	every := s.m.Recheck
	if every == 0 {
		every = 2 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-s.over:
			return
		case <-t.C:
		}
		access, why := s.who.Still(s.N)
		d, ok := s.m.Store.Def(s.N)
		switch {
		case why != "":
			s.end(why)
		case access < s.access:
			s.end("your right on this system has changed")
		case !ok || !sameDevice(d, s.def):
			s.end("the system was changed or removed")
		}
	}
}

// sameDevice: what a session was made with is still so. Its name may change.
func sameDevice(a, b systems.Def) bool {
	return a.Protocol == b.Protocol && a.Host == b.Host && a.TCPPort == b.TCPPort && a.IdleMin == b.IdleMin &&
		reflect.DeepEqual(a.Screen, b.Screen) && reflect.DeepEqual(a.Cert, b.Cert)
}

func enoughMemory(path string) bool {
	if path == "" {
		path = "/proc/meminfo"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return true // nothing is known: the kernel decides
	}
	for line := range strings.Lines(string(data)) {
		if f := strings.Fields(line); len(f) == 3 && f[0] == "MemAvailable:" {
			kb, err := strconv.Atoi(f[1])
			return err != nil || kb >= needKB
		}
	}
	return true
}
