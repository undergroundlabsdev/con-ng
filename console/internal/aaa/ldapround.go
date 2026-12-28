// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/masterkey"
)

// The names of the alerts.
const (
	alertDown    = "ldap-down"
	alertRefused = "ldap-refused"
	alertDoubt   = "ldap-doubt"
	alertEnding  = "ldap-ending"
	alertBusy    = "ldap-busy"
	alertLate    = "ldap-late"
	alertHangs   = "ldap-hangs"
	alertNobody  = "ldap-nobody"
)

const (
	roundEvery = 15 * time.Minute
	againSoon  = time.Minute      // after a question that could not be put
	tightFor   = 30 * time.Minute // without room until there is an alert
	batchMost  = 20               // people in one search (console-c's LDAP_BATCH)
	askMost    = 12               // questions in one go of a round
	roomAgain  = 15 * time.Second // until the background looks for room again
	goneEvery  = 5 * time.Minute  // rounds because a login found somebody gone
	fetchEvery = 10 * time.Second
	hangsFor   = time.Hour        // without an answer about somebody, or anybody, until it is said
	nobodyFor  = 20 * time.Minute // longer than a round: it is not one person's search
	restLeast  = 5 * time.Second  // after a search that did not end: as long as it took, or this
	quickMost  = 120              // such searches in a row, then one a minute
)

// LDAP asks a directory: at logins, and in the background for everybody's keys and state. Nothing
// uses it yet. The functions are set before the first call and never changed; they are called one
// at a time, but for Ask, Config, People, Now and Run; none may call an LDAP again. People gives the
// users as they are: what is kept for a local one who is missing there goes.
type LDAP struct {
	Kept    *Kept
	Config  func() (c Config, ca []byte, err error) // the setting in force; err: damaged
	People  func() (all []LDAPPerson, open bool)    // whom to ask for; open: mothership's list was read
	Ask     func(ctx context.Context, round bool, question []byte) ([]byte, error)
	Now     func() time.Time
	Run     func() time.Duration // how long the unit has run
	Chance  func() float64       // 0 to 1
	Room    func() bool          // memory for the background's program, and no other large one running
	Note    func(string)         // the activity record
	Alert   func(name, text string)
	Publish func([]PersonKeys) error // the keys in force, for sshd

	once sync.Once
	wake chan struct{}

	testing sync.Mutex // one test at a time

	mu      sync.Mutex
	cfg     Config
	ca      []byte
	mark    string // the setting taken last; "": none, or off
	turn    uint64 // moves on with each setting taken: an answer counts only for its own
	quiet   bool   // the keys changed with the setting: no line for each person
	broken  bool   // the setting is damaged
	started bool
	unsure  bool // the setting's search password is there, but could not be read
	running bool // a setting was taken: one that comes now was saved while the service runs
	checked bool // the look at the servers after the start

	downs     map[string]*serverDown
	backs     map[string]serverBack
	refused   *refusal
	tlsNext   time.Duration
	roundNext time.Duration
	notBefore time.Duration // no round before this but by Fetch: the last ones brought nothing
	cuts      int           // questions of a round in a row that brought no answer
	newNext   time.Duration
	newCuts   int
	tight     time.Duration // when there was first no room for a question
	isTight   bool
	goneLast  time.Duration
	goneOnce  bool

	left    []string          // names of people there is no room for
	began   bool              // a whole round was made under this setting: who has no answer now is new
	asked   map[string]bool   // IDs with an answer under this setting
	names   map[string]string // by ID: the name that asked, huge, words, nope, slow and hangs are about
	huge    map[string]bool   // IDs whose entry cannot be used: last in a round
	words   map[string]string
	nope    map[string]int // IDs with keys that were refused: how many
	roundAt time.Duration  // the end of the last whole round (began)
	// A round whose server was cut off goes on where it was: part are the answers so far. A login's
	// meanwhile is one of them.
	part    map[string]ldapPerson
	partEnd time.Duration
	// Where a server fell silent, somebody's search may be the reason. slow has those who were being
	// searched for: no round waits for them. They are asked for between the rounds, with how many at
	// most, fewer each time. owed are answers got in that way which only a round can judge: the next
	// one has them from its beginning.
	slow     map[string]int
	slowNext time.Duration
	slowCuts int // such searches in a row that did not end
	slowErrs int // and questions about them that could not be put
	owed     map[string]ldapPerson
	hangs    map[string]*ldapHang // who has no answer when asked for alone either

	noneSince time.Duration // the first question about people that brought nothing since the last answer
	none      bool
	noneWhy   string
	noneSaid  bool

	fetch     *ldapFetch
	fetchLast time.Duration
	fetchOnce bool

	late   []string // different people in a row whose password got no answer
	failed int      // questions in a row that could not be put
	why    string

	alerts    map[string]string
	out       []PersonKeys
	published bool
	told      bool // out was published once: what is another now is a change
	faultSaid string
	saveSaid  bool
	pubSaid   bool
}

type ldapHang struct {
	name        string
	since, last time.Duration
	tries       int
	said        bool
}

type ldapFetch struct {
	names []string // nil: all
	done  func(hang []string, err error)
}

// LDAPKind is what a login is told.
type LDAPKind int

const (
	LDAPBusy   LDAPKind = iota // the unit could not ask: refused, never "no server answered"
	LDAPNo                     // refused by the directory
	LDAPYes                    // the password is right
	LDAPSilent                 // no server to ask: the unit's own password decides, unless Out says why not
)

// LDAPVerdict is the answer to a login.
type LDAPVerdict struct {
	Kind         LDAPKind
	Out          string // with LDAPSilent: the directory last shut him out, with this word
	Server, Word string
	Text         string
	Shake        time.Duration
}

func (l *LDAP) init() {
	l.once.Do(func() {
		l.wake = make(chan struct{}, 1)
		l.alerts = map[string]string{}
		l.reset()
	})
}

func (l *LDAP) reset() {
	l.turn++
	l.backs, l.notBefore, l.cuts, l.newCuts, l.newNext = map[string]serverBack{}, 0, 0, 0, 0
	l.slow, l.hangs, l.owed = map[string]int{}, map[string]*ldapHang{}, map[string]ldapPerson{}
	l.slowNext, l.slowCuts, l.slowErrs, l.none, l.noneSaid = 0, 0, 0, false, false
	l.downs, l.refused = map[string]*serverDown{}, nil
	l.asked, l.huge, l.words = map[string]bool{}, map[string]bool{}, map[string]string{}
	l.nope, l.names = map[string]int{}, map[string]string{}
	l.part, l.late, l.failed, l.goneOnce, l.began = nil, nil, 0, false, false
}

// Wake has the background look at once: users or the setting have changed.
func (l *LDAP) Wake() {
	l.init()
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// Loop is the background, until ctx ends.
func (l *LDAP) Loop(ctx context.Context) {
	l.init()
	for ctx.Err() == nil {
		t := time.NewTimer(l.Step(ctx))
		select {
		case <-t.C:
		case <-l.wake:
		case <-ctx.Done():
		}
		t.Stop()
	}
}

func (c Config) ldapMark(ca []byte) string {
	sum := sha256.Sum256(append(c.ldapSetting(0).Bytes(), ca...))
	return fmt.Sprintf("%x %d", sum, c.LDAP.KeepHours)
}

// publicMark names a setting without its password: it may stand in a file.
func (c Config) publicMark() string {
	own := *c.LDAP
	own.Password = ""
	c.LDAP = &own
	return c.ldapMark(nil)
}

// dropped says in the record that keys went with a setting, and not one by one.
func (l *LDAP) dropped(n int, why string) {
	l.quiet = true
	if n != 0 {
		l.Note(fmt.Sprintf("LDAP: %s: the kept keys of %d people are gone", why, n))
	}
}

// look takes the setting in force; false: there is none to ask with.
func (l *LDAP) look() bool {
	c, ca, err := l.Config()
	if was := l.broken; was != (err != nil) {
		l.broken, l.quiet = !was, true
		l.turn++ // what is asked now belongs to neither
		if was {
			l.part, l.roundNext = nil, l.Run()
		}
	}
	if l.broken {
		return false
	}
	if c.Mode != "ldap" || c.LDAP == nil {
		if l.mark != "" || !l.started {
			l.reset()
			l.mark, l.cfg, l.ca = "", Config{}, nil
			l.dropped(l.Kept.WouldDrop(Config{}), "switched off")
			if err := l.Kept.Off(); err != nil {
				l.Note("LDAP: what was kept could not be removed: " + err.Error())
			}
		}
		l.started = true
		return false
	}
	mark := c.ldapMark(ca)
	if mark == l.mark {
		return true
	}
	l.reset()
	own := *c.LDAP
	c.LDAP, c.Servers = &own, slices.Clone(c.Servers)
	l.cfg, l.ca, l.mark = c, ca, mark
	if n := l.Kept.Setting(c); n != 0 {
		l.dropped(n, "the setting means other people or keys")
	}
	now := l.Run()
	l.roundNext = now
	if !l.started { // after a power cut all units start together
		l.roundNext += time.Duration(l.Chance() * float64(2*time.Minute))
	} else {
		l.checked = true // the round looks
	}
	l.started = true
	if r := l.Kept.Refused(c.publicMark()); r != nil && (!l.running || l.unsure) {
		r.next += now
		l.refused, l.tlsNext, l.checked = r, now, true
	}
	l.running = true
	l.unsure = c.unread != nil || c.Lost() != nil && masterkey.Unsure()
	if own.Password == "" {
		l.refused = &refusal{word: wordNoPassword}
		l.tlsNext = now
	}
	return true
}

func (l *LDAP) spread() time.Duration {
	return time.Duration(float64(roundEvery) * (0.8 + l.Chance()/5))
}

// Login asks about one login; q is the unit's user of that name (nil: it has none).
func (l *LDAP) Login(ctx context.Context, user string, q *LDAPPerson, password string) (v LDAPVerdict) {
	l.init()
	if !ldapField(user, ldapUserMax) || !ldapField(password, ldapTypedMax) {
		return LDAPVerdict{Kind: LDAPNo, Text: "the name or the password is empty or too long"}
	}
	silent := func() LDAPVerdict {
		v := LDAPVerdict{Kind: LDAPSilent, Text: "no LDAP server to ask"}
		if q != nil {
			v.Out = l.Kept.ShutOut(q.ID)
		}
		return v
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	defer func() {
		if r := recover(); r != nil {
			l.fault(r)
			v = LDAPVerdict{Text: "a fault in the unit's own program"}
		}
	}()
	if q != nil {
		l.Kept.Is(*q)
	}
	if !l.look() {
		return LDAPVerdict{Text: "the LDAP setting is damaged or off"}
	}
	if l.away() {
		return silent()
	}
	c, ca, turn := l.cfg, l.ca, l.turn
	c.Servers = l.up()

	question, err := c.ldapLogin(user, password, q != nil, false, ca)
	var a ldapAnswer
	if err == nil {
		a, err = l.put(ctx, c, false, question, []string{user})
	}
	defer l.Wake() // what is to be written or asked now is the background's work
	same := l.look() && l.turn == turn
	if err != nil {
		if same && ctx.Err() == nil {
			l.count(err)
		}
		l.show()
		return LDAPVerdict{Text: "the directory could not be asked: " + err.Error()}
	}
	if same {
		l.count(nil)
		l.heard(a.Servers, false, false)
	}
	v = LDAPVerdict{Kind: LDAPNo, Server: a.Server, Text: a.Text, Shake: a.Shake}
	if a.Kind == 'U' {
		v = silent()
		v.Text, v.Shake = a.Text, a.Shake
	} else {
		p := a.People[0]
		v.Word = p.Word
		if a.Kind == 'Y' && q != nil {
			v.Kind = LDAPYes
		}
		if same && q != nil {
			l.learn(*q, p, false)
			switch {
			case p.Word == wordOK || p.Word == wordPassword:
				l.late = nil
			case p.Word == wordLate && !slices.Contains(l.late, user) && len(l.late) < 3:
				l.late = append(l.late, user)
			}
		}
	}
	l.show()
	return v
}

// fault is the end of a panic: a login or a round is lost, not the service.
func (l *LDAP) fault(r any) {
	text := clean(fmt.Sprint(r))
	if l.faultSaid != text {
		l.faultSaid = text
		l.Note("LDAP: a fault in the unit's own program: " + text)
	}
	l.count(errors.New(text))
}

// put puts a question and reads its answer; the lock is open meanwhile. Whatever is no whole answer
// of a good end is an error, and so is the unit's own shortage: never silence. People whom a round
// answered for before the shortage are given with the error.
func (l *LDAP) put(ctx context.Context, c Config, round bool, question []byte, names []string) (ldapAnswer, error) {
	l.mu.Unlock()
	defer l.mu.Lock()
	b, err := l.Ask(ctx, round, question)
	if err != nil {
		return ldapAnswer{}, err
	}
	a, err := readLDAPAnswer(b, round, names)
	if err != nil {
		return ldapAnswer{}, err
	}
	if a.Kind == 'B' || a.Kind == 'E' {
		return ldapAnswer{Kind: a.Kind, People: a.People}, errors.New(cmp.Or(a.Text, "the unit was too busy"))
	}
	answered := 0
	for _, s := range a.Servers {
		if !slices.Contains(c.Servers, s.Server) {
			return ldapAnswer{}, errLDAPAnswer
		}
		if s.Word == "ok" {
			answered++
		}
	}
	if len(a.Servers) == 0 || a.Kind == 'U' && answered != 0 {
		return ldapAnswer{}, errLDAPAnswer
	}
	return a, nil
}

// count keeps the number of questions in a row that could not be put.
func (l *LDAP) count(err error) {
	if err == nil {
		l.failed = 0
		return
	}
	l.failed, l.why = min(l.failed+1, 3), clean(err.Error())
}

// learn takes an answer about one person, from a login or a question about a few. If it makes a
// round necessary, that comes at most every 5 minutes; atOnce: whenever.
func (l *LDAP) learn(q LDAPPerson, a ldapPerson, atOnce bool) {
	if a.Word == wordLate || a.Word == wordUnknown {
		return
	}
	l.took(q, a)
	delete(l.owed, q.Name)
	if l.part != nil {
		b := a
		if b.told = true; b.Word == wordPassword || b.Word == wordUntested {
			b.Word = wordOK // the account is in order
		}
		l.part[q.Name] = b
	}
	now := l.Run()
	if !l.Kept.Login(q, a) || !atOnce && l.goneOnce && l.goneLast > now { // (one is to come already)
		return
	}
	at := now
	if l.goneOnce && !atOnce {
		at = max(at, l.goneLast+goneEvery, l.notBefore)
	}
	l.goneLast, l.goneOnce = at, true
	l.roundNext = min(l.roundNext, at)
}

func (l *LDAP) took(q LDAPPerson, a ldapPerson) {
	l.asked[q.ID], l.huge[q.ID], l.words[q.ID] = true, a.Word == wordEntry, a.Word
	l.nope[q.ID], l.names[q.ID] = len(a.Refused), q.Name
	delete(l.slow, q.ID)
	delete(l.hangs, q.ID)
}

// unlearn: nothing is known any more of what the directory said under this ID.
func (l *LDAP) unlearn(id string) {
	delete(l.asked, id)
	delete(l.huge, id)
	delete(l.words, id)
	delete(l.nope, id)
	delete(l.slow, id)
	delete(l.hangs, id)
}

// something: a question had an answer about these people. If for long there was none about anybody
// and now one about somebody who had none when asked for alone, it was not these people's searches.
func (l *LDAP) something(people []ldapPerson) {
	back := false
	for _, h := range l.hangs {
		back = back || slices.ContainsFunc(people, func(p ldapPerson) bool { return p.Name == h.name })
	}
	if back && l.nobody() {
		clear(l.slow)
		clear(l.hangs)
		l.roundNext, l.notBefore, l.cuts = min(l.roundNext, l.Run()), 0, 0
	}
	l.none, l.noneSaid = false, false
}

// nobody: for longer than a round there has been no answer about anybody.
func (l *LDAP) nobody() bool { return l.none && l.Run()-l.noneSince >= nobodyFor }

// nothing: a question about people had no answer about any, although a server works.
func (l *LDAP) nothing(a ldapAnswer) {
	if !l.none {
		l.none, l.noneSince = true, l.Run()
	}
	l.noneWhy = clean(a.Text)
}

// Fetch has the background ask for some people, or for all (no names), at once; done is called with
// what became of it, and must not call back: an error, or with none the names of those who were
// left out because the search for them does not end. One at a time, 10 s apart.
func (l *LDAP) Fetch(names []string, done func(hang []string, err error)) error {
	l.init()
	all, _ := l.People()
	for _, n := range names {
		if !slices.ContainsFunc(all, func(p LDAPPerson) bool { return p.Name == n }) {
			return fmt.Errorf("no user %q whose keys come from LDAP", clean(n))
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case !l.look():
		return errors.New("LDAP is off, or its setting is damaged")
	case l.fetch != nil:
		return errors.New("keys are being fetched already")
	case l.fetchOnce && l.Run()-l.fetchLast < fetchEvery:
		return errors.New("keys were fetched a moment ago: wait 10 seconds")
	case l.refused != nil && l.refused.word == wordNoPassword:
		return errors.New("the search account's password is missing")
	case len(l.up()) == 0:
		return errors.New("no LDAP server answers")
	}
	l.fetch = &ldapFetch{slices.Clone(names), done}
	l.fetchLast, l.fetchOnce = l.Run(), true
	l.Wake()
	return nil
}

// Retry: a Test with the setting in force went well. Nothing is marked any more, and a round
// follows at once.
func (l *LDAP) Retry() {
	l.init()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.refused != nil && l.refused.word == wordNoPassword {
		return
	}
	l.notBefore, l.cuts, l.slowNext = 0, 0, 0
	l.refused, l.downs, l.roundNext = nil, map[string]*serverDown{}, l.Run()
	l.Wake()
}

// ReallyGone believes what the last rounds said of those in doubt, of these alone (nil: of all).
func (l *LDAP) ReallyGone(only []string) []string {
	l.init()
	l.mu.Lock()
	defer l.mu.Unlock()
	names := l.Kept.ReallyGone(only)
	l.show()
	l.Wake()
	return names
}

// Step does what is due and says how long until something is again. One at a time.
func (l *LDAP) Step(ctx context.Context) (wait time.Duration) {
	l.init()
	l.mu.Lock()
	defer l.mu.Unlock()
	defer func() {
		if r := recover(); r != nil {
			l.fault(r)
			l.part = nil
			l.roundNext = l.Run() + l.backOff(&l.cuts)
			l.endFetch(errors.New("a fault in the unit's own program"))
			wait = againSoon
		}
	}()
	if !l.look() {
		if l.broken { // the kept keys go on, but not of those who are gone from the unit
			all, open := l.People()
			l.Kept.People(all, open)
			l.forgetOthers(l.fit(all))
		}
		l.endFetch(errors.New("LDAP is off, or its setting is damaged"))
		l.show()
		return time.Minute
	}
	all, open := l.People()
	l.Kept.People(all, open)
	people := l.fit(all)
	l.forgetOthers(people)
	l.show() // the kept keys first: a question can take minutes
	l.save() // and what logins learned, before a power cut
	wait = l.due(ctx, people)
	l.show()
	l.save()
	return wait
}

// forgetOthers drops what is known of those who are not asked for any more, and of those with another
// name by now, who are asked for as new users are: a uid of the unit can come to another person (the
// users of a backup), and of mothership's people the directory was asked by the old name.
func (l *LDAP) forgetOthers(people []LDAPPerson) {
	is := map[string]string{}
	for _, p := range people {
		is[p.ID] = p.Name
	}
	for id, was := range l.names {
		name, there := is[id]
		if there && name == was {
			continue
		}
		l.unlearn(id)
		delete(l.part, was)
		delete(l.owed, was)
		if there {
			l.words[id] = wordRenamed
		}
	}
	l.names = is
}

func (l *LDAP) save() {
	if l.mark != "" && !l.broken {
		l.Kept.Refuse(l.refused, l.cfg.publicMark())
	}
	err := func() error {
		l.mu.Unlock() // a flash chip is slow, and logins do not wait for it
		defer l.mu.Lock()
		return l.Kept.Save()
	}()
	if err == nil {
		l.saveSaid = false
	} else if !l.saveSaid {
		l.saveSaid = true
		l.Note("LDAP: what is kept for an outage could not be written: " + err.Error())
	}
}

// fit are those who are asked for: if there are too many, as before has them.
func (l *LDAP) fit(all []LDAPPerson) (people []LDAPPerson) {
	l.left = nil
	for _, p := range all {
		if keysName.MatchString(p.Name) {
			people = append(people, p)
		} else {
			l.left = append(l.left, p.Name)
		}
	}
	slices.SortStableFunc(people, before)
	if len(people) > ldapNamesMax {
		l.left = append(l.left, named(people[ldapNamesMax:])...)
		people = people[:ldapNamesMax]
	}
	return people
}

// LeftOut are those who get no keys from LDAP because there are too many people or keys.
func (l *LDAP) LeftOut() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	names := append(slices.Clone(l.left), l.Kept.LeftOut()...)
	slices.Sort(names)
	return slices.Compact(names)
}

func (l *LDAP) endFetch(err error) {
	if f := l.fetch; f != nil {
		l.fetch = nil
		var hang []string
		for id := range l.slow {
			if h := l.hangs[id]; h != nil && err == nil && (f.names == nil || slices.Contains(f.names, h.name)) {
				hang = append(hang, h.name)
			}
		}
		slices.Sort(hang)
		f.done(hang, err)
	}
}

func (l *LDAP) due(ctx context.Context, people []LDAPPerson) time.Duration {
	turn := l.turn
	if !l.Room() {
		if !l.isTight {
			l.tight, l.isTight = l.Run(), true
		}
		l.endFetch(errors.New("the unit is short of memory just now: try again"))
		return roomAgain
	}
	l.isTight = false
	// each says whether the setting is still the same
	if !l.checked {
		l.checked = true
		if !l.background(ctx, l.up(), l.refused != nil) {
			return time.Second
		}
	}
	for _, s := range slices.Clone(l.cfg.Servers) {
		if d := l.downs[s]; d != nil && l.Run() >= d.next && !l.background(ctx, []string{s}, l.refused != nil) {
			return time.Second
		}
	}
	if r := l.refused; r != nil && len(l.up()) != 0 {
		if r.word != wordNoPassword && (l.Run() >= r.next || l.fetch != nil) {
			if !l.background(ctx, l.up(), false) {
				return time.Second
			}
		} else if l.Run() >= l.tlsNext {
			l.tlsNext = l.Run() + l.spread()
			if !l.background(ctx, l.up(), true) {
				return time.Second
			}
		}
	}
	if l.refused != nil {
		l.endFetch(errors.New("the search account is refused"))
	} else if l.away() {
		l.endFetch(errors.New("no LDAP server answers"))
	}
	if f := l.fetch; f != nil {
		var err error
		if f.names == nil {
			l.part = nil
			clear(l.owed)
			err = l.round(ctx, people)
			if err == nil && len(l.slow) != 0 {
				l.slowly(ctx, people)
				if l.turn != turn {
					err = errors.New("the setting was changed meanwhile")
				} else if len(l.slow) == 0 {
					err = l.round(ctx, people)
				} else if len(l.slow) == len(people) || slices.ContainsFunc(people, func(p LDAPPerson) bool { return l.slow[p.ID] != 0 && l.hangs[p.ID] == nil }) {
					err = errNoAnswer // but one whose search never ends is no fault of this one
				}
			}
		} else {
			err = l.some(ctx, slices.DeleteFunc(slices.Clone(people), func(p LDAPPerson) bool { return !slices.Contains(f.names, p.Name) }), true)
		}
		l.endFetch(err)
	}
	fresh := func() []LDAPPerson {
		return slices.DeleteFunc(slices.Clone(people), func(p LDAPPerson) bool { return l.asked[p.ID] || l.slow[p.ID] != 0 })
	}
	if l.turn == turn && !l.away() {
		if l.Run() >= l.roundNext {
			l.round(ctx, people)
		} else if n := fresh(); len(n) != 0 && l.began && l.part == nil && l.Run() >= l.newNext {
			if l.some(ctx, n, false) == nil {
				l.newNext, l.newCuts = 0, 0
			} else {
				if len(fresh()) < len(n) {
					l.newCuts = 0
				}
				l.newNext = l.Run() + l.backOff(&l.newCuts)
			}
		} else if l.part == nil && l.Run() >= l.slowNext {
			l.slowly(ctx, people)
		}
	}
	if l.turn != turn {
		return time.Second
	}

	now, wait := l.Run(), time.Minute // users, ages and the file are looked at every minute
	next := func(at time.Duration) { wait = min(wait, max(at-now, time.Second)) }
	for _, d := range l.downs {
		next(d.next)
	}
	if !l.away() {
		next(l.roundNext)
		if len(l.nextSlow(people)) != 0 {
			next(l.slowNext)
		}
	} else if l.refused != nil && len(l.up()) != 0 {
		next(l.tlsNext)
		if l.refused.word != wordNoPassword {
			next(l.refused.next)
		}
	}
	return wait
}

// backOff is how long to wait after questions in a row that brought nothing.
func (l *LDAP) backOff(row *int) time.Duration {
	d := []time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute, roundEvery}[min(*row, 3)]
	*row = min(*row+1, 3)
	return d
}

// ask puts a question of the background; the lock is open meanwhile. False: the setting has
// changed, and the answer is nobody's. A server that falls silent at a question about people is
// looked at without any before it is marked: the search for one of them may be the reason.
func (l *LDAP) ask(ctx context.Context, servers, names []string, seen func(string) bool, tlsAlone bool) (a ldapAnswer, err error, same bool) {
	c, ca, turn := l.cfg, l.ca, l.turn
	c.Servers = servers
	question, err := c.ldapRound(names, seen, tlsAlone, ca)
	if err != nil {
		l.count(err)
		return a, err, true
	}
	a, err = l.put(ctx, c, true, question, names)
	if !l.look() || l.turn != turn {
		return a, errors.New("the setting was changed meanwhile"), false
	}
	if len(a.People) != 0 {
		l.something(a.People)
		l.count(nil) // the time was over, no more than that
	} else if ctx.Err() == nil {
		l.count(err)
	}
	if err != nil {
		return a, err, true
	}
	var fine, silent []ldapServer
	for _, s := range a.Servers {
		if len(names) != 0 && (s.Word == "silent" || s.Word == "error") {
			silent = append(silent, s)
		} else {
			fine = append(fine, s)
		}
	}
	l.heard(fine, tlsAlone, true)
	for _, s := range silent {
		if !l.background(ctx, []string{s.Server}, l.refused != nil) {
			return a, errors.New("the setting was changed meanwhile"), false
		}
	}
	return a, nil, true
}

// background looks whether servers work: by the whole way, or by TLS alone.
func (l *LDAP) background(ctx context.Context, servers []string, tlsAlone bool) bool {
	_, err, same := l.ask(ctx, servers, nil, nil, tlsAlone)
	if err != nil && same { // the unit's own trouble: neither a mark nor the end of one
		for _, s := range servers {
			if d := l.downs[s]; d != nil {
				d.next = l.Run() + againSoon
			}
		}
		if r := l.refused; r != nil && !tlsAlone {
			r.next = l.Run() + r.wait(l.Chance()) // the password may have been sent
		}
	}
	return same
}

func (l *LDAP) alone(people []LDAPPerson) func(string) bool {
	m := map[string]bool{}
	for _, p := range people {
		m[p.Name] = !l.asked[p.ID] || l.Kept.Seen(p.ID)
	}
	return func(n string) bool { return m[n] }
}

func named(people []LDAPPerson) (names []string) {
	for _, p := range people {
		names = append(names, p.Name)
	}
	return names
}

var errNoAnswer = errors.New("no LDAP server answered for everybody")

// some asks for a few people: new ones, or those of Fetch.
func (l *LDAP) some(ctx context.Context, people []LDAPPerson, atOnce bool) error {
	if len(people) == 0 {
		return nil
	}
	a, err, same := l.ask(ctx, l.up(), named(people), l.alone(people), false)
	if !same {
		return err
	}
	for _, p := range a.People {
		l.learn(people[slices.IndexFunc(people, func(q LDAPPerson) bool { return q.Name == p.Name })], p, atOnce)
	}
	if err != nil {
		return err
	}
	if a.Kind != 'D' {
		if !l.away() && a.fellSilent() {
			l.blame(people, a)
		}
		return errNoAnswer
	}
	return nil
}

// next are those a round asks for now: all without an answer but the slow ones. Who had an entry too
// large comes last.
func (l *LDAP) next(people []LDAPPerson) []LDAPPerson {
	return l.hugeLast(slices.DeleteFunc(slices.Clone(people), func(p LDAPPerson) bool {
		_, had := l.part[p.Name]
		return had || l.slow[p.ID] != 0
	}))
}

func (l *LDAP) hugeLast(people []LDAPPerson) []LDAPPerson {
	slices.SortStableFunc(people, func(a, b LDAPPerson) int {
		switch {
		case l.huge[a.ID] == l.huge[b.ID]:
			return 0
		case l.huge[b.ID]:
			return -1
		}
		return 1
	})
	return people
}

// nextSlow are the slow ones to be asked for next: a group of the largest limit, and when all have
// been asked for alone, the one whose turn it is.
func (l *LDAP) nextSlow(people []LDAPPerson) (group []LDAPPerson) {
	most := 0
	var one *LDAPPerson
	for i, p := range people {
		if h := l.hangs[p.ID]; h == nil {
			most = max(most, l.slow[p.ID])
		} else if one == nil || h.last < l.hangs[one.ID].last {
			one = &people[i]
		}
	}
	if most == 0 {
		if one != nil {
			group = []LDAPPerson{*one}
		}
		return group
	}
	for _, p := range people {
		if l.slow[p.ID] == most && l.hangs[p.ID] == nil {
			group = append(group, p)
		}
	}
	return l.hugeLast(group)[:min(len(group), most)]
}

// slowly asks for one group of the slow ones.
func (l *LDAP) slowly(ctx context.Context, people []LDAPPerson) {
	group := l.nextSlow(people)
	if len(group) == 0 {
		return
	}
	start, back := l.Run(), l.hangs[group[0].ID] != nil
	a, err, same := l.ask(ctx, l.up(), named(group), l.alone(group), false)
	if !same {
		return
	}
	for _, p := range a.People {
		q := group[slices.IndexFunc(group, func(q LDAPPerson) bool { return q.Name == p.Name })]
		l.learn(q, p, false)
		if (p.Word != wordOK || len(p.Keys) == 0) && p.Word != wordLate && p.Word != wordUnknown {
			p.told = true
			l.owed[p.Name] = p
		}
	}
	if len(a.People) != 0 {
		l.slowCuts = 0
	}
	l.slowNext = l.Run()
	theirs := err == nil && a.fellSilent()
	if err != nil {
		if len(a.People) == 0 && l.slowErrs != 0 {
			if theirs, same = l.fine(ctx); !same {
				return
			}
			a.Text = err.Error()
		}
		if !theirs {
			l.slowNext = l.Run() + l.backOff(&l.slowErrs)
			return
		}
	}
	if err == nil {
		l.slowErrs = 0
	}
	if theirs && !l.away() {
		l.blame(group, a)
	}
	if a.Kind != 'D' {
		l.slowNext = l.Run() + l.rest(start)
	} else if back {
		return // the others may be back, too
	}
	if g := l.nextSlow(people); len(g) != 0 && l.hangs[g[0].ID] != nil {
		l.slowNext = l.Run() + l.turnOf(l.hangs[g[0].ID])
	}
}

// rest is how long to leave the server in peace after a search that did not end.
func (l *LDAP) rest(start time.Duration) time.Duration {
	if l.slowCuts++; l.slowCuts > quickMost {
		return time.Minute
	}
	return max(restLeast, l.Run()-start)
}

// turnOf is the time until the next of those who have no answer alone either: each about once an
// hour, but sooner after his first times, and seldom if there is an answer about nobody.
func (l *LDAP) turnOf(h *ldapHang) time.Duration {
	if l.nobody() {
		return roundEvery
	}
	n := h.tries - 1
	return min(l.backOff(&n), max(time.Hour/time.Duration(len(l.hangs)), time.Minute))
}

// fine: a question about people could not be put twice in a row, but one without any can. So the
// reason is somebody's entry, not the unit.
func (l *LDAP) fine(ctx context.Context) (yes, same bool) {
	_, err, same := l.ask(ctx, l.up(), nil, nil, false)
	return err == nil && !l.away(), same
}

func (a ldapAnswer) fellSilent() bool {
	return slices.ContainsFunc(a.Servers, func(s ldapServer) bool { return s.Word == "silent" || s.Word == "error" })
}

// blame marks those who were being searched for when a server that works fell silent.
func (l *LDAP) blame(asked []LDAPPerson, a ldapAnswer) {
	if len(a.People) == 0 {
		l.nothing(a)
	}
	var without []LDAPPerson
	for _, p := range asked {
		if !slices.ContainsFunc(a.People, func(q ldapPerson) bool { return q.Name == p.Name }) && len(without) < batchMost {
			without = append(without, p)
		}
	}
	for _, p := range without {
		if l.slow[p.ID] = max(1, (len(without)+1)/2); len(asked) > 1 {
			continue
		}
		h := l.hangs[p.ID]
		if h == nil {
			h = &ldapHang{name: p.Name, since: l.Run()}
			l.hangs[p.ID] = h
		}
		h.last = l.Run()
		h.tries++
	}
}

// round asks for all, or goes on with a round that was cut off.
func (l *LDAP) round(ctx context.Context, people []LDAPPerson) error {
	if l.part == nil || l.Run() >= l.partEnd {
		l.part, l.owed = l.owed, map[string]ldapPerson{}
		l.partEnd = l.Run() + 2*roundEvery
	}
	turn := l.turn
	for n := 0; ; n++ {
		asked := l.next(people)
		if len(asked) == 0 {
			break
		}
		start := l.Run()
		l.roundNext = l.Run() + againSoon
		if n == askMost {
			return errNoAnswer
		}
		a, err, same := l.ask(ctx, l.up(), named(asked), l.alone(asked), false)
		if !same || l.turn != turn {
			return cmp.Or(err, errNoAnswer)
		}
		for _, p := range a.People {
			q := asked[slices.IndexFunc(asked, func(q LDAPPerson) bool { return q.Name == p.Name })]
			if _, had := l.part[p.Name]; had {
				continue // from a login while the question was out: that is newer
			}
			// Good and shut out hold at once; who is gone, or suddenly without keys, waits for the
			// whole round.
			l.took(q, p)
			if p.Word == wordOK || shutsOut(p.Word) {
				l.Kept.Login(q, p)
			}
			p.told = true
			l.part[p.Name] = p
		}
		if len(a.People) != 0 {
			l.cuts, l.notBefore, l.slowCuts, l.partEnd = 0, 0, 0, l.Run()+2*roundEvery
		}
		if err == nil && a.Kind == 'D' {
			continue
		}
		theirs := err == nil && !l.away() && a.fellSilent()
		if err != nil && len(a.People) == 0 && l.cuts != 0 {
			if theirs, same = l.fine(ctx); !same {
				return err
			}
			a.Text = err.Error()
		}
		if theirs { // each time up to 20 fewer are left, so this ends
			l.blame(asked, a)
			l.partEnd = l.Run() + 2*roundEvery
			l.roundNext = l.Run() + l.rest(start)
			return errNoAnswer
		}
		if len(a.People) != 0 {
			l.roundNext = l.Run() + time.Duration((0.2+0.8*l.Chance())*float64(againSoon))
		} else {
			l.notBefore = l.Run() + l.backOff(&l.cuts)
			l.roundNext = l.notBefore
		}
		return cmp.Or(err, errNoAnswer)
	}
	var all []ldapPerson
	for _, p := range people {
		if a, had := l.part[p.Name]; had {
			all = append(all, a)
		}
	}
	l.part, l.began, l.roundAt = nil, true, l.Run()
	l.roundNext = l.Run() + l.spread()
	ch := l.Kept.Round(people, all, l.cfg.LDAP.KeepHours)
	if len(ch.Believed) != 0 {
		l.Note("LDAP: gone from the directory for 24 hours, so believed: " + someNames(ch.Believed))
	}
	return nil
}

func someNames(names []string) string {
	if len(names) > 10 {
		return strings.Join(names[:10], ", ") + fmt.Sprintf(" and %d more", len(names)-10)
	}
	return strings.Join(names, ", ")
}

// wordRenamed is the unit's own word, no directory's: the last answer was about another name.
const wordRenamed = "renamed"

// outWords is why somebody has no keys any more, for the record.
var outWords = map[string]string{
	wordRenamed: "the user has another name now, and the directory has not been asked about it yet",
	wordOK:      "the directory has none", wordNotFound: "not found in the directory", wordSeveral: "several entries fit",
	wordField: "the entry does not show the name's field", wordEntry: "the entry cannot be used", wordGroup: "not in the group",
	stateDisabled: "the account is disabled", stateExpired: "the account has expired", stateLocked: "the account is locked",
	stateLockedNow: "the account is locked", stateUnseen: "the account's state cannot be seen", stateUnreadable: "the account's state cannot be read",
}

// show publishes the keys in force and raises or ends the alerts, where something changed.
func (l *LDAP) show() {
	var keys []PersonKeys
	hours := 0
	on := l.mark != "" && !l.broken
	if on {
		hours = l.cfg.LDAP.KeepHours
		keys = l.Kept.InForce(hours, l.away())
	}
	if !l.published || !reflect.DeepEqual(keys, l.out) {
		if err := l.Publish(keys); err != nil {
			if !l.pubSaid {
				l.pubSaid = true
				l.Note("LDAP: the SSH keys could not be handed to sshd: " + err.Error())
			}
			l.published = false
		} else {
			if !l.quiet && on && l.told {
				l.record(l.out, keys)
			}
			l.told = true
			l.out, l.published, l.pubSaid = keys, true, false
		}
	}

	if on && l.published {
		l.quiet = false
	}

	raise := func(name, text string) {
		if text != l.alerts[name] {
			l.alerts[name] = text
			l.Alert(name, text)
		}
	}
	if l.broken {
		return // the setting's own alert says it
	}
	raise(alertDown, l.downText())
	raise(alertRefused, l.refusedText())
	doubt, ending, busy, late := "", "", "", ""
	if l.isTight && l.Run()-l.tight >= tightFor {
		busy = "LDAP: the unit has had no memory for the background's questions for half an hour or more: the SSH keys are not confirmed"
	}
	if on {
		if names := l.Kept.InDoubt(); len(names) != 0 {
			doubt = fmt.Sprintf("LDAP: %d people are suddenly gone from the directory, or without keys: %s. Their SSH keys stay until \"They are really gone\" is pressed, or until every round has said so for 24 hours", len(names), someNames(names))
		}
		if n, first := l.Kept.Ending(hours); n != 0 {
			ending = fmt.Sprintf("LDAP: the SSH keys of %d people end soon, the first at %s UTC: no server has confirmed them", n, first.UTC().Format("2006-01-02 15:04"))
		}
		if l.failed >= 3 {
			busy = "LDAP: the directory could not be asked three times in a row, so logins are refused: " + l.why
		}
		if len(l.late) >= 3 {
			late = "LDAP: the directory finds people but does not check their passwords: nobody can log in with one (" + strings.Join(l.late, ", ") + ")"
		}
	}
	raise(alertDoubt, doubt)
	raise(alertEnding, ending)
	raise(alertBusy, busy)
	raise(alertLate, late)
	hangs, nobody := l.unanswered(on)
	raise(alertHangs, hangs)
	raise(alertNobody, nobody)
}

// unanswered is what there is to say when searches for people do not end: about those people, or, if
// there is no answer about anybody, about the directory. The record has one line each time.
func (l *LDAP) unanswered(on bool) (hangs, nobody string) {
	if !on {
		return "", ""
	}
	if l.away() {
		l.none, l.noneSaid = false, false // that has its own alerts
		return l.alerts[alertHangs], ""
	}
	now := l.Run()
	if l.nobody() {
		if now-l.noneSince < hangsFor {
			return l.alerts[alertHangs], ""
		}
		nobody = l.alerts[alertNobody]
		if !l.noneSaid {
			l.noneSaid = true
			nobody = "LDAP: a server answers, but for an hour every search for people has failed: the SSH keys are not confirmed. The last one: " + l.noneWhy
			l.Note(nobody)
		}
		return "", nobody
	}
	var names, fresh []string
	for _, h := range l.hangs {
		if now-h.since < hangsFor {
			continue
		}
		names = append(names, h.name)
		if !h.said {
			h.said = true
			fresh = append(fresh, h.name)
		}
	}
	slices.Sort(names)
	slices.Sort(fresh)
	if len(names) == 0 {
		return "", ""
	}
	if len(fresh) == 0 && l.alerts[alertHangs] != "" {
		return l.alerts[alertHangs], "" // not a new one because there is one fewer
	}
	if len(fresh) != 0 {
		l.Note("LDAP: no answer about " + someNames(fresh) + ": the search does not end")
	}
	return "LDAP: for an hour or more the search for these people has not ended, so their SSH keys are not confirmed: " + someNames(names), ""
}

// record notes whose keys changed.
func (l *LDAP) record(was, is []PersonKeys) {
	had := map[string][]string{}
	for _, p := range was {
		had[p.ID] = p.Keys
	}
	for _, p := range is {
		old := had[p.ID]
		delete(had, p.ID)
		if slices.Equal(old, p.Keys) {
			continue
		}
		added := 0
		for _, k := range p.Keys {
			if !slices.Contains(old, k) {
				added++
			}
		}
		l.Note(fmt.Sprintf("SSH keys from LDAP: %s %d, %d new", p.Name, len(p.Keys), added))
	}
	for _, p := range was {
		if had[p.ID] == nil {
			continue
		}
		why := outWords[l.words[p.ID]]
		switch have, over := l.Kept.Holds(p.ID); {
		case !have:
			why = "the user is gone from the unit"
			if all, _ := l.People(); slices.ContainsFunc(all, func(q LDAPPerson) bool { return q.ID == p.ID && q.Name == p.Name }) {
				why = "they were taken away on the unit" // Forget
			}
		case over:
			why = "there is no room for so many people's keys"
		case l.Kept.HasKeys(p.ID) && (l.failed != 0 || l.isTight):
			why = "the time set is over, and the unit could not ask"
		case l.Kept.HasKeys(p.ID) && l.away():
			why = "the time set is over, and no server has confirmed them"
		case l.Kept.HasKeys(p.ID):
			why = "the time set is over without an answer about this person"
		case why == "":
			why = "they were taken away on the unit"
		}
		l.Note("SSH keys from LDAP: none any more for " + p.Name + ": " + why)
	}
}
