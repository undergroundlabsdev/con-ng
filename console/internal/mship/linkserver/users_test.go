// SPDX-License-Identifier: GPL-2.0-only

package linkserver

import (
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/ownevents"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/userdb"
	"con-ng/console/internal/pushed"
)

// pupil is a unit's side of the users: it opens what comes with its seed, by the unit's own rules,
// and says what it has.
type pupil struct {
	e          *env
	id         string
	cert       *tls.Certificate
	u          *unit
	seed, key  []byte
	users, max int // what it takes

	wmu   sync.Mutex // a message on the link
	mu    sync.Mutex
	inUse *pushed.Header
	list  *pushed.List
	block []byte   // the last one that came
	came  int      // blocks
	quiet bool     // it says nothing after a list
	keeps bool     // con-uplink was taken over: it says ok, keeps the list back and reports the one before
	say   []string // answers to give in place of its own ("": its own)
}

// usersSetup is a server with the users on, a group ops that may use Root, and quick waits.
func usersSetup(t *testing.T) *env {
	t.Helper()
	w, m := usersWait, usersTouch
	usersWait, usersTouch = 50*time.Millisecond, 700*time.Millisecond
	e := setup(t, true, 0)
	t.Cleanup(func() { e.stop(); usersWait, usersTouch = w, m }) // before setup's own, which then finds it stopped
	e.restart(func(s *Server) {
		s.Users = true
		s.DBRetry, s.DBRetryMax = 100*time.Millisecond, time.Second
	})
	e.edit(func(tx *store.Tx) error {
		b, _ := tx.Branch(tx.Meta().RootID)
		b.Operators = []string{"ops"}
		return tx.Put(b)
	})
	return e
}

func (e *env) edit(f func(tx *store.Tx) error) {
	e.t.Helper()
	if err := e.db.Update("test", f); err != nil {
		e.t.Fatal(err)
	}
}

// person adds somebody, or changes the password's hash.
func (e *env) person(n int, name string, hash rune) {
	e.t.Helper()
	e.edit(func(tx *store.Tx) error {
		return tx.Put(store.User{ID: fmt.Sprintf("%032x", n), Number: uint16(n), Name: name, Groups: []string{"ops"},
			Hash: "$6$rounds=2500$abcdefghijklmnop$" + strings.Repeat(string(hash), 86), LongPassword: true})
	})
}

func (e *env) without(n int) {
	e.t.Helper()
	e.edit(func(tx *store.Tx) error { return tx.Delete(store.KindUser, fmt.Sprintf("%032x", n)) })
}

func (e *env) accept(id string, key []byte) {
	e.t.Helper()
	h := pushed.KeyHash(key)
	e.edit(func(tx *store.Tx) error {
		d, _ := tx.Device(id)
		d.UsersKey = hex.EncodeToString(h[:])
		return tx.Put(d)
	})
}

// pupil enrols a unit and links it; it has said nothing yet.
func (e *env) pupil(name string) *pupil {
	e.t.Helper()
	seed, key, err := pushed.NewPair()
	if err != nil {
		e.t.Fatal(err)
	}
	p := &pupil{e: e, seed: seed, key: key, users: 1000, max: pushed.MostList}
	p.cert = e.enrol(name)
	p.id = e.deviceID(name)
	p.link()
	return p
}

// link links the unit, again after a restart of the server; it says nothing of the users yet.
func (p *pupil) link() {
	e := p.e
	e.t.Helper()
	u := e.connect(p.cert)
	p.wmu.Lock()
	p.u = u
	p.wmu.Unlock()
	if !link.Can(p.u.head.Can, "users") {
		e.t.Fatalf("mothership says %q", p.u.head.Can)
	}
	go func() {
		for {
			c, h, err := link.Accept(u.sess)
			if err != nil {
				return
			}
			if h.Kind == link.DBKindUsers {
				go p.take(c)
			} else {
				go takeDB(c, nil, nil, func(link.SignedDB) string { return "" })
			}
		}
	}()
	p.u.msgs()
	h := hello("SLC16", "b1")
	h.Hello.Can = []string{"control", "db", "users"}
	p.u.send(h)
	eventually(e.t, "online", func() bool { return e.reg.Live(p.id).Online })
}

func (p *pupil) take(c net.Conn) {
	defer c.Close()
	if link.Answer(c, "") != nil {
		return
	}
	var line struct {
		Users []byte `json:"users"`
	}
	if err := json.NewDecoder(c).Decode(&line); err != nil {
		link.Answer(c, "unreadable")
		return
	}
	p.mu.Lock()
	p.came++
	p.block = line.Users
	why := ""
	if len(p.say) > 0 {
		why, p.say = p.say[0], p.say[1:]
	}
	if why == "" && !p.keeps {
		if err := p.offered(line.Users); err != nil {
			why = err.Error()
		}
	}
	quiet := p.quiet
	p.mu.Unlock()
	link.Answer(c, why)
	if !quiet && (why == "" || strings.HasPrefix(why, "older")) {
		p.report()
	}
}

// offered takes a block as a unit does; the lock is held.
func (p *pupil) offered(block []byte) error {
	b, err := pushed.Open(p.e.ca.Cert(), p.seed, block, p.inUse)
	if err != nil {
		return err
	}
	l, left, err := pushed.Read(b, pushed.Limits{Users: p.users, Bytes: p.max})
	if err != nil {
		return err
	}
	if len(left) != 0 {
		p.e.t.Errorf("left out of what mothership made: %v", left)
	}
	h, _ := pushed.ReadHeader(block)
	p.inUse, p.list = &h, l
	return nil
}

func (p *pupil) says() link.UsersKey {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := link.UsersKey{On: true, Key: p.key, Users: p.users, Bytes: p.max}
	if p.inUse != nil {
		k.Have = &link.UsersHave{Generation: p.inUse.Generation, Epoch: p.inUse.Epoch, Run: p.inUse.RunID(), Position: p.inUse.Position, Hash: p.list.Hash}
	}
	return k
}

func (p *pupil) report() { p.tell(p.says()) }

func (p *pupil) tell(k link.UsersKey) {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	link.WriteMsg(p.u.ctl, k.Msg())
}

// names is who is in the list that the unit uses, "none" without one.
func (p *pupil) names() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.list == nil {
		return "none"
	}
	var s []string
	for _, u := range p.list.Users {
		s = append(s, u.Name)
	}
	return strings.Join(s, " ")
}

func (p *pupil) count() int { p.mu.Lock(); defer p.mu.Unlock(); return p.came }

func (p *pupil) wants(names string) {
	p.e.t.Helper()
	eventually(p.e.t, "the list "+names, func() bool { return p.names() == names })
}

func (p *pupil) state(want registry.UsersState) registry.Users {
	p.e.t.Helper()
	var u registry.Users
	eventually(p.e.t, "the state "+string(want), func() bool {
		if l := p.e.reg.Live(p.id); l.Users != nil {
			u = *l.Users
		}
		return u.State == want
	})
	return u
}

// still checks that no list comes for a while.
func (p *pupil) still(what string) {
	p.e.t.Helper()
	n := p.count()
	time.Sleep(8 * usersWait)
	if p.count() != n {
		p.e.t.Fatalf("%s: a list was sent", what)
	}
}

// started is a unit with a key that is accepted and the list "ann bob".
func started(t *testing.T) (*env, *pupil) {
	e := usersSetup(t)
	e.person(1, "ann", 'a')
	e.person(2, "bob", 'b')
	p := e.pupil("unit-1")
	e.accept(p.id, p.key)
	p.report()
	p.wants("ann bob")
	p.state(registry.UsersCurrent)
	return e, p
}

// Nothing is made for a key that no person accepted, whatever the unit says.
func TestNoListForAKeyNotAccepted(t *testing.T) {
	e := usersSetup(t)
	e.person(1, "ann", 'a')
	p := e.pupil("unit-1")
	made := 0
	e.srv.users.making = func() { made++ }
	p.report()
	u := p.state(registry.UsersWaiting)
	if h := pushed.KeyHash(p.key); u.Key != hex.EncodeToString(h[:]) {
		t.Errorf("the pages show the key %q", u.Key)
	}
	e.person(2, "bob", 'b')
	p.still("a first key")

	// accepted: at once, with nothing said again
	e.accept(p.id, p.key)
	p.wants("ann bob")

	// another key of the same unit waits, until the first comes again
	was := made
	first, seed := p.key, p.seed
	s2, k2, _ := pushed.NewPair()
	p.mu.Lock()
	p.key, p.seed, p.inUse, p.list = k2, s2, nil, nil
	p.mu.Unlock()
	p.report()
	p.state(registry.UsersWaiting)
	e.person(3, "cid", 'c')
	p.still("another key")
	if made != was {
		t.Errorf("%d lists were made for a key that is not accepted", made-was)
	}
	p.mu.Lock()
	p.key, p.seed = first, seed
	p.mu.Unlock()
	p.report()
	p.wants("ann bob cid")

	time.Sleep(4 * usersWait) // its report of that list has come
	p.tell(link.UsersKey{})
	p.state(registry.UsersOff)
	e.person(4, "dan", 'd')
	p.still("switched off")
}

// The key offered, or the one accepted, changes while the list is being made: it is not sent.
func TestKeyChangedWhileTheListIsMade(t *testing.T) {
	for _, what := range []string{"offered", "accepted"} {
		t.Run(what, func(t *testing.T) {
			e, p := started(t)
			_, other, _ := pushed.NewPair()
			var once sync.Once
			e.srv.users.making = func() {
				once.Do(func() {
					if what == "accepted" {
						e.accept(p.id, other)
						return
					}
					l, _ := e.srv.linkOf(p.id)
					k := p.says()
					k.Key = other
					e.srv.takeUsersKey(l, k.Msg())
				})
			}
			e.person(3, "cid", 'c')
			p.state(registry.UsersWaiting)
			p.still(what)
			if p.names() != "ann bob" {
				t.Errorf("the unit has %s", p.names())
			}
		})
	}
}

func TestListsFollowTheChanges(t *testing.T) {
	e, p := started(t)
	time.Sleep(4 * usersWait) // the changes of the start are looked at
	from := time.Now()
	e.person(3, "cid", 'c')
	p.wants("ann bob cid")
	if d := time.Since(from); d < usersWait {
		t.Errorf("a list after %v: more may follow for %v", d, usersWait)
	}
	e.without(1)
	p.wants("bob cid")
	// what is not in the list sends none
	p.state(registry.UsersCurrent)
	e.edit(func(tx *store.Tx) error {
		u, _ := tx.UserByName("bob")
		u.Bookmarks = []store.Bookmark{{Device: p.id, Port: 1}}
		return tx.Put(u)
	})
	e.change()
	p.still("a bookmark, and mothership's address")
	// changes together are one list
	var n int
	n, from = p.count(), time.Now()
	for i := 10; i < 20; i++ {
		e.person(i, fmt.Sprintf("p%d", i), 'p')
	}
	quick := time.Since(from) < usersWait
	p.wants("bob cid p10 p11 p12 p13 p14 p15 p16 p17 p18 p19")
	if got := p.count() - n; quick && got != 1 {
		t.Errorf("%d lists for ten changes", got)
	}
	if l := e.reg.Live(p.id).Users; l.Count != 12 || l.LeftOut != 0 {
		t.Errorf("%+v", l)
	}
	// the units' database was not raised for them (once, by change)
	e.db.View(func(v *store.View) {
		if n := v.Meta().UnitDBVersion; n != 2 {
			t.Errorf("version %d of the units' database", n)
		}
	})
}

// The report of the list before comes late or not at all: the order does not hang on it.
func TestTwoChangesWithTheReportDelayed(t *testing.T) {
	e, p := started(t)
	old := p.says()
	p.mu.Lock()
	p.quiet = true
	p.mu.Unlock()
	e.person(3, "cid", 'c')
	p.wants("ann bob cid")
	e.person(4, "dan", 'd')
	p.wants("ann bob cid dan")
	p.state(registry.UsersCurrent)
	p.tell(old) // it names the list of long ago: the present one is newer, and no harm
	time.Sleep(4 * usersWait)
	p.report()
	p.state(registry.UsersCurrent)
	if p.names() != "ann bob cid dan" {
		t.Error(p.names())
	}
}

func TestRefusedOlderIsDecidedAnew(t *testing.T) {
	e, p := started(t)
	p.mu.Lock()
	p.say = []string{pushed.ErrOlder.Error()}
	p.mu.Unlock()
	e.person(3, "cid", 'c')
	p.wants("ann bob cid")

	// busy, and a unit that could not store it: the waits of the other documents
	p.mu.Lock()
	p.say = []string{link.Busy, "not stored"}
	p.mu.Unlock()
	e.person(4, "dan", 'd')
	p.wants("ann bob cid dan")

	// refused for what it is: only the next change
	p.mu.Lock()
	p.say = []string{pushed.ErrSignature.Error()}
	p.mu.Unlock()
	e.person(5, "eve", 'e')
	if u := p.state(registry.UsersRefused); u.Why != "refused: bad signature" {
		t.Errorf("%+v", u)
	}
	p.still("refused for what it is")
	e.without(5)
	e.person(6, "fay", 'f')
	p.wants("ann bob cid dan fay")
}

// N1: a false report holds the unit and gets nothing signed; what was kept aside after a Send is
// older than the next honest list.
func TestFalseReport(t *testing.T) {
	e, p := started(t)
	made := 0
	e.srv.users.making = func() { made++ }
	honest := p.says()
	for _, f := range []func(h *link.UsersHave){
		func(h *link.UsersHave) { h.Epoch = 100 },
		func(h *link.UsersHave) { h.Position = 1 << 40 },
	} {
		k, h := honest, *honest.Have
		h.Hash = strings.Repeat("0", 96)
		f(&h)
		k.Have = &h
		p.tell(k)
		eventually(t, "held for this report", func() bool {
			u := e.reg.Live(p.id).Users
			return u.State == registry.UsersHeld && *u.Have == h
		})
	}
	e.person(3, "eve", 'e')
	p.still("held")
	if made != 0 {
		t.Fatalf("%d lists were made for a held unit", made)
	}

	// Send, on the report with the epoch 100
	p.mu.Lock()
	p.quiet = true
	p.mu.Unlock()
	k, h := honest, *honest.Have
	h.Epoch, h.Hash = 100, strings.Repeat("0", 96)
	k.Have = &h
	p.tell(k)
	eventually(t, "the report", func() bool { return e.reg.Live(p.id).Users.Have.Epoch == 100 })
	e.edit(func(tx *store.Tx) error { return userdb.SendAnyway(tx, p.id, h) })
	p.wants("ann bob eve")
	p.mu.Lock()
	kept := p.block
	p.list = &pushed.List{Hash: honest.Have.Hash} // con-uplink kept it: the service never saw it
	h0, _ := hex.DecodeString(honest.Have.Run)
	p.inUse = &pushed.Header{Generation: 1, Position: honest.Have.Position}
	copy(p.inUse.Run[:], h0)
	p.mu.Unlock()
	// mothership starts anew in between: what was decided stays
	e.restart(func(s *Server) { s.Users = true })
	e.without(3)
	e.person(4, "dan", 'd')
	p.link()
	p.report()
	p.wants("ann bob dan")
	p.mu.Lock()
	err := p.offered(kept)
	p.mu.Unlock()
	if err != pushed.ErrOlder {
		t.Errorf("the list kept aside: %v", err)
	}
}

// What the order does not prevent (the design's section 4 says so, and it is not mended): a
// con-uplink that is taken over keeps a list that the unit never got, the content comes back to that
// of the unit's list, and the one kept is still newer.
func TestAListKeptBackIsStillTaken(t *testing.T) {
	e, p := started(t)
	p.mu.Lock()
	p.keeps, p.block = true, nil
	p.mu.Unlock()
	e.person(3, "eve", 'e')
	eventually(t, "a list to keep", func() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.block != nil })
	e.without(3)
	p.mu.Lock()
	kept := p.block
	p.mu.Unlock()
	time.Sleep(4 * usersWait)
	p.report()
	p.state(registry.UsersCurrent)
	p.mu.Lock()
	err := p.offered(kept)
	p.mu.Unlock()
	if err != nil || p.names() != "ann bob eve" {
		t.Errorf("%v, %s: the design has to say it otherwise", err, p.names())
	}
}

// One unit reports what it likes: the others are served.
func TestOneHeldUnitHoldsNoOther(t *testing.T) {
	e, p := started(t)
	q := e.pupil("unit-2")
	e.accept(q.id, q.key)
	q.report()
	q.wants("ann bob")
	k := p.says()
	k.Have = &link.UsersHave{Generation: 1, Epoch: 1<<64 - 1, Position: 1<<64 - 1, Run: strings.Repeat("0", 32), Hash: strings.Repeat("0", 96)}
	p.tell(k)
	p.state(registry.UsersHeld)
	e.person(3, "cid", 'c')
	q.wants("ann bob cid")
	if p.names() != "ann bob" {
		t.Error("the held unit got a list")
	}
}

// Only the limits changed: the position is raised by one change first, seldom for one unit.
func TestLimitsChanged(t *testing.T) {
	e, p := started(t)
	seq := e.db.Seq()
	limits := func(n int) {
		p.mu.Lock()
		p.users = n
		p.mu.Unlock()
		p.report()
	}
	limits(1)
	p.wants("ann")
	if n := e.db.Seq() - seq; n != 1 {
		t.Errorf("%d changes", n)
	}
	from := time.Now()
	for i := range 4 {
		limits(2 - i%2)
		p.wants([]string{"ann bob", "ann"}[i%2])
	}
	if d := time.Since(from); d < 3*usersTouch {
		t.Errorf("four lists for other limits in %v", d)
	}
	limits(1000)
	p.wants("ann bob")
}

func TestShortenedWithAnAlert(t *testing.T) {
	e := usersSetup(t)
	sink := &ownSink{}
	e.restart(func(s *Server) { s.Users, s.Own = true, &ownevents.Monitor{Sink: sink} })
	for i := 1; i <= 5; i++ {
		e.person(i, fmt.Sprintf("p%d", i), 'p')
	}
	p := e.pupil("unit-1")
	p.users = 3
	e.accept(p.id, p.key)
	p.report()
	p.wants("p1 p2 p3")
	alerts := func() (a []string) {
		for _, r := range sink.list() {
			if r.cause == "users" && r.alert && r.device == p.id {
				a = append(a, r.text)
			}
		}
		return a
	}
	want := "2 of 5 people with a right on this unit cannot log in there directly: it takes no more"
	if a := alerts(); !slices.Equal(a, []string{want}) {
		t.Errorf("%q", a)
	}
	if u := p.state(registry.UsersCurrent); u.Count != 3 || u.LeftOut != 2 {
		t.Errorf("%+v", u)
	}
	e.without(1)
	e.without(2)
	p.wants("p3 p4 p5")
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if sink.open[p.id+"|users"] != 0 {
		t.Error("the alert is open though all fit")
	}
}

// What cannot be read, or has another form, gets nothing, and says so once; the link stays.
func TestUsersKeyOfAnotherForm(t *testing.T) {
	e, p := started(t)
	b, _ := json.Marshal(p.says().Msg())
	for _, line := range []string{strings.Replace(string(b), `"form":1`, `"form":2`, 1), strings.Replace(string(b), `"form":1,`, "", 1),
		strings.Replace(string(b), `"key":"`, `"key":"AAAA`, 1), strings.Replace(string(b), `"bytes":`, `"bytes":1,"x":`, 1)} {
		p.report()
		p.state(registry.UsersCurrent)
		p.wmu.Lock()
		_, err := p.u.ctl.Write([]byte(line + "\n"))
		p.wmu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if u := p.state(registry.UsersUnread); u.Why == "" {
			t.Errorf("%+v", u)
		}
	}
	e.person(3, "cid", 'c')
	p.still("a form that is not known")
	if !e.logged("no list of users is made: a form of the list that this version does not know (2)") {
		t.Error("the log does not say it")
	}
}

// A unit that did not say the word, and a mothership with the users off: as before.
func TestUsersOnlyBetweenTwoThatKnowThem(t *testing.T) {
	e := usersSetup(t)
	e.person(1, "ann", 'a')
	_, key, _ := pushed.NewPair()
	on := link.UsersKey{On: true, Key: key, Users: 9, Bytes: 9999}.Msg()
	for _, off := range []bool{false, true} {
		name, can := "unit-1", []string{"control", "db"}
		if off {
			name, can = "unit-2", append(can, "users")
			e.restart(func(s *Server) { s.Users = false })
		}
		cert := e.enrol(name)
		id := e.deviceID(name)
		e.accept(id, key)
		u := e.connect(cert)
		if off != (u.head.Can == "systems usb") {
			t.Errorf("mothership says %q", u.head.Can)
		}
		kinds := make(chan string, 9)
		go func() {
			for {
				c, h, err := link.Accept(u.sess)
				if err != nil {
					return
				}
				kinds <- h.Kind
				takeDB(c, nil, nil, func(link.SignedDB) string { return "" })
			}
		}()
		h := hello("SLC16", "b1")
		h.Hello.Can = can
		u.send(h)
		u.send(on)
		u.send(link.Msg{Op: "health", Health: &link.Health{Uptime: 4711}})
		eventually(t, "the health after it", func() bool { return e.reg.Live(id).Health != nil })
		time.Sleep(8 * usersWait)
		if l := e.reg.Live(id); l.Users != nil || len(kinds) != 2 {
			t.Errorf("off %v: %+v, %d documents", off, l.Users, len(kinds))
		}
	}
}

// Offline while things changed: compared at the next link.
func TestUsersAfterANewLink(t *testing.T) {
	e, p := started(t)
	n := p.count()
	e.restart(func(s *Server) { s.Users = true })
	p.link()
	p.report()
	p.state(registry.UsersCurrent)
	if p.count() != n {
		t.Error("sent though the unit has it")
	}
	e.restart(func(s *Server) { s.Users = true })
	e.person(3, "cid", 'c')
	p.link()
	p.report()
	p.wants("ann bob cid")
}

// The database cannot be written (a full disk): the units link as ever, but without this opening's
// run a restore could not be told, so no list is made.
func TestNoListWithoutARun(t *testing.T) {
	e, p := started(t)
	e.person(3, "cid", 'c')
	p.wants("ann bob cid")
	e.stop()
	e.without(3)
	e.db.Close()
	db, err := store.Open(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	db.Close() // its log takes nothing more; what was read stays
	e.db, e.reg = db, registry.New(db, e.ca)
	e.srv.DB, e.srv.Reg = db, e.reg
	made := 0
	e.restart(func(s *Server) { s.Users = true; s.users.making = func() { made++ } })
	p.link()
	p.report()
	if u := p.state(registry.UsersSending); !strings.Contains(u.Why, "cannot be written") {
		t.Errorf("%+v", u)
	}
	p.still("no run")
	if made != 0 || !e.reg.Live(p.id).Online {
		t.Errorf("%d lists made, online %v", made, e.reg.Live(p.id).Online)
	}
}

// The database is read once for each change, however many units there are.
func TestUsersReadOnceForAChange(t *testing.T) {
	e, p := started(t)
	units := []*pupil{p}
	for i := 2; i <= 4; i++ {
		q := e.pupil(fmt.Sprintf("unit-%d", i))
		e.accept(q.id, q.key)
		q.report()
		q.wants("ann bob")
		units = append(units, q)
	}
	time.Sleep(4 * usersWait)
	look := func() int { e.srv.users.mu.Lock(); defer e.srv.users.mu.Unlock(); return e.srv.users.n }
	n := look()
	e.person(3, "cid", 'c')
	for _, q := range units {
		q.wants("ann bob cid")
	}
	if got := look() - n; got != 1 {
		t.Errorf("%d looks for one change", got)
	}
}

// 1000 units and 200 users: how long the database is held, and the time of all lists. By hand:
// USERS_TIME=1.
func TestUsersTime(t *testing.T) {
	if os.Getenv("USERS_TIME") == "" {
		t.Skip("USERS_TIME=1")
	}
	e := setup(t, true, 0)
	_, key, _ := pushed.NewPair()
	e.edit(func(tx *store.Tx) error {
		b, _ := tx.Branch(tx.Meta().RootID)
		b.Operators = []string{"ops"}
		tx.Put(b)
		for i := range 100 {
			tx.Put(store.Branch{ID: fmt.Sprintf("b%d", i), Name: fmt.Sprintf("b%d", i), Parent: b.ID})
		}
		for i := range 1000 {
			tx.Put(store.Device{ID: fmt.Sprintf("d%d", i), Name: fmt.Sprintf("d%d", i), Branch: fmt.Sprintf("b%d", i%100)})
		}
		return nil
	})
	for i := 1; i <= 200; i++ {
		e.person(i, fmt.Sprintf("p%d", i), 'p')
	}
	at := time.Now()
	k := e.srv.usersLook()
	t.Logf("the look, database held: %v", time.Since(at))
	at = time.Now()
	lists := make([]pushed.List, 1000)
	for i := range lists {
		lists[i], _ = k.List(fmt.Sprintf("d%d", i), pushed.Limits{Users: 1000, Bytes: pushed.MostList})
		lists[i].ContentHash()
	}
	t.Logf("1000 lists made and hashed: %v", time.Since(at))
	at = time.Now()
	size := 0
	for _, l := range lists {
		b, _ := l.Encode()
		block, err := pushed.Seal(e.ca, key, pushed.Header{}, b)
		if err != nil {
			t.Fatal(err)
		}
		size = len(link.EncodeUsers(block))
	}
	t.Logf("1000 lists sealed: %v, %d bytes each on the wire", time.Since(at), size)
}
