// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	unit "con-ng/console/internal/events"
	"con-ng/console/internal/guard"
	"con-ng/console/internal/heldbody"
	mevents "con-ng/console/internal/mship/events"
	"con-ng/console/internal/mship/store"
)

// A change is made for someone who may make it when it is made: not for someone who might
// when the request began.

// change is a request that changes something, as an administrator of Root makes it.
type change struct {
	name, path string
	form       func(l *changeLab) url.Values // nil: no form
	json       string                        // instead of a form
	own        bool                          // of the user's own: it needs no right to a branch
	must       bool                          // a user who must change the password may make it
}

// changeLab is a mothership with something of everything to change, and alice, an
// administrator of Root, logged in; so is boss, elsewhere.
type changeLab struct {
	*fixture
	alice           *browser
	id, bob         string // alice's and bob's user ids
	group, spare    string // groups: one in no use, one of bob's
	branch, device  string // a branch with nothing in it; a device whose unit is linked
	tag             uint16
	constellation   string
	units           *fakeUnits
	events          *mevents.Store
	alert, ownAlert uint64
	made            map[string]string
}

func (l *changeLab) once(what string, make func() string) string {
	if l.made == nil {
		l.made = map[string]string{}
	}
	if l.made[what] == "" {
		l.made[what] = make()
	}
	return l.made[what]
}

const alicesPassword = "alice's password"

func newChangeLab(t *testing.T) *changeLab {
	t.Helper()
	f := newFixture(t)
	l := &changeLab{fixture: f}
	p := managedUnit(f, "manage")
	l.device, l.units, l.events = p.id, p.units, f.eventStore()
	f.takesRestart(p.id, true)
	f.takesUpdates(p.id)
	l.group, l.spare = f.group("free"), f.group("spare")
	l.branch = f.branch("Empty", f.root, nil, nil, nil)
	f.addUser("boss", "the boss's password", []string{f.admins}, false)
	l.bob, _ = f.addUser("bob", "bob's password", []string{l.spare}, true)
	l.id, _ = f.addUser("alice", alicesPassword, []string{f.admins}, false)
	l.tag = f.tag(l.id, "core", "#2e86c1")
	l.constellation = f.constellation(l.id, store.Constellation{Name: "Cores", Tags: []uint16{l.tag}})
	l.alert = unitEvent(t, l.events, l.device, strings.Repeat("a", 32), unit.Event{Seq: 1, Port: 1, Kind: "alert", Text: "panic"})
	l.alice = f.browser("192.0.2.77")
	u, _ := f.user(l.id)
	w := httptest.NewRecorder()
	if _, err := f.srv.startSession(w, u, false, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	l.alice.cookie = w.Result().Cookies()[0].Value
	l.alice.get("/totp") // it offers a secret
	return l
}

func with(kv ...string) func(*changeLab) url.Values {
	v := url.Values{}
	for i := 0; i < len(kv); i += 2 {
		v.Add(kv[i], kv[i+1])
	}
	return func(*changeLab) url.Values { return v }
}

func edges(l *changeLab) url.Values {
	return url.Values{"name": {"Edges"}, "color": {"#2e86c1"}, "match": {"any"}, "tag": {strconv.Itoa(int(l.tag))}}
}

// path puts the lab's ids into a path.
func (l *changeLab) path(p string) string {
	switch { // made when a change needs it
	case strings.Contains(p, "{image}"):
		p = strings.Replace(p, "{image}", l.once("image", func() string { return l.image("1.0", true) }), 1)
	case strings.Contains(p, "{stopped}"):
		p = strings.Replace(p, "{stopped}", l.once("stopped", func() string { return l.job(true) }), 1)
	case strings.Contains(p, "{job}"):
		p = strings.Replace(p, "{job}", l.once("job", func() string { return l.job(false) }), 1)
	}
	return strings.NewReplacer("{bob}", l.bob, "{group}", l.group, "{tag}", strconv.Itoa(int(l.tag)), "{branch}", l.branch,
		"{root}", l.root, "{device}", l.device, "{const}", l.constellation).Replace(p)
}

func changes() []change {
	return []change{
		{name: "create user", path: "/users", form: func(l *changeLab) url.Values {
			return url.Values{"name": {"eve"}, "password": {"eve's password"}, "again": {"eve's password"}, "groups": {l.admins}}
		}},
		{name: "rename user", path: "/users/{bob}/rename", form: with("name", "robert")},
		{name: "reset password", path: "/users/{bob}/password", form: with("password", "another password", "again", "another password")},
		{name: "set keys", path: "/users/{bob}/keys", form: with("keys", testKey(1))},
		{name: "reset TOTP", path: "/users/{bob}/totp-reset", form: with()},
		{name: "delete user", path: "/users/{bob}/delete", form: with("confirm", "yes")},
		{name: "set groups", path: "/users/{bob}/groups", form: func(l *changeLab) url.Values { return url.Values{"groups": {l.admins}} }},
		{name: "accept a unit's key", path: "/users/units/accept", form: func(l *changeLab) url.Values {
			return url.Values{"unit": {l.once("waiting", func() string { return l.usersUnit("waiting", l.root, 90, waits(hashOf("a"))) + " " + hashOf("a") })}}
		}},
		{name: "send a held unit its list", path: "/users/units/send", form: func(l *changeLab) url.Values {
			return url.Values{"unit": {l.once("held", func() string { _, shown := l.heldUnit("held", 91); return shown })}}
		}},
		{name: "create group", path: "/groups", form: with("name", "more")},
		{name: "rename group", path: "/groups/{group}/rename", form: with("name", "other")},
		{name: "delete group", path: "/groups/{group}/delete", form: with()},
		{name: "notice", path: "/notice", form: with("notice", "Keep out.")},
		{name: "create tag", path: "/tags", form: with("name", "edge", "color", "#2e86c1")},
		{name: "edit tag", path: "/tags/{tag}/edit", form: with("name", "edge", "color", "#2e86c1")},
		{name: "delete tag", path: "/tags/{tag}/delete", form: with("confirm", "yes")},
		{name: "edit branch", path: "/b/{branch}/edit", form: func(l *changeLab) url.Values {
			return url.Values{"name": {"Full"}, "color": {"#336699"}, "admins": {l.spare}}
		}},
		{name: "new branch", path: "/b/{root}/new", form: with("name", "New")},
		{name: "delete branch", path: "/b/{branch}/delete", form: with("confirm", "yes")},
		{name: "add device", path: "/devices", form: with("name", "unit-9")},
		{name: "rename device", path: "/d/{device}/rename", form: with("name", "unit-8")},
		{name: "move device", path: "/d/{device}/move", form: func(l *changeLab) url.Values { return url.Values{"branch": {l.branch}} }},
		{name: "new join code", path: "/d/{device}/newcode", form: with("confirm", "yes")},
		{name: "restart unit", path: "/d/{device}/restart", form: with("confirm", "yes")},
		{name: "announce an image", path: "/images", form: with("family", "slc", "label", "2.0", "kernel", "3000", "rootfs", "5000", "password", alicesPassword)},
		{name: "remove an image", path: "/images/{image}/remove", form: with("password", alicesPassword)},
		{name: "start an update", path: "/updates", form: func(l *changeLab) url.Values { return l.order(l.device) }},
		{name: "go on with an update", path: "/updates/{stopped}/resume", form: with("password", alicesPassword)},
		{name: "window of an update", path: "/updates/{job}/window", form: with("password", alicesPassword, "from", "2026-12-06T10:00", "until", "2026-12-06T12:00")},
		{name: "end an update", path: "/updates/{job}/end", form: with()},
		{name: "remove device", path: "/d/{device}/remove", form: with("confirm", "yes")},
		{name: "port tags", path: "/d/{device}/tags", form: func(l *changeLab) url.Values {
			return url.Values{"port": {"2"}, "tag": {strconv.Itoa(int(l.tag))}}
		}},
		{name: "new constellation", path: "/c/new", form: edges},
		{name: "edit constellation", path: "/c/{const}/edit", form: edges},
		{name: "delete constellation", path: "/c/{const}/delete", form: with("confirm", "yes")},
		{name: "port settings", path: "/d/{device}/p/1/settings", form: func(*changeLab) url.Values { return settingsForm() }},
		{name: "disconnect", path: "/d/{device}/p/1/disconnect", form: with("session", "4")},
		{name: "find speed", path: "/d/{device}/p/1/findspeed", form: with()},
		{name: "acknowledge", path: "/d/{device}/p/1/ack", form: with("seen", "1")},
		{name: "acknowledge on the unit", path: "/alerts/ack", form: func(l *changeLab) url.Values { return ackForm(l.device, 1, []uint64{l.alert}) }},
		{name: "bookmark", path: "/api/bookmarks", json: `{"device":"{device}","port":1,"on":true}`},
		{name: "own password", path: "/password", form: with("current", alicesPassword, "new", "a new password", "again", "a new password"), own: true, must: true},
		{name: "own keys", path: "/keys", form: with("password", alicesPassword, "keys", testKey(1)), own: true},
		{name: "own TOTP on", path: "/totp", own: true, form: func(l *changeLab) url.Values {
			return url.Values{"password": {alicesPassword}, "code": {l.code(l.offered())}}
		}},
	}
}

// offered is the TOTP secret alice's session offers.
func (l *changeLab) offered() []byte {
	l.srv.mu.Lock()
	defer l.srv.mu.Unlock()
	return l.srv.sessions[sessionKey(l.alice.cookie)].secret
}

// turning is a body during whose reading something happens.
type turning struct {
	do func()
	r  io.Reader
}

func (b *turning) Read(p []byte) (int, error) {
	if b.do != nil {
		b.do()
		b.do = nil
	}
	return b.r.Read(p)
}

// send makes the change as alice; do, if set, is done while the server waits for the body.
func (l *changeLab) send(c change, do func()) *httptest.ResponseRecorder {
	l.t.Helper()
	body, kind := "", "application/x-www-form-urlencoded"
	if c.json != "" {
		body, kind = l.path(c.json), "application/json"
	} else if body = c.form(l).Encode(); body == "" {
		body = "x=y"
	}
	r := httptest.NewRequest("POST", "https://"+host+l.path(c.path), &turning{do, strings.NewReader(body)})
	r.ContentLength = int64(len(body))
	r.RemoteAddr = "192.0.2.77:40000"
	r.Header.Set("Content-Type", kind)
	r.Header.Set("Origin", "https://"+host)
	r.AddCookie(&http.Cookie{Name: cookieName, Value: l.alice.cookie})
	r.Header.Set(guard.KeyHeader, l.srv.guard.Key(l.alice.cookie))
	w := httptest.NewRecorder()
	l.h.ServeHTTP(w, r)
	return w
}

// marks is what a change leaves: the database's last entry, what the units were sent, the
// open alerts, and the images and updates.
func (l *changeLab) marks() [4]int {
	files := fnv.New32a() // the images and the updates
	for _, dir := range []string{l.srv.Images.Dir(), l.srv.Updates.Dir} {
		filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			io.WriteString(files, path)
			if b, err := os.ReadFile(path); err == nil {
				files.Write(b)
			}
			return nil
		})
	}
	return [4]int{int(l.db.Seq()), len(l.units.sent()), len(l.events.OpenAlerts()), int(files.Sum32())}
}

func (l *changeLab) alter(fn func(u *store.User)) {
	l.t.Helper()
	err := l.db.Update("test", func(tx *store.Tx) error {
		u, ok := tx.User(l.id)
		if !ok {
			return errors.New("no alice")
		}
		fn(&u)
		return tx.Put(u)
	})
	if err != nil {
		l.t.Error(err)
	}
}

// ending is a way alice stops being who may make the change.
type ending struct {
	name   string
	do     func(l *changeLab)
	status []int
}

var endings = []ending{
	{"demoted", func(l *changeLab) { l.alter(func(u *store.User) { u.Groups = nil }) }, []int{403, 404, 400}},
	{"password reset", func(l *changeLab) { l.alter(func(u *store.User) { u.Hash = "another" }) }, []int{401}},
	{"logged out", func(l *changeLab) {
		b := *l.alice
		b.post("/logout", nil)
	}, []int{401}},
	{"renamed", func(l *changeLab) { l.alter(func(u *store.User) { u.Name = "alicia" }) }, []int{401}},
	{"TOTP turned on", func(l *changeLab) {
		l.alter(func(u *store.User) { u.TOTPSecret, u.TOTPEnabled = []byte("12345678901234567890"), true })
	}, []int{401}},
	{"must change the password", func(l *changeLab) { l.alter(func(u *store.User) { u.MustChange = true }) }, []int{403}},
	{"deleted", func(l *changeLab) {
		l.db.Update("test", func(tx *store.Tx) error { return tx.Delete(store.KindUser, l.id) })
	}, []int{401}},
}

func (e ending) concerns(c change) bool {
	return !(c.own && e.name == "demoted" || c.must && strings.HasPrefix(e.name, "must"))
}

// Every change here is one that is made when nothing comes between.
func TestChangesAreMade(t *testing.T) {
	for _, c := range changes() {
		t.Run(c.name, func(t *testing.T) {
			l := newChangeLab(t)
			l.path(c.path)
			if c.form != nil {
				c.form(l)
			}
			before := l.marks()
			w := l.send(c, nil)
			if w.Code >= 400 || l.marks() == before {
				t.Fatalf("%d, %v after %v:\n%s", w.Code, l.marks(), before, w.Body)
			}
		})
	}
}

func TestHeldBackForm(t *testing.T) {
	for _, c := range changes() {
		for _, e := range endings {
			if !e.concerns(c) {
				continue
			}
			t.Run(c.name+"/"+e.name, func(t *testing.T) {
				l := newChangeLab(t)
				var before [4]int
				w := l.send(c, func() { e.do(l); before = l.marks() })
				l.refused(w, before, e)
			})
		}
	}
}

// The last look is in the same step as the change: nothing gets between them.
func TestRightsAtTheLastMoment(t *testing.T) {
	for _, c := range changes() {
		for _, e := range endings {
			if !e.concerns(c) {
				continue
			}
			t.Run(c.name+"/"+e.name, func(t *testing.T) {
				l := newChangeLab(t)
				var before [4]int
				l.srv.lastMoment = func() {
					l.srv.lastMoment = nil
					e.do(l)
					before = l.marks()
				}
				w := l.send(c, nil)
				if c.name == "bookmark" && e.name == "demoted" {
					// Refused by the bookmarks package's own look, in the same Update.
					if w.Code != http.StatusBadRequest || l.marks() != before {
						t.Errorf("%d, %v after %v", w.Code, l.marks(), before)
					}
					return
				}
				l.refused(w, before, e)
			})
		}
	}
}

// Every route that changes something is among those tested here.
func TestEveryChangeIsTested(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{"/login": true, "/login/code": true, "/logout": true, "/api/ticket": true,
		"/totp/off":           true, // as /totp
		"/images/{id}/{kind}": true} // TestPutImage
	l := newChangeLab(t)
	mux := http.NewServeMux()
	var patterns []string
	for _, m := range regexp.MustCompile(`"(POST|PUT|DELETE|PATCH) ([^"]*)"`).FindAllStringSubmatch(string(src), -1) {
		patterns = append(patterns, m[2])
		mux.HandleFunc(m[1]+" "+m[2], http.NotFound)
	}
	for _, c := range changes() {
		_, p := mux.Handler(httptest.NewRequest("POST", "https://"+host+l.path(c.path), nil))
		known[strings.TrimPrefix(p, "POST ")] = true
	}
	if len(patterns) < 30 {
		t.Fatalf("only %d routes found", len(patterns))
	}
	for _, p := range patterns {
		if !known[p] {
			t.Errorf("%s is not tested", p)
		}
	}
}

// A handler that did not come through changing saves nothing.
func TestSavingNeedsAPendingChange(t *testing.T) {
	f := newFixture(t)
	r := httptest.NewRequest("POST", "https://"+host+"/users", nil)
	if err := createGroup(f.srv.saving(r), "x", "more"); err == nil || f.srv.still(r) {
		t.Fatal("a change without a look at its maker's rights")
	}
}

func (l *changeLab) refused(w *httptest.ResponseRecorder, before [4]int, e ending) {
	l.t.Helper()
	if before[0] == 0 {
		l.t.Fatal("the ending never came")
	}
	if now := l.marks(); now != before {
		l.t.Errorf("the change was made: %v after %v", now, before)
	}
	ok := false
	for _, s := range e.status {
		ok = ok || w.Code == s
	}
	if !ok || strings.Contains(w.Body.String(), "<html") || len(w.Result().Cookies()) > 0 {
		l.t.Errorf("answered %d, want one of %v and no page:\n%s", w.Code, e.status, w.Body)
	}
}

// A login waiting for its code ends with the password it was begun with, also while the
// code is on its way.
func TestHeldBackCode(t *testing.T) {
	for _, e := range []string{"password reset", "renamed", "TOTP secret changed", "logged out"} {
		t.Run(e, func(t *testing.T) {
			f := newFixture(t)
			id, secret := f.addUser("carol", "carol's password", nil, true)
			b := f.browser("192.0.2.78")
			b.login("carol", "carol's password", "")
			half := b.cookie
			body := url.Values{"code": {f.code(secret)}}.Encode()
			r := httptest.NewRequest("POST", "https://"+host+"/login/code", &turning{func() {
				if e == "logged out" {
					b.post("/logout", nil)
					return
				}
				f.db.Update("test", func(tx *store.Tx) error {
					u, _ := tx.User(id)
					switch e {
					case "password reset":
						u.Hash = "another"
					case "renamed":
						u.Name = "caroline"
					case "TOTP secret changed":
						u.TOTPSecret = []byte("12345678901234567890")
					}
					return tx.Put(u)
				})
			}, strings.NewReader(body)})
			r.ContentLength = int64(len(body))
			r.RemoteAddr = "192.0.2.78:40000"
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", "https://"+host)
			r.AddCookie(&http.Cookie{Name: cookieName, Value: half})
			r.Header.Set(guard.KeyHeader, f.srv.guard.Key(half))
			w := httptest.NewRecorder()
			f.h.ServeHTTP(w, r)
			for _, c := range w.Result().Cookies() {
				b.cookie = c.Value
				if c.MaxAge >= 0 && b.get("/").Code == http.StatusOK {
					t.Fatalf("a whole login was given (%d)", w.Code)
				}
			}
		})
	}
}

// stuck is a body that does not come until let is closed; asked counts the reads begun.
type stuck struct {
	asked *atomic.Int32
	let   chan bool
}

func (b *stuck) Read(p []byte) (int, error) {
	b.asked.Add(1)
	<-b.let
	return 0, io.ErrUnexpectedEOF
}

// flood sends n requests at once whose bodies, of size bytes as they say, are held back. It
// gives how many were answered at once, by status, the bytes counted and by how much the
// heap grew, and what lets the rest end.
func (f *fixture) flood(b *browser, n int, size int64, path func(i int) string) (got map[int]int, grown int64, after func()) {
	heap := func() int64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	before := heap()
	let, asked, answers := make(chan bool), new(atomic.Int32), make(chan int, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			r := httptest.NewRequest("POST", "https://"+host+path(i), &stuck{asked, let})
			r.ContentLength = size
			r.RemoteAddr = b.addr + ":40000"
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", "https://"+host)
			if b.cookie != "" {
				r.AddCookie(&http.Cookie{Name: cookieName, Value: b.cookie})
				r.Header.Set(guard.KeyHeader, f.srv.guard.Key(b.cookie))
			}
			w := httptest.NewRecorder()
			defer func() {
				if e := recover(); e == http.ErrAbortHandler { // given up for others (package answers)
					w.Code = http.StatusServiceUnavailable
				} else if e != nil {
					panic(e)
				}
				answers <- w.Code
			}()
			f.h.ServeHTTP(w, r)
		})
	}
	for by := time.Now().Add(30 * time.Second); len(answers)+int(asked.Load()) < n; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(by) {
			f.t.Fatalf("%d answered and %d waiting of %d", len(answers), asked.Load(), n)
		}
	}
	got = map[int]int{}
	for range len(answers) {
		got[<-answers]++
	}
	return got, heap() - before, func() { close(let); wg.Wait() }
}

func TestHeldBackFormsAreBounded(t *testing.T) {
	t.Run("no right", func(t *testing.T) {
		l := newChangeLab(t)
		b := l.person("vera")
		l.srv.bodies = heldbody.Pool{Total: bodiesAll, Share: bodiesOne} // nothing taken in so far
		// As many as one source may have at once (peopleOne): none is refused for want of room.
		paths := []string{"/users", "/b/{branch}/edit", "/d/{device}/tags", "/c/new", "/c/{const}/edit", "/d/{device}/p/1/settings", "/notice"}
		got, _, after := l.flood(b, 200, 64<<10, func(i int) string { return l.path(paths[i%len(paths)]) })
		defer after()
		if _, most := l.srv.bodies.Held(); got[403]+got[404] != 200 || most != 0 {
			t.Errorf("%v answered while held back, %d bytes taken in", got, most)
		}
	})
	for _, c := range []struct {
		name, path string
		size       int64
	}{{"small", "/notice", 16 << 10}, {"lists", "/users", 64 << 10}, {"longer than it may be", "/users", 1 << 30}, {"no length", "/users", -1}} {
		t.Run(c.name, func(t *testing.T) {
			l := newChangeLab(t)
			got, grown, after := l.flood(l.alice, 1000, c.size, func(int) string { return c.path })
			now, most := l.srv.bodies.Held()
			t.Logf("%v answered, %d bytes counted, the heap (the test's part included) grew by %d", got, now, grown)
			if got[503] < 900 || now == 0 || most > bodiesOne || grown > 16<<20 {
				t.Errorf("%v answered, %d bytes held (at most %d), the heap grew by %d", got, now, most, grown)
			}
			// Someone else is served meanwhile.
			boss := l.browser("192.0.2.79")
			boss.login("boss", "the boss's password", "")
			if w := boss.post("/groups", url.Values{"name": {"more"}}); w.Code != http.StatusSeeOther {
				t.Errorf("another administrator: %d", w.Code)
			}
			after()
			if now, _ := l.srv.bodies.Held(); now != 0 {
				t.Errorf("%d bytes still counted afterwards", now)
			}
		})
	}
	t.Run("logins", func(t *testing.T) {
		l := newChangeLab(t)
		got, _, after := l.flood(l.browser("192.0.2.80"), 300, 4<<10, func(int) string { return "/login" })
		defer after()
		if _, most := l.srv.forms.Held(); got[503] < 280 || most > formsOne {
			t.Errorf("%v answered, %d bytes held", got, most)
		}
		wantRedirect(t, l.browser("192.0.2.81").login("boss", "the boss's password", ""), "/")
	})
}

// heldForm is a login form that is held back until its reading is timed out, and the writer
// of its answer, which takes the time limit as a connection does.
type heldForm struct {
	*httptest.ResponseRecorder
	asked, late chan bool
	once, end   sync.Once
}

func (h *heldForm) Read([]byte) (int, error) {
	h.once.Do(func() { close(h.asked) })
	<-h.late
	return 0, os.ErrDeadlineExceeded
}

func (h *heldForm) SetReadDeadline(t time.Time) error {
	if !t.IsZero() && t.Before(time.Now()) {
		h.end.Do(func() { close(h.late) })
	}
	return nil
}

// Forms held back, from however many addresses, do not keep a login out: the oldest makes
// room for the new one, which is there at once.
func TestHeldFormsMakeRoomForALogin(t *testing.T) {
	l := newChangeLab(t)
	srv, h_ := l.srv, l.h
	var forms []*heldForm
	var wg sync.WaitGroup
	hold := func(from string) {
		h := &heldForm{ResponseRecorder: httptest.NewRecorder(), asked: make(chan bool), late: make(chan bool)}
		forms = append(forms, h)
		r := httptest.NewRequest("POST", "https://mothership.test/login", h)
		r.ContentLength = 4096
		r.RemoteAddr = from
		r.Header.Set("Origin", "https://mothership.test")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		wg.Go(func() { h_.ServeHTTP(h, r) })
		<-h.asked
	}
	ended := func() (n int) {
		for _, h := range forms {
			select {
			case <-h.late:
				n++
			default:
			}
		}
		return n
	}
	defer func() {
		for _, h := range forms {
			h.SetReadDeadline(time.Now().Add(-time.Second))
		}
		wg.Wait()
		for i, h := range forms[:4] {
			if h.Code != http.StatusServiceUnavailable {
				t.Errorf("held form %d was answered %d", i, h.Code)
			}
		}
		if now, _ := srv.forms.Held(); now != 0 {
			t.Errorf("still counted: %d bytes", now)
		}
	}()
	// One IPv6 /64 is one source: it keeps to its share, and its oldest go.
	held := func() int64 { now, _ := srv.forms.Held(); return now }
	one := formsOne / (4096 + heldbody.Cost)
	for i := range one + 4 {
		hold(fmt.Sprintf("[2001:db8:0:1::%x]:4000", i+1))
	}
	if n, now := ended(), held(); n != 4 || now != formsOne {
		t.Fatalf("%d ended, %d bytes held for one /64", n, now)
	}
	// Others fill the rest, and more.
	for i := range formsAll/(4096+heldbody.Cost) + 10 {
		hold(fmt.Sprintf("198.51.%d.%d:4000", i/200, i%200+1))
	}
	if now := held(); now != formsAll {
		t.Fatalf("%d bytes held", now)
	}
	if n := l.browser("192.0.2.81").login("boss", "the boss's password", "").Code; n != http.StatusOK {
		t.Errorf("a login meanwhile: %d", n)
	}
	if _, most := srv.forms.Held(); most > formsAll {
		t.Errorf("%d bytes held at the most", most)
	}
}

// A form that does not come is given up, and one over its limit cannot be read.
func TestFormsTooSlowAndTooLong(t *testing.T) {
	l := newChangeLab(t)
	defer func(d time.Duration) { bodyWait = d }(bodyWait)
	bodyWait = 200 * time.Millisecond
	ts := l.served()
	let := make(chan bool)
	defer close(let)
	req, _ := http.NewRequest("POST", ts.URL+"/groups", &stuck{new(atomic.Int32), let})
	req.ContentLength = 100
	req.Header.Set("Origin", ts.URL)
	req.Header.Set("Expect", "100-continue")
	req.AddCookie(&http.Cookie{Name: cookieName, Value: l.alice.cookie})
	req.Header.Set(guard.KeyHeader, l.srv.guard.Key(l.alice.cookie))
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestTimeout {
		t.Errorf("a form that does not come: %d", resp.StatusCode)
	}
	long := url.Values{"name": {strings.Repeat("x", smallBody)}}
	if w := l.alice.post("/groups", long); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "The form cannot be read.") {
		t.Errorf("a form over its limit: %d", w.Code)
	}
}
