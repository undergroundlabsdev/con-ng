// SPDX-License-Identifier: GPL-2.0-only

package uplink

import (
	"bufio"
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/masterkey/masterkeytest"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/msock"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/pushed"
	"con-ng/console/internal/pushkeep"
)

// The users that mothership gives, the whole way: the real link server and database, the link (Go's, or
// the Opengear's by CON_UPLINK_RIG), and the console service's socket and keeper, with this program as
// the helper. Between the link and the service a relay may do what con-uplink's account could, had it
// been taken over.

// givesUsers: the link servers of env.listen say the word "users".
var givesUsers bool

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && strings.HasPrefix(os.Args[1], "pushed-") {
		err := pushed.HelpOpen(os.Stdin, os.Stdout)
		if os.Args[1] == "pushed-new" {
			err = pushed.HelpNew(os.Stdout)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type through struct {
	t     *testing.T
	e     *env
	a     *server
	id    string // the device's
	dir   string
	real  string // the service's own socket
	relay string // con-uplink's way to it
	keep  *pushkeep.Keeper
	run   *runner
	views string // the group with viewers' rights on Root

	mu    sync.Mutex
	state func(*msock.Reply)           // changes what the service says of the users
	list  func(line []byte) (r []byte) // answers a list itself, unless nil
	lines [][]byte                     // the lists that came
}

func (x *through) set(state func(*msock.Reply), list func([]byte) []byte) {
	x.mu.Lock()
	x.state, x.list = state, list
	x.mu.Unlock()
}

func startThrough(t *testing.T) *through {
	t.Helper()
	masterkeytest.New(t, 0, "clear")
	givesUsers = true
	t.Cleanup(func() { givesUsers = false })
	x := &through{t: t, dir: t.TempDir()}
	x.e, x.a = setup(t)
	x.e.join(x.dir, "unit-1", x.a)
	x.id = x.e.deviceID("unit-1")
	admins := store.Group{ID: store.NewID(), Name: "admins"}
	views := store.Group{ID: store.NewID(), Name: "views"}
	x.views = views.ID
	x.change(func(tx *store.Tx) error {
		b, _ := tx.Branch(tx.Meta().RootID)
		b.Admins, b.Viewers = []string{admins.ID}, []string{views.ID}
		tx.Put(admins)
		tx.Put(views)
		return tx.Put(b)
	})
	x.person("alice", 1, admins.ID)
	x.person("bob", 2, views.ID)

	users, err := auth.OpenStore(filepath.Join(x.dir, "users.json"))
	if err == nil {
		err = users.SetPassword("root1", "a password of mine", auth.RoleAdmin)
	}
	if err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	x.keep = &pushkeep.Keeper{Dir: x.dir, Run: filepath.Join(t.TempDir(), "pushed", "users.json"), Users: users, Helper: self, Every: 10 * time.Millisecond}
	x.keep.Logf = t.Logf
	x.keep.Start()
	t.Cleanup(func() {
		if t.Failed() {
			l := x.e.reg.Live(x.id)
			t.Logf("mothership: %+v", l.Users)
			x.run.logMu.Lock()
			t.Logf("uplink: %s", strings.Join(x.run.logs, "\n"))
			x.run.logMu.Unlock()
		}
	})
	short, err := os.MkdirTemp("", "msock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(short) })
	x.real, x.relay = filepath.Join(short, "real"), filepath.Join(short, "relay")
	policy := filepath.Join(x.dir, mpolicy.File)
	srv := &msock.Server{Hubs: portset.New([]*hub.Hub{}), Policy: policy, PushedUsers: x.keep, RefusalEvery: -1}
	l, err := msock.Listen(x.real)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { srv.Serve(l); close(done) }()
	t.Cleanup(func() { l.Close(); <-done })
	rl, err := net.Listen("unix", x.relay)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rl.Close() })
	go func() {
		for {
			c, err := rl.Accept()
			if err != nil {
				return
			}
			go x.pass(c)
		}
	}()
	x.link()
	return x
}

func (x *through) link() {
	x.run = startSet(x.t, x.dir, newClock(0), x.relay, func(c *config) { c.askPolicy = true })
}

// pass is the relay for one request.
func (x *through) pass(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := br.ReadBytes('\n')
	if err != nil {
		return
	}
	var q msock.Request
	json.Unmarshal(req, &q)
	x.mu.Lock()
	state, list := x.state, x.list
	x.mu.Unlock()
	if q.Op == "users" {
		line, err := br.ReadBytes('\n')
		if err != nil {
			return
		}
		x.mu.Lock()
		x.lines = append(x.lines, line)
		x.mu.Unlock()
		if list != nil {
			c.Write(list(line))
			return
		}
		req = append(req, line...)
	}
	a := x.ask(req)
	if state != nil && (q.Op == "policy" || q.Op == "users-state") {
		var r msock.Reply
		json.Unmarshal(a, &r)
		state(&r)
		if r.UsersMark = "relay"; r.UsersKey != nil {
			b, _ := json.Marshal(r.UsersKey)
			h := sha512.Sum384(b)
			r.UsersMark = hex.EncodeToString(h[:8])
		}
		a, _ = json.Marshal(r)
		a = append(a, '\n')
	}
	c.Write(a)
}

// ask gives the service lines and reads its answer.
func (x *through) ask(lines []byte) []byte {
	s, err := net.Dial("unix", x.real)
	if err != nil {
		return nil
	}
	defer s.Close()
	s.SetDeadline(time.Now().Add(wait))
	go s.Write(lines)
	a, err := bufio.NewReader(s).ReadBytes('\n')
	if err != nil {
		x.t.Logf("the service's answer: %q, %v", a, err)
	}
	return a
}

// give hands the service a list, as whoever has con-uplink's account can.
func (x *through) give(line []byte) string {
	var r msock.Reply
	json.Unmarshal(x.ask(append([]byte(`{"op":"users"}`+"\n"), line...)), &r)
	return r.Error
}

func (x *through) change(fn func(tx *store.Tx) error) {
	x.t.Helper()
	if err := x.e.db.Update("test", fn); err != nil {
		x.t.Fatal(err)
	}
}

func (x *through) person(name string, n uint16, groups ...string) {
	x.t.Helper()
	hash, err := auth.HashPassword("the password of " + name)
	if err != nil {
		x.t.Fatal(err)
	}
	x.change(func(tx *store.Tx) error {
		return tx.Put(store.User{ID: store.NewID(), Name: name, Number: n, Hash: hash, LongPassword: true, Groups: groups})
	})
}

func (x *through) remove(name string) {
	x.t.Helper()
	x.change(func(tx *store.Tx) error {
		u, _ := tx.UserByName(name)
		return tx.Delete(store.KindUser, u.ID)
	})
}

func (x *through) turn(level string) {
	x.t.Helper()
	if err := x.keep.Set(level, x.e.fp, nil); err != nil {
		x.t.Fatal(err)
	}
}

func (x *through) accept(key string) {
	x.t.Helper()
	x.change(func(tx *store.Tx) error { d, _ := tx.Device(x.id); d.UsersKey = key; return tx.Put(d) })
}

func (x *through) stands(want registry.UsersState) registry.Users {
	x.t.Helper()
	var u registry.Users
	eventually(x.t, "the unit's users are "+string(want), func() bool {
		if l := x.e.reg.Live(x.id); l.Users != nil && l.Online {
			u = *l.Users
			return u.State == want
		}
		return false
	})
	return u
}

func (x *through) who() string {
	var got []string
	for _, n := range []string{"alice", "bob", "eve"} {
		if _, ok := x.keep.Users.Lookup(n); ok {
			got = append(got, n)
		}
	}
	return strings.Join(got, " ")
}

func (x *through) have(want string) {
	x.t.Helper()
	eventually(x.t, "on the unit: "+want, func() bool { return x.who() == want })
}

// ownKey is the hash of the key that the service itself says.
func (x *through) ownKey() string {
	x.t.Helper()
	k, err := link.ReadUsersKey(x.keep.Key())
	if err != nil || !k.On {
		x.t.Fatal(k, err)
	}
	h := pushed.KeyHash(k.Key)
	return hex.EncodeToString(h[:])
}

func TestUsersThrough(t *testing.T) {
	x := startThrough(t)
	x.stands(registry.UsersOff)
	x.turn(mpolicy.UsersAdmins)
	u := x.stands(registry.UsersWaiting)
	if u.Key != x.ownKey() || x.who() != "" {
		t.Fatalf("key %.8s, the unit's %.8s, %q on it", u.Key, x.ownKey(), x.who())
	}
	x.accept(u.Key)
	x.have("alice bob")
	if u = x.stands(registry.UsersCurrent); u.Count != 2 {
		t.Errorf("%+v", u)
	}
	if a, _ := x.keep.Users.Lookup("alice"); a.Role != auth.RoleAdmin || !auth.VerifyPassword(a.Hash, "the password of alice") {
		t.Errorf("alice is %q", a.Role)
	}
	x.person("eve", 3, x.views)
	x.have("alice bob eve")
	x.remove("bob")
	x.have("alice eve")
	// Away: what changed meanwhile comes with the next link.
	x.run.stop()
	x.remove("eve")
	time.Sleep(100 * time.Millisecond)
	if x.who() != "alice eve" {
		t.Errorf("without a link: %q", x.who())
	}
	x.link()
	x.have("alice")
	x.stands(registry.UsersCurrent)
	// Off, and on again: another key, which waits.
	x.turn(mpolicy.UsersOff)
	x.have("")
	x.stands(registry.UsersOff)
	x.turn(mpolicy.UsersOrdinary)
	n := x.stands(registry.UsersWaiting)
	if n.Key == u.Key || x.who() != "" {
		t.Errorf("the same key, or %q", x.who())
	}
	x.accept(n.Key)
	x.have("alice")
	if a, _ := x.keep.Users.Lookup("alice"); a.Role == auth.RoleAdmin {
		t.Error("an administrator at ordinary users only")
	}
}

// What somebody with con-uplink's account can, and what not.
func TestUsersThroughHostile(t *testing.T) {
	x := startThrough(t)
	x.turn(mpolicy.UsersOrdinary)
	own := x.stands(registry.UsersWaiting).Key
	// A key of its own in the place of the unit's waits, under a fingerprint that is not the unit's.
	_, public, err := pushed.NewPair()
	if err != nil {
		t.Fatal(err)
	}
	x.set(func(r *msock.Reply) {
		if r.UsersKey != nil {
			m := link.UsersKey{On: true, Key: public, Users: 200, Bytes: 128 << 10}.Msg()
			r.UsersKey = &m
		}
	}, nil)
	h := pushed.KeyHash(public)
	eventually(t, "the other key waits", func() bool {
		u := x.e.reg.Live(x.id).Users
		return u != nil && u.State == registry.UsersWaiting && u.Key == hex.EncodeToString(h[:])
	})
	x.accept(own)
	time.Sleep(3 * time.Second) // more than mothership waits after a change
	x.mu.Lock()
	n := len(x.lines)
	x.mu.Unlock()
	if n != 0 || x.who() != "" {
		t.Fatalf("%d lists, %q", n, x.who())
	}
	x.set(nil, nil)
	x.have("alice bob")
	x.stands(registry.UsersCurrent)
	// The list with bob, handed over once more after he was removed.
	x.mu.Lock()
	old := x.lines[len(x.lines)-1]
	x.mu.Unlock()
	x.remove("bob")
	x.have("alice")
	if got := x.give(old); got != pushed.ErrOlder.Error() {
		t.Errorf("the older list: %q", got)
	}
	x.mu.Lock()
	last := x.lines[len(x.lines)-1]
	x.mu.Unlock()
	// "ok" to mothership for a list that it keeps: the unit has the one before, and says so when it is asked.
	// The list kept back is refused if anything in it was changed.
	x.set(nil, func([]byte) []byte { return []byte(`{"ok":true}` + "\n") })
	x.person("eve", 3, x.views)
	eventually(t, "the list is kept back", func() bool { x.mu.Lock(); defer x.mu.Unlock(); return !bytes.Equal(x.lines[len(x.lines)-1], last) })
	x.mu.Lock()
	last = x.lines[len(x.lines)-1]
	x.mu.Unlock()
	block, err := base64.StdEncoding.DecodeString(string(last[len(`{"users":"`) : len(last)-3]))
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []int{0, 20, 64, 80, 100, 200, 1675, 1700, len(block) - 1} {
		b := bytes.Clone(block)
		b[at] ^= 1
		if x.give(append(link.EncodeUsers(b), '\n')) == "" {
			t.Errorf("byte %d changed, and taken", at)
		}
	}
	if x.give(append(link.EncodeUsers(block[:len(block)-100]), '\n')) == "" {
		t.Error("a list that was cut, and taken")
	}
	if x.who() != "alice" {
		t.Errorf("after changed lists: %q", x.who())
	}
	x.set(nil, nil)
	x.have("alice eve")
	// A list it does not have, of a high epoch: held, and nothing made; the truth ends that.
	x.set(func(r *msock.Reply) {
		if r.UsersKey != nil {
			k, _ := link.ReadUsersKey(*r.UsersKey)
			k.Have = &link.UsersHave{Generation: 1, Epoch: 50, Run: strings.Repeat("1", 32), Position: 9, Hash: strings.Repeat("a", 96)}
			m := k.Msg()
			r.UsersKey = &m
		}
	}, nil)
	x.stands(registry.UsersHeld)
	x.remove("eve")
	time.Sleep(3 * time.Second)
	if x.who() != "alice eve" {
		t.Errorf("held: %q", x.who())
	}
	x.set(nil, nil)
	x.have("alice")
}
