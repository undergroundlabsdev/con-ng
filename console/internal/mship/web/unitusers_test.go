// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/store"
)

func (f *fixture) usersUnit(name, branch string, conn uint64, u registry.Users) string {
	f.t.Helper()
	id := f.device(name, branch)
	f.reg.SetOnline(id, conn, "192.0.2.50:40000", link.Hello{Link: 1, Can: []string{link.CanUsers}}, f.clk.Now())
	f.reg.SetUsers(id, conn, u)
	return id
}

func (f *fixture) change(id string, fn func(d *store.Device)) {
	f.t.Helper()
	if err := f.db.Update("test", func(tx *store.Tx) error { d, _ := tx.Device(id); fn(&d); return tx.Put(d) }); err != nil {
		f.t.Fatal(err)
	}
}

func hashOf(c string) string { return strings.Repeat(c, 96) }

func waits(key string) registry.Users { return registry.Users{State: registry.UsersWaiting, Key: key} }

func TestKeysAccepted(t *testing.T) {
	f := newFixture(t)
	alice, me := f.admin("alice")
	key := func(id string) string { d, _ := f.getDevice(id); return d.UsersKey }
	wantNotIn(t, alice.get("/users").Body.String(), "Units waiting for the users")
	one := f.usersUnit("one", f.root, 1, waits(hashOf("a")))
	two := f.usersUnit("two", f.root, 2, waits(hashOf("b")))
	three := f.usersUnit("three", f.root, 3, waits(hashOf("c")))
	f.change(two, func(d *store.Device) { d.UsersKey, d.Joined = hashOf("d"), 1800000000 })
	body := alice.get("/users").Body.String()
	wantIn(t, body, "Units waiting for the users", "aaaa aaaa aaaa aaaa aaaa aaaa aaaa aaaa<", "first key of this unit",
		"replaces the key accepted until now", "not recorded", one+" "+hashOf("a"), `Users <span class="count">3</span>`)
	accept := func(status int, units ...string) string {
		t.Helper()
		w := alice.post("/users/units/accept", url.Values{"unit": units})
		if w.Code != status {
			t.Fatalf("%d, want %d: %s", w.Code, status, w.Body)
		}
		if status != http.StatusSeeOther {
			return w.Body.String()
		}
		return alice.get("/users").Body.String()
	}
	wantIn(t, accept(http.StatusBadRequest), "Tick a unit first.")
	// The short fingerprint is not enough, nor another key than the one it offers now.
	wantIn(t, accept(http.StatusConflict, one+" "+hashOf("a")[:32]), "one: the key has changed, look again")
	wantIn(t, accept(http.StatusConflict, one+" "+hashOf("e")), "the key has changed")
	wantIn(t, accept(http.StatusConflict, one), "the key has changed")
	// One that changed since the page was shown is not accepted; the others are.
	f.reg.SetUsers(three, 3, waits(hashOf("e")))
	wantIn(t, accept(http.StatusSeeOther, one+" "+hashOf("a"), three+" "+hashOf("c"), two+" "+hashOf("b"), "nobody x"),
		"Keys accepted for the users of: one, two.", "three: the key has changed, look again", "a unit that was removed")
	if key(one) != hashOf("a") || key(two) != hashOf("b") || key(three) != "" {
		t.Errorf("%q %q %q", key(one), key(two), key(three))
	}
	if log := f.changeLog(); !strings.Contains(log, me) {
		t.Error("the change log does not say who accepted")
	}
	f.reg.SetOffline(three, 3, f.clk.Now())
	wantIn(t, accept(http.StatusConflict, three+" "+hashOf("e")), "three: it is offline now")
	// One whose key does not wait.
	f.reg.SetUsers(one, 1, registry.Users{State: registry.UsersCurrent, Key: hashOf("a")})
	wantIn(t, accept(http.StatusConflict, one+" "+hashOf("a")), "does not wait")
}

// Only an administrator of the root branch: the lists have the hashes of people from all over.
func TestKeysRootAdminsOnly(t *testing.T) {
	f := newFixture(t)
	labs := f.group("labs")
	lab := f.branch("Lab", f.root, []string{labs}, nil, nil)
	u := f.usersUnit("unit", lab, 1, waits(hashOf("a")))
	bob := f.person("bob", labs)
	for _, p := range []string{"accept", "send"} {
		wantStatus(t, bob.post("/users/units/"+p, url.Values{"unit": {u + " " + hashOf("a")}}), http.StatusForbidden)
	}
	wantIn(t, bob.get("/d/"+u).Body.String(), "waits for its key aaaa aaaa")
	wantNotIn(t, bob.get("/d/"+u).Body.String(), `class="count">1</span></a> <a href="/groups"`)
}

func TestSendAnyway(t *testing.T) {
	f := newFixture(t)
	alice, _ := f.admin("alice")
	have := func(gen, epoch, pos uint64) registry.Users {
		return registry.Users{State: registry.UsersHeld, Why: "it has another", Key: hashOf("a"),
			Have: &link.UsersHave{Generation: gen, Epoch: epoch, Run: strings.Repeat("1", 32), Position: pos, Hash: hashOf("b")}}
	}
	f.db.Update("test", func(tx *store.Tx) error { m := tx.Meta(); m.Generation = 1; return tx.Put(m) })
	units := map[string]registry.Users{"one": have(1, 0, 4001), "two": have(1, 6, 7), "newer": have(2, 0, 1), "huge": have(1, 1<<62+1, 1)}
	ids, conn := map[string]string{}, uint64(0)
	for n, u := range units {
		conn++
		ids[n] = f.usersUnit(n, f.root, conn, u)
	}
	epoch := func(n string) uint64 { d, _ := f.getDevice(ids[n]); return d.UsersEpoch }
	body := alice.get("/users").Body.String()
	wantIn(t, body, "4 units with a list that this database did not make", "Check the users and the units first")
	for n := range units {
		if there := strings.Contains(body, `value="`+ids[n]+" "); there != (n == "one" || n == "two") {
			t.Errorf("%s has a box: %v", n, there)
		}
	}
	send := func(status int, names ...string) string {
		t.Helper()
		v := url.Values{}
		for _, n := range names {
			v.Add("unit", ids[n]+" "+reportText(units[n].Have))
		}
		w := alice.post("/users/units/send", v)
		wantStatus(t, w, status)
		if status != http.StatusSeeOther {
			return w.Body.String()
		}
		return alice.get("/users").Body.String()
	}
	wantIn(t, send(http.StatusConflict, "newer"), "newer primary")
	wantIn(t, send(http.StatusConflict, "huge"), "turn the switch off and on")
	// The report changed since the page was shown: that one is not raised, the other is.
	live := f.reg.Live(ids["two"])
	f.reg.SetUsers(ids["two"], live.Conn, have(1, 6, 8))
	wantIn(t, send(http.StatusSeeOther, "one", "two"), "The list of this database is sent to: one.", "two: it reports another list now")
	if epoch("one") != 1 || epoch("two") != 0 || epoch("newer") != 0 || epoch("huge") != 0 {
		t.Errorf("%d %d %d %d", epoch("one"), epoch("two"), epoch("newer"), epoch("huge"))
	}
}

func TestUnitUsersShown(t *testing.T) {
	f := newFixture(t)
	alice, me := f.admin("alice")
	f.db.Update("test", func(tx *store.Tx) error { u, _ := tx.User(me); u.Number = 1; return tx.Put(u) })
	line := func(id, want string) {
		t.Helper()
		wantIn(t, alice.get("/d/"+id).Body.String(), "<tr><th>Users</th><td>"+want)
	}
	id := f.device("unit", f.root)
	line(id, "not known until it links")
	f.online(id, 1, link.Unit{})
	line(id, "this unit&#39;s version does not know users")
	f.reg.SetOnline(id, 2, "192.0.2.50:40000", link.Hello{Link: 1, Can: []string{"db", link.CanUsers}}, f.clk.Now())
	line(id, "it has not said yet")
	for _, c := range []struct {
		u    registry.Users
		want string
	}{
		{registry.Users{State: registry.UsersOff}, "not switched on"},
		{registry.Users{State: registry.UsersUnread, Why: "of another form"}, "none are sent: of another form"},
		{waits(hashOf("a")), "waits for its key aaaa aaaa"},
		{registry.Users{State: registry.UsersHeld, Why: "a list"}, "held: a list"},
		{registry.Users{State: registry.UsersSending}, "being sent<"},
		{registry.Users{State: registry.UsersCurrent, Count: 12, LeftOut: 3}, "12, up to date; 3 more than it takes are left out<"},
		{registry.Users{State: registry.UsersRefused, Why: "not stored"}, "sent, not taken: not stored<"},
	} {
		f.reg.SetUsers(id, 2, c.u)
		line(id, c.want)
	}
	wantNotIn(t, alice.get("/d/"+id).Body.String(), "Who can log in on the unit directly")
	f.change(id, func(d *store.Device) { d.UsersKey = hashOf("a") })
	f.addUser("nora", "nora's password", nil, false) // no right there
	body := alice.get("/d/" + id).Body.String()
	wantIn(t, body, "Who can log in on the unit directly", "<th>alice</th><td>administrator ")
	wantNotIn(t, body, "nora")
	f.reg.SetOffline(id, 2, f.clk.Now())
	line(id, "offline since 2026-12-06 10:00 UTC; it may have an older list<")
}

// heldUnit reports a list that this database did not make.
func (f *fixture) heldUnit(name string, conn uint64) (id, shown string) {
	have := &link.UsersHave{Epoch: 9, Run: strings.Repeat("1", 32), Hash: hashOf("b")}
	id = f.usersUnit(name, f.root, conn, registry.Users{State: registry.UsersHeld, Have: have})
	return id, id + " " + reportText(have)
}

// After a change of somebody's password, keys, or a removal: the offline units that have the old ones,
// and the units where an administrator may have left something.
func TestOfflineUnitsNamed(t *testing.T) {
	f := newFixture(t)
	alice, _ := f.admin("alice")
	views := f.group("views")
	lab := f.branch("Lab", f.root, nil, nil, []string{views})
	for _, d := range []struct{ name, branch, key string }{{"away", lab, "k"}, {"never", lab, ""}, {"elsewhere", f.root, "k"}} {
		id := f.device(d.name, d.branch)
		f.change(id, func(x *store.Device) { x.UsersKey = d.key })
	}
	linked := f.usersUnit("linked", lab, 9, registry.Users{State: registry.UsersCurrent})
	f.change(linked, func(x *store.Device) { x.UsersKey = "k" })
	give := func(name string, groups ...string) string {
		id, _ := f.addUser(name, name+"'s old password", groups, false)
		f.db.Update("test", func(tx *store.Tx) error { u, _ := tx.User(id); u.Number = uint16(len(name)); return tx.Put(u) })
		return id
	}
	bob, zoe := give("bob", views), give("zoe-zoe", f.admins)
	said := func(path string, form url.Values, want ...string) {
		t.Helper()
		wantStatus(t, alice.post(path, form), http.StatusSeeOther)
		wantIn(t, alice.get("/users").Body.String(), want...)
		wantNotIn(t, alice.get("/users").Body.String(), "offline and") // once
	}
	pw := url.Values{"password": {"another password"}, "again": {"another password"}}
	said("/users/"+bob+"/password", pw, "These units are offline and still take the old password until they link: away.")
	said("/users/"+zoe+"/password", pw, "until they link: away, elsewhere.")
	said("/users/"+bob+"/keys", url.Values{"keys": {testKey(1)}}, "still take the old keys until they link: away.")
	said("/users/"+bob+"/delete", url.Values{"confirm": {"yes"}}, "still let this user in until they link: away.")
	wantStatus(t, alice.post("/users/"+zoe+"/delete", url.Values{"confirm": {"yes"}}), http.StatusSeeOther)
	wantIn(t, alice.get("/users").Body.String(), "Look at the local users of these units, where zoe-zoe was an administrator",
		"away, elsewhere, linked.")
	// One's own.
	give("carla", views)
	carla := f.browser("192.0.2.77")
	carla.loggedIn("carla", "carla's old password", nil)
	wantStatus(t, carla.post("/keys", url.Values{"password": {"carla's old password"}, "keys": {testKey(2)}}), http.StatusSeeOther)
	wantIn(t, carla.get("/keys?saved").Body.String(), "still take the old keys until they link: away.")
	wantStatus(t, carla.post("/password", url.Values{"current": {"carla's old password"}, "new": {"another password"}, "again": {"another password"}}), http.StatusOK)
	wantIn(t, carla.get("/").Body.String(), "Your password is changed. These units are offline and still take the old password until they link: away.")
	wantNotIn(t, carla.get("/").Body.String(), "Your password is changed")
}
