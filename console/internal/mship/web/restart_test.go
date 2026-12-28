// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/portops"
	"con-ng/console/internal/power"
)

// takesRestart has the unit say that mothership may restart it, or not (link 1).
func (f *fixture) takesRestart(id string, on bool) {
	can, admin := []string{}, "off"
	if on {
		can, admin = []string{link.CanRestart}, "on"
	}
	f.reg.SetCan(id, 1, can)
	f.reg.SetPolicy(id, 1, map[string]string{"ports": "manage", "shell": "on", "updates": "off", "restore": "off", "admin": admin})
}

var confirmed = url.Values{"confirm": {"yes"}}

func restarts(u *fakeUnits) (out []link.Msg) {
	for _, m := range u.sent() {
		if m.Op == "restart" {
			out = append(out, m)
		}
	}
	return out
}

func TestRestartUnit(t *testing.T) {
	f := newFixture(t)
	p := managedUnit(f, "manage")
	path := "/d/" + p.id
	alice, oscar, vera := f.person("alice", p.admins), f.person("oscar", p.operators), f.person("vera", p.viewers)
	elsewhere := f.group("elsewhere")
	f.branch("Other", f.root, []string{elsewhere}, nil, nil)
	eve := f.person("eve", elsewhere)
	button := `href="` + path + `/restart"`
	shown := func(want bool) {
		t.Helper()
		if got := strings.Contains(alice.get(path).Body.String(), button); got != want {
			t.Errorf("the button is there: %v", got)
		}
	}

	// Without the word, or without the policy's admin, a line in the button's place says so, and the
	// unit is not asked.
	const notAllowed = "Not allowed by the unit: on the unit, Settings, Mothership."
	shown(false)
	wantIn(t, alice.get(path).Body.String(), "<h4>Restart</h4>", notAllowed)
	wantIn(t, alice.get(path+"/restart").Body.String(), notAllowed)
	wantNotIn(t, oscar.get(path).Body.String(), "<h4>Restart</h4>", notAllowed)
	wantStatus(t, alice.post(path+"/restart", confirmed), http.StatusConflict)
	f.takesRestart(p.id, true)
	shown(true)
	f.reg.SetPolicy(p.id, 1, map[string]string{"ports": "manage", "shell": "on", "updates": "off", "restore": "off", "admin": "off"})
	shown(false)
	wantStatus(t, alice.post(path+"/restart", confirmed), http.StatusConflict)
	f.takesRestart(p.id, true)
	f.reg.SetCan(p.id, 2, nil) // of an old link
	shown(true)

	for who, status := range map[*browser]int{oscar: http.StatusForbidden, vera: http.StatusForbidden, eve: http.StatusNotFound} {
		wantStatus(t, who.get(path+"/restart"), status)
		wantStatus(t, who.post(path+"/restart", confirmed), status)
	}
	if strings.Contains(oscar.get(path).Body.String(), button) {
		t.Error("an operator has the button")
	}
	w := alice.get(path + "/restart")
	wantStatus(t, w, http.StatusOK)
	wantIn(t, w.Body.String(), "Restart unit-1", "On its ports now: 1 person.")
	wantStatus(t, alice.post(path+"/restart", url.Values{"x": {"y"}}), http.StatusBadRequest)
	wantStatus(t, alice.do("POST", path+"/restart", "https://elsewhere.example", confirmed), http.StatusForbidden)
	if n := len(restarts(p.units)); n != 0 {
		t.Fatalf("the unit was asked %d times", n)
	}

	wantRedirect(t, alice.post(path+"/restart", confirmed), path)
	got := restarts(p.units)
	if len(got) != 1 || !reflect.DeepEqual(got[0], link.Msg{Op: "restart", User: "alice", Level: "manage"}) {
		t.Fatalf("asked %+v", got)
	}
	// It goes down, and comes back; or it does not.
	says := func(want string) {
		t.Helper()
		body := alice.get(path).Body.String()
		if want == "" && (strings.Contains(body, "It is restarting") || strings.Contains(body, "It has not come back") || strings.Contains(body, "was to restart")) ||
			!strings.Contains(body, want) {
			t.Errorf("no %q on the page", want)
		}
	}
	says("It is restarting")
	f.reg.SetOffline(p.id, 1, f.clk.Now())
	wantIn(t, alice.get(path).Body.String(), "<h4>Restart</h4>", "The unit is offline.")
	says("It is restarting")
	f.clk.Add(restartLate + time.Second)
	says("It has not come back since its restart")
	f.online(p.id, 2, link.Unit{Model: "SLC16"})
	says("")
}

func TestRestartNeverWentDown(t *testing.T) {
	f := newFixture(t)
	p := managedUnit(f, "manage")
	f.takesRestart(p.id, true)
	alice := f.person("alice", p.admins)
	wantRedirect(t, alice.post("/d/"+p.id+"/restart", confirmed), "/d/"+p.id)
	f.clk.Add(restartLate + time.Second)
	wantIn(t, alice.get("/d/"+p.id).Body.String(), "its link has not ended since")
}

func TestRestartRefusedByTheUnit(t *testing.T) {
	f := newFixture(t)
	p := managedUnit(f, "manage")
	f.takesRestart(p.id, true)
	alice := f.person("alice", p.admins)
	p.units.mu.Lock()
	p.units.manage = func(link.Msg) link.Msg { return link.Msg{Error: "the unit started less than 10 minutes ago"} }
	p.units.mu.Unlock()
	w := alice.post("/d/"+p.id+"/restart", confirmed)
	wantStatus(t, w, http.StatusBadGateway)
	wantIn(t, w.Body.String(), "The unit refused: the unit started less than 10 minutes ago.")
	if strings.Contains(alice.get("/d/"+p.id).Body.String(), "It is restarting") {
		t.Error("shown as restarting")
	}
	// one that cannot tell yet has not refused
	p.units.mu.Lock()
	p.units.manage = func(link.Msg) link.Msg { return link.Msg{Error: power.Unknown} }
	p.units.mu.Unlock()
	w = alice.post("/d/"+p.id+"/restart", confirmed)
	wantStatus(t, w, http.StatusBadGateway)
	if b := w.Body.String(); strings.Contains(b, "The unit refused") || !strings.Contains(b, "It is not known whether the unit goes down") {
		t.Errorf("not known: %s", b)
	}
}

// A unit that lies about its systems: at most 16, each once, cut, no serial line, ids and
// protocols only as they can be; the page puts them in as text.
func TestHostileSystems(t *testing.T) {
	f := newFixture(t)
	p := f.systemsUnit("unit-1", "manage", "manage")
	long := "<script>" + strings.Repeat("x", 60<<10)
	p.units.mu.Lock()
	var ps []portops.Port
	for n := 90; n < 290; n++ {
		ps = append(ps, portops.Port{N: n, Kind: portops.System, Name: long, Label: long, State: long, Host: long, Line: long, CTS: true,
			ID: "../../x", Protocol: "gopher", Access: "manage"})
	}
	ps = append(ps, portops.Port{N: 102, Kind: portops.System, Label: "again"})
	ps[11].ID, ps[11].Protocol = "0123456789abcdef0123456789abcdef", "telnet" // 101
	p.units.ports[p.id] = ps
	p.units.mu.Unlock()
	w := f.person("alice", p.admins).get("/api/d/" + p.id + "/ports")
	wantStatus(t, w, http.StatusOK)
	var got []portops.Port
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range got {
		if s.Kind != portops.System {
			continue
		}
		n++
		if len(s.Name) > 210 || len(s.Label) > 210 || len(s.State) > 210 || len(s.Host) > 210 || s.Line != "" || s.CTS || s.Label == "again" || s.Access != "use" {
			t.Errorf("%d: %.300v", s.N, s)
		}
		if first := s.N == 101; first != (s.ID != "") || first != (s.Protocol == "telnet") || !first && s.Protocol != "" {
			t.Errorf("%d: id %q, protocol %q", s.N, s.ID, s.Protocol)
		}
	}
	if n != 16 {
		t.Errorf("%d systems", n)
	}
}

// The fields of designs to come are kept by every change there is to a user, a unit and the
// mothership's own record, and by a snapshot. (Every new password is long enough for units.)
func TestFieldsToComeAreKept(t *testing.T) {
	ports := []store.SystemPort{{System: "0123456789abcdef0123456789abcdef", Asked: 2022, Given: 12022}}
	usbTags := []store.USBPort{{ID: usbA, Tags: []uint16{9999}}}
	runs := []store.UsersRun{{ID: "r1", Start: 7}}
	for _, c := range changes() {
		t.Run(c.name, func(t *testing.T) {
			l := newChangeLab(t)
			if strings.HasPrefix(c.path, "/users/units/") { // what it makes for itself is there before the marks
				c.form(l)
			}
			var marked string
			if err := l.db.Update("test", func(tx *store.Tx) error {
				marked = tx.Devices()[0].ID
				for _, u := range tx.Users() {
					u.Keys, u.Number, u.LongPassword = []string{"ssh-x " + u.ID}, 7, true
					u.USBBookmarks = usbMarks(tx)
					if err := tx.Put(u); err != nil {
						return err
					}
				}
				for _, d := range tx.Devices() {
					d.SystemPorts, d.UsersKey, d.UsersEpoch, d.Joined = ports, "k", 9, 1800000000
					d.USB = usbTags
					if err := tx.Put(d); err != nil {
						return err
					}
				}
				m := tx.Meta()
				m.NextUserNumber, m.UsersRuns = 11, runs
				return tx.Put(m)
			}); err != nil {
				t.Fatal(err)
			}
			if w := l.send(c, nil); w.Code >= 400 {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			l.db.View(func(v *store.View) {
				for _, u := range v.Users() {
					if u.Name == "eve" { // made by the change
						continue
					}
					keys := []string{"ssh-x " + u.ID}
					if c.name == "own keys" && u.ID == l.id || c.name == "set keys" && u.ID == l.bob {
						keys = []string{testKey(1)}
					}
					if !reflect.DeepEqual(u.Keys, keys) || u.Number != 7 || !u.LongPassword {
						t.Errorf("user %+v", u)
					}
					for _, b := range u.USBBookmarks {
						if b.USB != usbA {
							t.Errorf("bookmark %+v", b)
						}
					}
					if _, there := v.Device(marked); there && len(u.USBBookmarks) != 1 {
						t.Errorf("%s's bookmarks of USB consoles: %v", u.Name, u.USBBookmarks)
					}
				}
				for _, d := range v.Devices() {
					if d.Name == "unit-9" {
						continue
					}
					key, epoch := "k", uint64(9)
					switch {
					case c.name == "accept a unit's key" && d.Name == "waiting":
						key = hashOf("a")
					case c.name == "send a held unit its list" && d.Name == "held":
						epoch = 10
					}
					if !reflect.DeepEqual(d.SystemPorts, ports) || d.UsersKey != key || !reflect.DeepEqual(d.USB, usbTags) || d.UsersEpoch != epoch || d.Joined != 1800000000 {
						t.Errorf("device %+v", d)
					}
				}
				next := uint16(11)
				if c.name == "create user" {
					next = 12
				}
				if m := v.Meta(); m.NextUserNumber != next || !reflect.DeepEqual(m.UsersRuns, runs) {
					t.Errorf("meta %+v", m)
				}
			})
		})
	}
}

func TestJoinedShown(t *testing.T) {
	f := newFixture(t)
	p := managedUnit(f, "manage")
	alice := f.person("alice", p.admins)
	wantIn(t, alice.get("/d/"+p.id).Body.String(), "<tr><th>Joined</th><td>not recorded</td></tr>")
	if err := f.db.Update("test", func(tx *store.Tx) error {
		d, _ := tx.Device(p.id)
		d.Joined = 1800000000
		return tx.Put(d)
	}); err != nil {
		t.Fatal(err)
	}
	wantIn(t, alice.get("/d/"+p.id).Body.String(), "<tr><th>Joined</th><td>"+stamp(time.Unix(1800000000, 0)))
}
