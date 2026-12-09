// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portops"
)

// managedUnit is a unit whose policy lets mothership manage its ports (can lists manage),
// whose manage ops are answered by answer (nil: port-settings gives port 1's settings and
// everything else is done).
func managedUnit(f *fixture, policy string, can ...string) *portsUnit {
	f.t.Helper()
	if len(can) == 0 {
		can = []string{"control", "port", "manage"}
	}
	p := f.portsUnit("unit-1", policy, can...)
	p.units.mu.Lock()
	p.units.manage = func(req link.Msg) link.Msg {
		switch req.Op {
		case "port-settings":
			cfg := portcfg.Config{Name: "router", Line: port.Settings{Baud: 9600, DataBits: 8, Parity: "N", StopBits: 1}}
			b, _ := json.Marshal(cfg)
			info, _ := json.Marshal(portops.Port{N: req.Port, Label: "router", State: "up", Access: "manage",
				Attached: []portops.Attached{{ID: 4, User: "bob", Via: "ssh"}},
				Alert:    portcfg.Pending{Count: 2, Last: "kernel panic"}})
			return link.Msg{OK: true, Settings: b, PortInfo: info}
		case "findspeed":
			return link.Msg{OK: true, Found: json.RawMessage(`{"best":115200,"probes":[{"baud":9600,"bytes":3,"readable":0.1,"sample":"x"},{"baud":115200,"bytes":40,"readable":1,"sample":"login:"}],"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}}`)}
		}
		return link.Msg{OK: true}
	}
	p.units.mu.Unlock()
	return p
}

// sent is the requests the unit got that are not ports requests.
func (u *fakeUnits) sent() []link.Msg {
	var out []link.Msg
	for _, m := range u.requests() {
		if m.Op != "ports" && m.Op != "port-settings" {
			out = append(out, m)
		}
	}
	return out
}

func settingsForm() url.Values {
	return url.Values{"name": {"core"}, "on": {"yes"}, "baud": {"115200"}, "data_bits": {"8"}, "parity": {"E"},
		"stop_bits": {"2"}, "flow": {"rtscts"}, "device": {"cisco-ios"}, "ssh": {"yes"}, "ssh_port": {"3101"},
		"idle": {"30"}, "log": {"yes"}, "alerts": {"Traceback:\n\n  %SYS-2-  \n"}}
}

func TestManageSettingsSavedThroughTheLink(t *testing.T) {
	f := newFixture(t)
	l := f.logs()
	p := managedUnit(f, "manage")
	alice := f.person("alice", p.admins)

	page := alice.get("/d/" + p.id + "/p/1/settings")
	wantStatus(t, page, http.StatusOK)
	wantIn(t, page.Body.String(), `action="/d/`+p.id+`/p/1/settings"`, `name="baud"`, "Save", "Disconnect", "Find speed", "Acknowledge")
	wantIn(t, page.Body.String(), "bob")

	w := alice.post("/d/"+p.id+"/p/1/settings", settingsForm())
	wantRedirect(t, w, "/d/"+p.id+"/p/1/settings") // a reload does not post it again
	shown := alice.get("/d/" + p.id + "/p/1/settings")
	wantIn(t, shown.Body.String(), "The settings were saved.")
	wantNotIn(t, alice.get("/d/"+p.id+"/p/1/settings").Body.String(), "The settings were saved.") // once
	sent := p.units.sent()
	if len(sent) != 1 {
		t.Fatalf("sent %+v", sent)
	}
	m := sent[0]
	if m.Op != "port-set" || m.User != "alice" || m.Level != "manage" || m.Port != 1 {
		t.Fatalf("request %+v", m)
	}
	var got portcfg.Config
	if err := json.Unmarshal(m.Settings, &got); err != nil {
		t.Fatal(err)
	}
	want := portcfg.Config{Name: "core", Line: port.Settings{Baud: 115200, DataBits: 8, Parity: "E", StopBits: 2, RTSCTS: true},
		SSHPort: 3101, Alerts: []string{"Traceback:", "%SYS-2-"}, IdleMin: 30, Device: "cisco-ios"}
	if !got.Equal(want) || got.Name != want.Name || got.SSHPort != 3101 || got.Off || got.SSHOff || got.LogOff {
		t.Fatalf("settings %+v, want %+v", got, want)
	}
	if !l.has("alice changed unit-1 port 1: ") {
		t.Fatal("no log line")
	}

	// Unticked boxes are off.
	form := settingsForm()
	form.Del("on")
	form.Del("ssh")
	form.Del("log")
	wantRedirect(t, alice.post("/d/"+p.id+"/p/1/settings", form), "/d/"+p.id+"/p/1/settings")
	sent = p.units.sent()
	json.Unmarshal(sent[len(sent)-1].Settings, &got)
	if !got.Off || !got.SSHOff || !got.LogOff {
		t.Fatalf("settings %+v", got)
	}
}

func TestManageReadOnlyForOperatorsAndByPolicy(t *testing.T) {
	f := newFixture(t)
	p := managedUnit(f, "manage")
	oscar := f.person("oscar", p.operators)
	vera := f.person("vera", p.viewers)

	for _, who := range []*browser{oscar, vera} {
		page := who.get("/d/" + p.id + "/p/1/settings")
		wantStatus(t, page, http.StatusOK)
		wantIn(t, page.Body.String(), `name="baud"`, "only administrators of the device")
		wantNotIn(t, page.Body.String(), "Save", "Disconnect", "Find speed", "Acknowledge")
		for _, op := range []string{"settings", "disconnect", "findspeed", "ack"} {
			wantStatus(t, who.post("/d/"+p.id+"/p/1/"+op, settingsForm()), http.StatusForbidden)
		}
	}
	if len(p.units.sent()) != 0 {
		t.Fatalf("sent %+v", p.units.sent())
	}

	// The unit's policy: even an administrator is read-only, and told why.
	for policy, say := range map[string]string{"use": "policy allows use only", "watch": "policy allows watch only"} {
		q := f.portsUnit("unit-"+policy, policy, "control", "port", "manage")
		qa := f.person("admin"+policy, q.admins)
		page := qa.get("/d/" + q.id + "/p/1/settings")
		wantStatus(t, page, http.StatusOK)
		wantIn(t, page.Body.String(), say)
		wantNotIn(t, page.Body.String(), "Save", "Disconnect")
		wantStatus(t, qa.post("/d/"+q.id+"/p/1/settings", settingsForm()), http.StatusForbidden)
	}

	// A unit whose version has ports but not manage; and one whose policy is not a policy.
	old := f.portsUnit("unit-old", "manage", "control", "port")
	wantNotIn(t, f.person("olive", old.admins).get("/d/"+old.id+"/p/1/settings").Body.String(), "Save")
	bad := f.portsUnit("unit-bad", "bogus", "control", "port", "manage")
	wantStatus(t, f.person("bella", bad.admins).post("/d/"+bad.id+"/p/1/settings", settingsForm()), http.StatusForbidden)
	for _, u := range []*portsUnit{old, bad} {
		if len(u.units.sent()) != 0 {
			t.Fatalf("sent %+v", u.units.sent())
		}
	}
}

func TestManageNeedsWholeLoginAndOwnPages(t *testing.T) {
	f := newFixture(t)
	p := managedUnit(f, "manage")
	alice := f.person("alice", p.admins)
	path := "/d/" + p.id + "/p/1/disconnect"
	form := url.Values{"session": {"4"}}

	wantStatus(t, f.browser("192.0.2.9").post(path, form), http.StatusUnauthorized)
	wantStatus(t, alice.do("POST", path, "https://elsewhere.example", form), http.StatusForbidden)
	wantStatus(t, alice.do("POST", path, "", form), http.StatusForbidden)
	wantStatus(t, f.person("nobody").post(path, form), http.StatusNotFound)
	wantStatus(t, alice.post("/d/"+p.id+"/p/9/disconnect", form), http.StatusNotFound)
	if len(p.units.sent()) != 0 {
		t.Fatalf("sent %+v", p.units.sent())
	}

	// Rights lost between the page and the POST: the POST is checked again.
	f.db.Update("test", func(tx *store.Tx) error {
		b, _ := tx.Branch(p.lab)
		b.Admins, b.Operators = nil, []string{p.admins}
		return tx.Put(b)
	})
	wantStatus(t, alice.post(path, form), http.StatusForbidden)
	if len(p.units.sent()) != 0 {
		t.Fatalf("sent %+v", p.units.sent())
	}
}

func TestManageUnitRefusalShownEscaped(t *testing.T) {
	f := newFixture(t)
	l := f.logs()
	p := managedUnit(f, "manage")
	alice := f.person("alice", p.admins)
	inner := p.units.manage
	p.units.mu.Lock()
	p.units.manage = func(req link.Msg) link.Msg {
		if req.Op == "port-set" {
			return link.Msg{Error: `the name "<b>x</b>": at most 32 letters`}
		}
		return inner(req)
	}
	p.units.mu.Unlock()

	form := settingsForm()
	form.Set("name", "<b>x</b>")
	w := alice.post("/d/"+p.id+"/p/1/settings", form)
	wantStatus(t, w, http.StatusUnprocessableEntity)
	wantIn(t, w.Body.String(), `the name &#34;&lt;b&gt;x&lt;/b&gt;&#34;: at most 32 letters`)
	wantNotIn(t, w.Body.String(), "<b>x</b>")
	wantIn(t, w.Body.String(), `value="115200" selected`) // what was typed stays
	if !l.has("alice refused on unit-1 port 1: ") {
		t.Fatal("the refusal is not logged")
	}

	// A bad number in the form is refused here, before the unit.
	form.Set("idle", "soon")
	n := len(p.units.sent())
	wantStatus(t, alice.post("/d/"+p.id+"/p/1/settings", form), http.StatusBadRequest)
	if len(p.units.sent()) != n {
		t.Fatal("sent")
	}
}

func TestManageDisconnectFindSpeedAck(t *testing.T) {
	f := newFixture(t)
	l := f.logs()
	p := managedUnit(f, "manage")
	alice := f.person("alice", p.admins)
	base := "/d/" + p.id + "/p/1/"

	wantRedirect(t, alice.post(base+"disconnect", url.Values{"session": {"4"}}), base+"settings")
	wantIn(t, alice.get(base+"settings").Body.String(), "The session was disconnected.")
	wantRedirect(t, alice.post(base+"findspeed", nil), base+"settings")
	w := alice.get(base + "settings")
	wantIn(t, w.Body.String(), "115200", "login:", "saves nothing")
	wantRedirect(t, alice.post(base+"ack", url.Values{"seen": {"2"}}), base+"settings")
	wantStatus(t, alice.post(base+"disconnect", url.Values{"session": {"x"}}), http.StatusBadRequest)

	sent := p.units.sent()
	if len(sent) != 3 {
		t.Fatalf("sent %+v", sent)
	}
	for _, m := range sent {
		if m.User != "alice" || m.Level != "manage" || m.Port != 1 {
			t.Fatalf("request %+v", m)
		}
	}
	if sent[0].Op != "disconnect" || sent[0].Session != 4 || sent[1].Op != "findspeed" || sent[2].Op != "ack" || sent[2].Seen != 2 {
		t.Fatalf("requests %+v", sent)
	}
	for _, s := range []string{"alice disconnected session 4 on unit-1 port 1", "alice found unit-1 port 1's speed", "alice acknowledged unit-1 port 1's alerts"} {
		if !l.has(s) {
			t.Fatalf("no log line %q", s)
		}
	}
}

// A ports request that panics must not leave later askers waiting for ever.
type panicUnits struct{ slowUnits }

func (u *panicUnits) Control(string, link.Msg) (link.Msg, error) { panic("the link is broken") }

func TestPortsRequestPanicDoesNotStrandOthers(t *testing.T) {
	f := newFixture(t)
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	f.srv.Units = &panicUnits{}
	func() {
		defer func() { recover() }()
		f.srv.unitPorts(p.id, "oscar", 2)
	}()
	done := make(chan error, 1)
	go func() { _, err := f.srv.unitPorts(p.id, "oscar", 2); done <- err }()
	select {
	case err := <-done:
		if err == nil || strings.Contains(err.Error(), "broken") {
			t.Fatalf("err %v", err)
		}
	case <-time.After(wsWait):
		t.Fatal("a later caller waits for ever")
	}
}

func TestManageTooLargeSettingsRefusedBeforeTheUnit(t *testing.T) {
	f := newFixture(t)
	p := managedUnit(f, "manage")
	alice := f.person("alice", p.admins)
	form := settingsForm()
	form.Set("alerts", strings.Repeat("<", 30000)) // 6 bytes each once in JSON
	wantStatus(t, alice.post("/d/"+p.id+"/p/1/settings", form), http.StatusBadRequest)
	if len(p.units.sent()) != 0 {
		t.Fatalf("sent %d bytes of settings", len(p.units.sent()[0].Settings))
	}
}

func TestManageKeepsWhatMothershipDoesNotKnow(t *testing.T) {
	f := newFixture(t)
	p := managedUnit(f, "manage")
	alice := f.person("alice", p.admins)
	p.units.mu.Lock()
	p.units.manage = func(req link.Msg) link.Msg {
		cfg := portcfg.Config{Device: "newfangled", Line: port.Settings{Baud: 921600, DataBits: 8, Parity: "N", StopBits: 1}}
		b, _ := json.Marshal(cfg)
		return link.Msg{OK: true, Settings: b, PortInfo: json.RawMessage(`{"n":1}`)}
	}
	p.units.mu.Unlock()
	wantIn(t, alice.get("/d/"+p.id+"/p/1/settings").Body.String(),
		`<option value="newfangled" selected>`, `<option value="921600" selected>`)
}

func TestManageLinkFailureAsksOnce(t *testing.T) {
	f := newFixture(t)
	p := managedUnit(f, "manage")
	alice := f.person("alice", p.admins)
	f.srv.Units = &failUnits{fakeUnits: p.units}
	w := alice.post("/d/"+p.id+"/p/1/settings", settingsForm())
	wantStatus(t, w, http.StatusBadGateway)
	wantIn(t, w.Body.String(), "The unit could not be asked", `value="core"`)
	if n := f.srv.Units.(*failUnits).n; n != 1 {
		t.Fatalf("%d requests to a failed link, want 1", n)
	}
}

// failUnits fails every manage request, counting them.
type failUnits struct {
	*fakeUnits
	n int
}

func (u *failUnits) Control(id string, req link.Msg) (link.Msg, error) {
	if req.Op == "ports" {
		return u.fakeUnits.Control(id, req)
	}
	u.n++
	return link.Msg{}, errors.New("the link failed")
}
