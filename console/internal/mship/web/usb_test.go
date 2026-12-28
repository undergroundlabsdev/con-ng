// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	unit "con-ng/console/internal/events"
	"con-ng/console/internal/mship/bookmarks"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/tags"
	"con-ng/console/internal/mship/unitdb"
	"con-ng/console/internal/portops"
)

const (
	usbA = "0123456789abcdef0123456789abcdef"
	usbB = "fedcba9876543210fedcba9876543210"
)

// usbMarks is a bookmark of usbA on some device there is.
func usbMarks(tx *store.Tx) []store.USBBookmark {
	return []store.USBBookmark{{Device: tx.Devices()[0].ID, USB: usbA}}
}

func usbPort(n int, id, name string) portops.Port {
	return portops.Port{N: n, Kind: portops.USBKind, ID: id, Name: name, Label: name, State: "up", Line: "9600 8N1", Access: "manage",
		USB: &portops.USB{}}
}

// usbUnit is a unit with two serial ports that shows its USB consoles: usbA as USB-1.
func (f *fixture) usbUnit(name string) *portsUnit {
	f.t.Helper()
	p := f.portsUnit(name, "manage", "control", "port", "manage", "usb")
	p.plug(usbPort(201, usbA, "lab-switch"))
	return p
}

// plug has the unit list these USB consoles, after its two serial ports.
func (p *portsUnit) plug(usb ...portops.Port) {
	p.units.mu.Lock()
	defer p.units.mu.Unlock()
	p.units.ports[p.id] = append(p.units.ports[p.id][:2:2], usb...)
}

func (p *portsUnit) remembers(ids *[]string) {
	p.units.mu.Lock()
	defer p.units.mu.Unlock()
	if p.units.known == nil {
		p.units.known = map[string]*[]string{}
	}
	p.units.known[p.id] = ids
}

func (f *fixture) usbTags(by, device, id string, ids ...uint16) {
	f.t.Helper()
	if err := tags.SetUSBTags(f.db, by, device, id, ids); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) usbBookmark(user, device, id string) {
	f.t.Helper()
	u, _ := f.userByName(user)
	if err := bookmarks.SetUSB(f.db, u.ID, device, id, true); err != nil {
		f.t.Fatal(err)
	}
}

// Every page that lists ports has a USB console while its unit lists it, and has nothing of it when
// it is unplugged, when the unit does not answer, and when the unit no longer says the word.
func TestUSBOnEveryPageOnlyWhileThere(t *testing.T) {
	f := newFixture(t)
	root, rootID := f.admin("root-admin")
	p := f.usbUnit("unit-1")
	ada := f.person("ada", p.admins)
	tag := f.tag(rootID, "lab-tag", "#112233")
	f.usbTags(rootID, p.id, usbA, tag)
	f.usbBookmark("ada", p.id, usbA)
	con := f.constellation(rootID, store.Constellation{Name: "gathered", Tags: []uint16{tag}, Pinned: true})
	pages := func(there bool) {
		t.Helper()
		f.clk.Add(3 * time.Second) // past the cache of answers
		for _, c := range []struct {
			who  *browser
			path string
		}{
			{ada, "/api/d/" + p.id + "/ports"}, // first: the counts go by an answer
			{ada, "/api/tree/" + p.lab}, {ada, "/api/tree?q=lab-switch"}, {ada, "/api/tree?q=usb-1"}, {ada, "/api/tree?q=lab-tag"},
			{ada, "/api/bookmarks"}, {ada, "/c/" + con}, {ada, "/d/" + p.id}, {ada, "/"},
		} {
			w := c.who.get(c.path)
			got := strings.Contains(w.Body.String(), usbA)
			if got != there {
				t.Errorf("%s, there %v: %d %s", c.path, there, w.Code, w.Body)
			}
			if !there && (strings.Contains(w.Body.String(), "lab-switch") || strings.Contains(w.Body.String(), "USB-1")) {
				t.Errorf("%s still names it: %s", c.path, w.Body)
			}
		}
		n := "0 ports"
		if there {
			n = "1 port"
		}
		for _, path := range []string{"/c/" + con, "/c", "/api/pinned"} {
			if b := ada.get(path).Body.String(); !strings.Contains(b, n) {
				t.Errorf("%s, there %v: no %q in %s", path, there, n, b)
			}
		}
		if b := root.get("/tags").Body.String(); strings.Contains(b, "1 port") != there {
			t.Errorf("the tag page, there %v: %s", there, b)
		}
	}
	pages(true)
	p.plug()
	pages(false)
	p.plug(usbPort(201, usbA, "lab-switch"))
	pages(true)
	// Its number may change with the id kept.
	p.plug(usbPort(202, usbA, "lab-switch"))
	f.clk.Add(3 * time.Second)
	if b := ada.get("/api/tree/" + p.lab).Body.String(); !strings.Contains(b, "(USB-2)") {
		t.Errorf("%s", b)
	}
	p.plug(usbPort(201, usbA, "lab-switch"))
	// The switch on the unit goes off.
	f.reg.SetCan(p.id, 1, nil)
	pages(false)
	f.reg.SetCan(p.id, 1, []string{"usb"})
	pages(true)
	// No answer: the serial ports alone.
	p.units.mu.Lock()
	delete(p.units.ports, p.id)
	p.units.mu.Unlock()
	f.clk.Add(3 * time.Second)
	if b := ada.get("/api/tree/" + p.lab).Body.String(); strings.Contains(b, usbA) || !strings.Contains(b, `"n":2`) {
		t.Errorf("no answer: %s", b)
	}
}

// The member usb of the unit's own page (the adapter's facts) reaches nobody, should a unit send it.
func TestUSBFactsAreNotPassedOn(t *testing.T) {
	f := newFixture(t)
	p := f.usbUnit("unit-1")
	ada := f.person("ada", p.admins)
	var ports []map[string]any
	if err := json.Unmarshal(ada.get("/api/d/"+p.id+"/ports").Body.Bytes(), &ports); err != nil || len(ports) != 3 {
		t.Fatalf("%v %v", err, ports)
	}
	if _, has := ports[2]["usb"]; has || ports[2]["id"] != usbA || ports[2]["access"] != "manage" {
		t.Errorf("%v", ports[2])
	}
	// At the person's level, as a serial port.
	vera := f.person("vera", p.viewers)
	json.Unmarshal(vera.get("/api/d/"+p.id+"/ports").Body.Bytes(), &ports)
	if ports[2]["access"] != "watch" {
		t.Errorf("a viewer: %v", ports[2])
	}
	wantStatus(t, f.person("eve", f.group("others")).get("/api/d/"+p.id+"/p/usb-"+usbA), http.StatusNotFound)
}

// An address with the number, another id or something else finds nothing.
func TestUSBAddresses(t *testing.T) {
	f := newFixture(t)
	p := f.usbUnit("unit-1")
	ada := f.person("ada", p.admins)
	for _, bad := range []string{"201", "usb-", "usb-201", "usb-" + strings.ToUpper(usbA), "usb-" + usbA + "0", "USB-1"} {
		for _, path := range []string{"/d/%s/p/%s", "/api/d/%s/p/%s", "/d/%s/p/%s/settings"} {
			wantStatus(t, ada.get(fmt.Sprintf(path, p.id, bad)), http.StatusNotFound)
		}
	}
	wantRedirect(t, ada.get("/d/"+p.id+"/p/usb-"+usbA), "/?open="+p.id+":usb-"+usbA)
	wantStatus(t, ada.get("/d/"+p.id+"/p/usb-"+usbA+"/settings"), http.StatusOK)
	wantStatus(t, ada.get("/d/"+p.id+"/p/usb-"+usbB+"/settings"), http.StatusNotFound)
	wantStatus(t, ada.get("/d/"+p.id+"/tags?port=usb-"+usbA), http.StatusOK)
	for _, bad := range []string{"usb-" + usbB, "201"} {
		wantStatus(t, ada.get("/d/"+p.id+"/tags?port="+bad), http.StatusBadRequest)
	}
	got, body := getWindowPort(t, ada, "/api/d/"+p.id+"/p/usb-"+usbB)
	if got.Access != "" || got.State != noUSB || strings.Contains(body, "lab-switch") {
		t.Errorf("another id: %s", body)
	}
}

// The terminal: the unit is asked by number and id; another adapter under the number is never opened;
// what is typed while it is away arrives nowhere.
func TestUSBTerminal(t *testing.T) {
	f := newFixture(t)
	p := f.usbUnit("unit-1")
	l := f.logs()
	ts := f.served()
	oscar := f.person("oscar", p.operators)
	path := "/ws/d/" + p.id + "/p/usb-" + usbA
	c := mustDial(t, ts, oscar, path)
	if h := <-p.units.headers; h != (link.PortHeader{Port: 201, USB: usbA, User: "oscar", Access: "use"}) {
		t.Fatalf("the unit was asked %+v", h)
	}
	mustRead(t, c, "login: ")
	l.eventually(t, "oscar opened unit-1 USB-1 (use)")
	// Pulled out.
	p.plug()
	p.units.end(unplugged)
	closedWith(t, c, unplugged)
	f.clk.Add(3 * time.Second)
	for range 3 {
		c = mustDial(t, ts, oscar, path+"?again=1")
		ctx := t.Context()
		for range 100 {
			c.Write(ctx, websocket.MessageBinary, []byte("k"))
		}
		closedWith(t, c, noUSB)
	}
	// Another adapter has the number now: still not there.
	p.plug(usbPort(201, usbB, "other"))
	f.clk.Add(3 * time.Second)
	c = mustDial(t, ts, oscar, path+"?again=1")
	closedWith(t, c, noUSB)
	select {
	case h := <-p.units.headers:
		t.Fatalf("a stream was opened: %+v", h)
	default:
	}
	// It is back, under another number.
	p.plug(usbPort(201, usbB, "other"), usbPort(202, usbA, "lab-switch"))
	f.clk.Add(3 * time.Second)
	c = mustDial(t, ts, oscar, path+"?again=1")
	if h := <-p.units.headers; h.Port != 202 || h.USB != usbA {
		t.Fatalf("%+v", h)
	}
	mustRead(t, c, "login: ")
	p.units.noFrame(t) // none of the 300 keys
}

// A window that asks again by itself does not keep the login: it runs out at its time.
func TestUSBAskingAgainIsNoUse(t *testing.T) {
	f := newFixture(t)
	p := f.usbUnit("unit-1")
	p.plug()
	ts := f.served()
	oscar := f.person("oscar", p.operators)
	path := "/p/usb-" + usbA
	for d := time.Duration(0); d < idleLimit; d += 10 * time.Minute {
		c, _, err := dial(t, ts, oscar, "/ws/d/"+p.id+path+"?again=1", "")
		if err != nil {
			t.Fatalf("after %v: %v", d, err)
		}
		closedWith(t, c, noUSB)
		wantStatus(t, oscar.get("/api/d/"+p.id+path), http.StatusOK)
		f.clk.Add(10 * time.Minute)
	}
	f.clk.Add(time.Second)
	wantStatus(t, oscar.get("/api/d/"+p.id+path), http.StatusUnauthorized)
	if _, resp, err := dial(t, ts, oscar, "/ws/d/"+p.id+path+"?again=1", ""); err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the login goes on: %v", err)
	}
}

// Requests carry number and id. The TCP port is the unit's own page's: it stays as the unit has it,
// whatever a form says.
func TestUSBRequestsCarryTheID(t *testing.T) {
	f := newFixture(t)
	p := f.usbUnit("unit-1")
	var got []link.Msg
	var mu sync.Mutex
	p.units.manage = func(req link.Msg) link.Msg {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, req)
		if req.Op == "port-settings" {
			return link.Msg{OK: true, Settings: json.RawMessage(`{"name":"lab-switch","ssh_port":4711,"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}}`),
				PortInfo: json.RawMessage(`{"n":201}`)}
		}
		return link.Msg{OK: true}
	}
	ada := f.person("ada", p.admins)
	at := "/d/" + p.id + "/p/usb-" + usbA
	b := ada.get(at + "/settings").Body.String()
	if strings.Contains(b, "ssh_port") || !strings.Contains(b, at+"/ack") || !strings.Contains(b, "USB-1") {
		t.Errorf("%s", b)
	}
	form := url.Values{"name": {"x"}, "on": {"yes"}, "baud": {"9600"}, "data_bits": {"8"}, "parity": {"N"}, "stop_bits": {"1"},
		"flow": {"none"}, "idle": {"0"}, "log": {"yes"}, "ssh": {"yes"}, "ssh_port": {"2222"}}
	wantRedirect(t, ada.post(at+"/settings", form), at+"/settings")
	wantRedirect(t, ada.post(at+"/disconnect", url.Values{"session": {"4"}}), at+"/settings")
	wantRedirect(t, ada.post(at+"/findspeed", nil), at+"/settings")
	wantRedirect(t, ada.post(at+"/ack", url.Values{"seen": {"1"}}), at+"/settings")
	mu.Lock()
	defer mu.Unlock()
	ops := map[string]bool{}
	for _, m := range got {
		ops[m.Op] = true
		if m.Port != 201 || m.USB != usbA {
			t.Errorf("%s without the id: %+v", m.Op, m)
		}
		if m.Op == "port-set" && (!strings.Contains(string(m.Settings), "4711") || strings.Contains(string(m.Settings), "2222")) {
			t.Errorf("the TCP port was changed: %s", m.Settings)
		}
	}
	for _, op := range []string{"port-settings", "port-set", "disconnect", "findspeed", "ack"} {
		if !ops[op] {
			t.Errorf("%s was not asked", op)
		}
	}
}

func (f *fixture) usbKept(id, user string) (tagged, marked []string) {
	f.db.View(func(v *store.View) {
		d, _ := v.Device(id)
		for _, p := range d.USB {
			tagged = append(tagged, p.ID)
		}
		u, _ := v.UserByName(user)
		for _, b := range u.USBBookmarks {
			if b.Device == id {
				marked = append(marked, b.USB)
			}
		}
	})
	return
}

// usb_known drops the tags and bookmarks of the ids it lacks, of this unit alone; an answer without
// it, a failed one, a list no unit gives and an answer of an older link drop nothing.
func TestUSBKnownClearsUp(t *testing.T) {
	f := newFixture(t)
	_, rootID := f.admin("root-admin")
	tag := f.tag(rootID, "lab", "#112233")
	p, q := f.usbUnit("unit-1"), f.usbUnit("unit-2") // two units with one id: a backup restored on the second
	ada := f.person("ada", p.admins, q.admins)
	for _, u := range []*portsUnit{p, q} {
		for _, id := range []string{usbA, usbB} {
			f.usbTags(rootID, u.id, id, tag)
			f.usbBookmark("ada", u.id, id)
		}
	}
	ask := func() {
		f.clk.Add(3 * time.Second)
		ada.get("/api/d/" + p.id + "/ports")
	}
	want := func(what string, u *portsUnit, ids ...string) {
		t.Helper()
		if tg, mk := f.usbKept(u.id, "ada"); !slices.Equal(tg, ids) || !slices.Equal(mk, ids) {
			t.Errorf("%s: tags %v, bookmarks %v, want %v", what, tg, mk, ids)
		}
	}
	ask()
	want("without usb_known", p, usbA, usbB)
	many := make([]string, 17)
	for i := range many {
		many[i] = fmt.Sprintf("%032x", i)
	}
	for _, bad := range [][]string{many, {"x"}, {usbA, ""}} {
		p.remembers(&bad)
		ask()
		want(fmt.Sprintf("%d ids, not a list a unit gives", len(bad)), p, usbA, usbB)
	}
	f.srv.sawUSB(p.id, 0, nil, &[]string{}) // of a link that is no longer the device's
	want("an old link's answer", p, usbA, usbB)
	known := []string{usbB}
	p.remembers(&known)
	ask()
	want("usbA forgotten", p, usbB)
	want("the other unit", q, usbA, usbB)
	// Unplugged, but remembered; renamed: kept.
	p.plug()
	ask()
	wantRedirect(t, ada.post("/d/"+p.id+"/rename", url.Values{"name": {"unit-1b"}}), "/d/"+p.id)
	want("unplugged and renamed", p, usbB)
	none := []string{}
	p.remembers(&none)
	ask()
	want("none left", p)
	want("the other unit", q, usbA, usbB)
}

// A hostile unit: only good entries, each number and id once, 16 at most; the database does not grow.
func TestUSBHostileUnit(t *testing.T) {
	f := newFixture(t)
	st := f.eventStore()
	p := f.usbUnit("unit-1")
	ada := f.person("ada", p.admins)
	var list []portops.Port
	for i := range 200 {
		list = append(list, usbPort(195+i%30, fmt.Sprintf("%032x", i), "n\x1b[31m\u0085"))
	}
	list = append(list, usbPort(201, "NOT AN ID", "x"), usbPort(202, "", "y"), portops.Port{N: 203, Kind: portops.Serial, ID: usbA}, portops.Port{N: 3, Kind: portops.USBKind, ID: usbB})
	p.plug(list...)
	ports, body := listPorts(t, ada, p.id)
	if len(ports) != 2+16 || ports[2].N != 201 || ports[17].N != 216 || strings.ContainsAny(body, "\x1b\u0085") || strings.Contains(body, usbB) {
		t.Fatalf("%d ports: %s", len(ports), body)
	}
	before := len(mustJSON(t, f, p.id))
	for i := range 300 {
		unitEvent(t, st, p.id, "a1", unit.Event{Seq: uint64(i + 1), Kind: unit.Alert, Port: 201, Text: "x", USB: fmt.Sprintf("%032x", 1000+i)})
	}
	if n := len(st.OpenAlerts()); n != 50 {
		t.Errorf("%d open alerts", n)
	}
	if after := len(mustJSON(t, f, p.id)); after != before {
		t.Errorf("the device's record grew from %d to %d bytes", before, after)
	}
	wantStatus(t, ada.get("/alerts"), http.StatusOK)
	f.srv.usbMu.Lock()
	defer f.srv.usbMu.Unlock()
	if n := len(f.srv.usbNames[p.id]); n > usbNamesMost {
		t.Errorf("%d names kept", n)
	}
}

func mustJSON(t *testing.T, f *fixture, id string) []byte {
	t.Helper()
	d, _ := f.getDevice(id)
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An alert outlives its adapter: it stays listed, says that it is not plugged in, cannot be opened
// and is closed on mothership alone, by administrators; while the adapter is there the unit is asked.
func TestUSBAlerts(t *testing.T) {
	f := newFixture(t)
	st := f.eventStore()
	p := f.usbUnit("unit-1")
	p.units.manage = func(link.Msg) link.Msg { return link.Msg{OK: true} }
	ada := f.person("ada", p.admins)
	oscar := f.person("oscar", p.operators)
	seq := uint64(0)
	alert := func(id string) {
		seq++
		unitEvent(t, st, p.id, "a1", unit.Event{Seq: seq, Kind: unit.Alert, Port: 201, Text: "down " + id, USB: id})
	}
	ask := func() { f.clk.Add(3 * time.Second); ada.get("/api/d/" + p.id + "/ports") }
	ids := func(id string) (out []uint64) {
		for _, a := range st.OpenAlerts() {
			if a.USB == id {
				out = append(out, a.ID)
			}
		}
		return
	}
	ack := func(b *browser, port string, list []uint64) int {
		return b.post("/alerts/ack", url.Values{"device": {p.id}, "port": {port}, "ids": {idsText(list)}}).Code
	}
	alert(usbA)
	alert(usbB)
	alert("")
	alert("not an id") // taken as none
	ask()
	b := ada.get("/alerts").Body.String()
	for _, w := range []string{`aria-label="unit-1 – lab-switch (USB-1)"`, `aria-label="unit-1 – USB-1 (USB-1), not plugged in now"`, `aria-label="unit-1 – USB-1 (USB-1)"`, `value="usb-` + usbB + `"`, `value="201"`} {
		if !strings.Contains(b, w) {
			t.Errorf("no %q in %s", w, b)
		}
	}
	tree := ada.get("/api/tree/" + p.lab).Body.String()
	if !strings.Contains(tree, `(USB-1)"`) || strings.Count(tree, `"alert":true`) != 2 { // port 1's own, and usbA
		t.Errorf("%s", tree)
	}
	// There: the unit is asked, with the id.
	if c := ack(ada, "usb-"+usbA, ids(usbA)); c != http.StatusSeeOther {
		t.Fatal(c)
	}
	asked := p.units.requests()
	if m := asked[len(asked)-1]; m.Op != "ack" || m.Port != 201 || m.USB != usbA || m.Seen != 1 {
		t.Fatalf("asked %+v", m)
	}
	n := len(asked)
	// Not there, and one nobody knows: here alone, not by an operator.
	for port, id := range map[string]string{"usb-" + usbB: usbB, "201": ""} {
		if c := ack(oscar, port, ids(id)); c != http.StatusForbidden {
			t.Errorf("%s by an operator: %d", port, c)
		}
		if c := ack(ada, port, ids(id)); c != http.StatusSeeOther || len(ids(id)) != 0 {
			t.Errorf("%s: %d, %v left", port, c, ids(id))
		}
	}
	for _, m := range p.units.requests()[n:] {
		if m.Op != "ports" {
			t.Errorf("the unit was asked %+v", m)
		}
	}
	// The unit's own acknowledgement closes those of its id alone.
	alert(usbA)
	alert(usbB)
	seq++
	unitEvent(t, st, p.id, "a1", unit.Event{Seq: seq, Kind: unit.Ack, Port: 201, Count: 5, USB: usbB})
	if len(ids(usbB)) != 0 || len(ids(usbA)) == 0 {
		t.Errorf("after the ack: %v %v", ids(usbA), ids(usbB))
	}
}

// "unplugged" takes it out of the counts before the next answer; what else a unit tells does not.
func TestUSBUnpluggedEvent(t *testing.T) {
	f := newFixture(t)
	p := f.usbUnit("unit-1")
	f.person("ada", p.admins).get("/api/d/" + p.id + "/ports")
	for _, e := range []unit.Event{
		{Kind: unit.Activity, Port: 201, Text: "USB-1 unplugged"}, {Kind: unit.Alert, Port: 201, USB: usbA, Text: "unplugged"},
		{Kind: unit.Activity, Port: 1, USB: usbA, Text: "unplugged"}, {Kind: unit.Activity, Port: 201, USB: usbB, Text: "unplugged"},
		{Kind: unit.Activity, Port: 201, USB: usbA, Text: "USB-1 plugged in"},
	} {
		if f.srv.SawEvent(p.id, e); !f.srv.usbThere(p.id, usbA) {
			t.Errorf("gone after %+v", e)
		}
	}
	f.srv.SawEvent("no such device", unit.Event{Kind: unit.Activity, Port: 201, USB: usbA, Text: "unplugged"})
	f.srv.SawEvent(p.id, unit.Event{Kind: unit.Activity, Port: 201, USB: usbA, Text: "USB-1 unplugged"})
	if f.srv.usbThere(p.id, usbA) {
		t.Error("still counted")
	}
	// A new link: nothing is known until it has answered.
	f.person("bea", p.admins).get("/api/d/" + p.id + "/ports")
	f.reg.SetOnline(p.id, 7, "192.0.2.50:40001", *f.reg.Live(p.id).Hello, f.clk.Now())
	if there, known := f.srv.usbState(p.id, usbA); there || known {
		t.Error("the old link's list counts for the new one")
	}
}

// 20 pluggings in a minute with 50 pages open: the unit is asked once in 2 s at most.
func TestUSBPluggingAsksSeldom(t *testing.T) {
	f := newFixture(t)
	p := f.usbUnit("unit-1")
	ada := f.person("ada", p.admins)
	for s := range 60 {
		if s%3 == 0 {
			if s%2 == 0 {
				p.plug()
			} else {
				p.plug(usbPort(201, usbA, "lab-switch"))
			}
			f.srv.SawEvent(p.id, unit.Event{Kind: unit.Activity, Port: 201, USB: usbA, Text: "USB-1 unplugged"})
		}
		for range 50 {
			ada.get("/api/tree/" + p.lab)
		}
		f.clk.Add(time.Second)
	}
	if n := len(p.units.requests()); n > 31 {
		t.Errorf("asked %d times in 60 s", n)
	}
}

// Setting a USB console's tags and bookmark from the pages; only while it is there; the unit's
// database stays as it was, byte for byte.
func TestUSBTagsAndBookmarkFromThePages(t *testing.T) {
	f := newFixture(t)
	_, rootID := f.admin("root-admin")
	tag := f.tag(rootID, "lab", "#112233")
	p := f.usbUnit("unit-1")
	ada, vera := f.person("ada", p.admins), f.person("vera", p.viewers)
	db := func() (b []byte) {
		f.db.View(func(v *store.View) { b, _ = json.Marshal(unitdb.Build(v, p.id, time.Time{})) })
		return
	}
	before := db()
	form := func(id string) url.Values {
		return url.Values{"port": {"usb-" + id}, "tag": {fmt.Sprint(tag)}}
	}
	wantStatus(t, vera.post("/d/"+p.id+"/tags", form(usbA)), http.StatusForbidden)
	wantStatus(t, ada.post("/d/"+p.id+"/tags", form(usbB)), http.StatusBadRequest)
	wantRedirect(t, ada.post("/d/"+p.id+"/tags", form(usbA)), "/d/"+p.id)
	mark := func(b *browser, id string, on bool) int {
		return b.postJSON("/api/bookmarks", "https://"+host, fmt.Sprintf(`{"device":%q,"port":"usb-%s","on":%v}`, p.id, id, on)).Code
	}
	if c := mark(vera, usbB, true); c != http.StatusBadRequest {
		t.Errorf("a bookmark of what is not there: %d", c)
	}
	if c := mark(vera, usbA, true); c != http.StatusNoContent {
		t.Errorf("bookmark: %d", c)
	}
	if tg, mk := f.usbKept(p.id, "vera"); !slices.Equal(tg, []string{usbA}) || !slices.Equal(mk, []string{usbA}) {
		t.Errorf("%v %v", tg, mk)
	}
	if after := db(); string(after) != string(before) {
		t.Errorf("the unit's database changed:\n%s\n%s", before, after)
	}
	p.plug() // away: its bookmark can still be taken off
	f.clk.Add(3 * time.Second)
	if c := mark(vera, usbA, false); c != http.StatusNoContent {
		t.Errorf("off: %d", c)
	}
	if _, mk := f.usbKept(p.id, "vera"); mk != nil {
		t.Errorf("%v", mk)
	}
}
