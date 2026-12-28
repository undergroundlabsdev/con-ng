// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/portops"
)

// systemsUnit is portsUnit (two serial ports) whose unit offers systems (its hello has the
// setting systems, as given; "" for a unit that does not offer them), and lists system 101
// after its serial ports, as a unit allowing systems answers.
func (f *fixture) systemsUnit(name, portsPolicy, systems string) *portsUnit {
	f.t.Helper()
	p := f.portsUnit(name, portsPolicy, "control", "port", "manage")
	f.reg.SetSystems(p.id, 1, systems)
	p.units.mu.Lock()
	p.units.ports[p.id] = append(p.units.ports[p.id], portops.Port{N: 101, Kind: portops.System, Name: "core-router",
		Label: "core-router", Host: "core-router.example", State: "connected", Access: "use",
		Attached: []portops.Attached{{ID: 9, User: "bob", Via: "web"}}})
	p.units.mu.Unlock()
	return p
}

type listedPort struct {
	N      int    `json:"n"`
	Kind   string `json:"kind"`
	Label  string `json:"label"`
	Host   string `json:"host"`
	Access string `json:"access"`
}

func listPorts(t *testing.T, b *browser, id string) ([]listedPort, string) {
	t.Helper()
	w := b.get("/api/d/" + id + "/ports")
	wantStatus(t, w, http.StatusOK)
	var ports []listedPort
	if err := json.Unmarshal(w.Body.Bytes(), &ports); err != nil {
		t.Fatalf("%v: %s", err, w.Body)
	}
	return ports, w.Body.String()
}

// The note beside the list says what is offered and what is not, as it is: the serial ports
// and the systems each by name when the unit lets mothership see systems.
func TestSystemsNoteSaysWhatIsOffered(t *testing.T) {
	f := newFixture(t)
	for _, c := range []struct{ ports, systems, note string }{
		{"none", "use", "this unit's policy offers mothership its systems, none of its serial ports"},
		{"watch", "use", "this unit's policy lets mothership only watch its serial ports"},
		{"use", "watch", "this unit's policy lets mothership only watch its systems"},
		{"watch", "watch", "this unit's policy lets mothership only watch its serial ports and its systems"},
		{"none", "watch", "this unit's policy offers mothership its systems, none of its serial ports, and lets it only watch the systems"},
		{"use", "use", ""},
		{"watch", "none", watchOnly},
		{"watch", "", watchOnly},
	} {
		p := f.systemsUnit("unit-"+c.ports+"-"+c.systems, c.ports, c.systems)
		w := f.person("ada-"+c.ports+"-"+c.systems, p.admins).get("/api/d/" + p.id + "/ports")
		wantStatus(t, w, http.StatusOK)
		if got := w.Header().Get("X-Ports-Note"); got != c.note {
			t.Errorf("ports %s, systems %s: note %q, want %q", c.ports, c.systems, got, c.note)
		}
	}
	// No serial port and no system offered: the reason as before.
	p := f.systemsUnit("unit-none-none", "none", "none")
	w := f.person("ada-none-none", p.admins).get("/api/d/" + p.id + "/ports")
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), noPorts) {
		t.Errorf("nothing offered: %d %s", w.Code, w.Body)
	}
}

// policy-default-none: a unit whose setting systems is none (the default), or that does not
// offer systems, shows none of them: not listed, no terminal, no window.
func TestSystemsPolicyDefaultNone(t *testing.T) {
	f := newFixture(t)
	ts := f.served()
	for _, sys := range []string{"", "none"} {
		p := f.systemsUnit("unit-"+sys+"x", "manage", sys)
		ada := f.person("ada-"+sys+"x", p.admins)
		ports, body := listPorts(t, ada, p.id)
		if len(ports) != 2 || strings.Contains(body, "core-router") {
			t.Fatalf("systems %q: %s", sys, body)
		}
		_, resp, err := dial(t, ts, ada, "/ws/d/"+p.id+"/p/101", "")
		if err == nil || resp == nil || resp.StatusCode != http.StatusNotFound {
			t.Fatalf("systems %q: terminal %v %v, want 404", sys, resp, err)
		}
		if sys == "" { // a unit that does not offer systems: no such window
			wantStatus(t, ada.get("/api/d/"+p.id+"/p/101"), http.StatusNotFound)
			continue
		}
		got, wbody := getWindowPort(t, ada, "/api/d/"+p.id+"/p/101")
		if got.Access != "" || strings.Contains(wbody, "core-router") {
			t.Fatalf("systems %q: window %s", sys, wbody)
		}
	}
}

// Allowed, a unit's systems are listed after its serial ports, by number, at the lower of the
// person's access, the setting and use; the host only for those asked about at manage.
func TestSystemsListed(t *testing.T) {
	f := newFixture(t)
	p := f.systemsUnit("unit-1", "manage", "use")
	vera := f.person("vera", p.viewers)
	oscar := f.person("oscar", p.operators)
	ada := f.person("ada", p.admins)
	for _, c := range []struct {
		b      *browser
		access string
		host   string
	}{{vera, "watch", ""}, {oscar, "use", ""}, {ada, "use", "core-router.example"}} {
		ports, body := listPorts(t, c.b, p.id)
		if len(ports) != 3 || ports[0].N != 1 || ports[1].N != 2 || ports[2].N != 101 {
			t.Fatalf("%s", body)
		}
		s := ports[2]
		if s.Kind != "system" || s.Label != "core-router" || s.Access != c.access || s.Host != c.host {
			t.Errorf("%+v, want access %q host %q", s, c.access, c.host)
		}
		if c.host == "" && strings.Contains(body, "core-router.example") {
			t.Errorf("the host was shown: %s", body)
		}
	}
	// The setting at watch caps it.
	w := f.systemsUnit("unit-w", "manage", "watch")
	ports, _ := listPorts(t, f.person("ada-w", w.admins), w.id)
	if len(ports) != 3 || ports[2].Access != "watch" {
		t.Fatalf("%+v", ports)
	}
	// The policy's ports none: the systems alone.
	n := f.systemsUnit("unit-n", "none", "use")
	ports, body := listPorts(t, f.person("ada-n", n.admins), n.id)
	if len(ports) != 1 || ports[0].N != 101 {
		t.Fatalf("ports none, systems use: %s", body)
	}
}

// open-system-from-mothership: the terminal of a system opens as a port's, at the system's
// offer; the window's header says it is a system; a break goes to the unit (which answers it
// with the system's reason).
func TestOpenSystemFromMothership(t *testing.T) {
	f := newFixture(t)
	p := f.systemsUnit("unit-1", "manage", "use")
	l := f.logs()
	ts := f.served()
	ada := f.person("ada", p.admins)
	c := mustDial(t, ts, ada, "/ws/d/"+p.id+"/p/101")
	if h := <-p.units.headers; h != (link.PortHeader{Port: 101, User: "ada", Access: "use"}) {
		t.Fatalf("the unit was asked %+v", h)
	}
	mustRead(t, c, "login: ")
	send(t, c, websocket.MessageBinary, "show version\r")
	if fr := p.units.nextFrame(t); fr.Kind != link.FrameData || string(fr.Data) != "show version\r" {
		t.Fatalf("the unit got %d %q", fr.Kind, fr.Data)
	}
	l.eventually(t, "ada opened unit-1 NET-A (use)")
	c.Close(websocket.StatusNormalClosure, "")

	// A viewer watches it.
	vera := f.person("vera", p.viewers)
	c = mustDial(t, ts, vera, "/ws/d/"+p.id+"/p/101")
	if h := <-p.units.headers; h.Access != "watch" {
		t.Fatalf("a viewer asked %+v", h)
	}
	c.Close(websocket.StatusNormalClosure, "")

	got, body := getWindowPort(t, ada, "/api/d/"+p.id+"/p/101")
	if got.Label != "unit-1 – core-router (NET-A)" || got.Access != "use" || got.Bookmarked || len(got.Tags) != 0 ||
		!strings.Contains(body, `"kind":"system"`) || len(got.Attached) != 1 {
		t.Fatalf("window: %s", body)
	}
	if _, body := getWindowPort(t, ada, "/api/d/"+p.id+"/p/1"); !strings.Contains(body, `"kind":"serial"`) {
		t.Fatalf("window of port 1: %s", body)
	}
	// Outside 101-116 nothing new: 100 and 117 are no port.
	for _, n := range []string{"100", "117", "0101"} {
		wantStatus(t, ada.get("/api/d/"+p.id+"/p/"+n), http.StatusNotFound)
	}
}

// old-unit-new-mothership: a unit whose hello does not offer systems is as before: its serial
// ports listed and opened, nothing of systems, even if it lists a port 101.
func TestSystemsOldUnit(t *testing.T) {
	f := newFixture(t)
	ts := f.served()
	p := f.portsUnit("unit-o", "use", "control", "port", "manage")
	p.units.mu.Lock()
	p.units.ports[p.id] = append(p.units.ports[p.id], portops.Port{N: 101, Kind: portops.System, Label: "stray", Access: "use"})
	p.units.mu.Unlock()
	ada := f.person("ada", p.admins)
	ports, body := listPorts(t, ada, p.id)
	if len(ports) != 2 || strings.Contains(body, "stray") {
		t.Fatalf("%s", body)
	}
	c := mustDial(t, ts, ada, "/ws/d/"+p.id+"/p/1")
	if h := <-p.units.headers; h.Port != 1 {
		t.Fatalf("%+v", h)
	}
	c.Close(websocket.StatusNormalClosure, "")
	_, resp, err := dial(t, ts, ada, "/ws/d/"+p.id+"/p/101", "")
	if err == nil || resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("terminal of 101: %v %v, want 404", resp, err)
	}
	wantStatus(t, ada.get("/api/d/"+p.id+"/p/101"), http.StatusNotFound)
	select {
	case h := <-p.units.headers:
		t.Fatalf("a stream was asked for: %+v", h)
	case <-time.After(100 * time.Millisecond):
	}
}

// systems-not-in-tags: a system has no tags, no bookmark, and none of a port's settings or
// manage actions here: each is refused as for a port the unit does not have.
func TestSystemsNotInTags(t *testing.T) {
	f := newFixture(t)
	p := f.systemsUnit("unit-1", "manage", "use")
	ada := f.person("ada", p.admins)
	if w := ada.postJSON("/api/bookmarks", "https://"+host, `{"device":"`+p.id+`","port":101,"on":true}`); w.Code != http.StatusBadRequest {
		t.Fatalf("bookmark of 101: %d %s", w.Code, w.Body)
	}
	root, uid := f.admin("root1")
	fw := f.tag(uid, "firewall", "#c0392b")
	w := root.post("/d/"+p.id+"/tags", url.Values{"port": {"101"}, "tag": {strconv.Itoa(int(fw))}})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "There is no port 101") {
		t.Fatalf("tags of 101: %d", w.Code)
	}
	for _, path := range []string{"/settings", "/disconnect", "/findspeed", "/ack"} {
		method := http.MethodPost
		if path == "/settings" {
			wantStatus(t, ada.get("/d/"+p.id+"/p/101"+path), http.StatusNotFound)
		}
		wantStatus(t, ada.do(method, "/d/"+p.id+"/p/101"+path, "https://"+host, url.Values{"id": {"9"}}), http.StatusNotFound)
	}
	// In the tree: a system, without tags or a bookmark.
	tw := ada.get("/api/tree/" + p.lab)
	wantStatus(t, tw, http.StatusOK)
	var node treeNode
	if err := json.Unmarshal(tw.Body.Bytes(), &node); err != nil || len(node.Units) != 1 {
		t.Fatalf("%v: %s", err, tw.Body)
	}
	tp := node.Units[0].Ports
	var found bool
	for _, x := range tp {
		if x.N == 101 {
			found = true
			if x.Kind != "system" || len(x.Tags) != 0 || x.Bookmarked {
				t.Errorf("%+v", x)
			}
		} else if x.Kind != "" {
			t.Errorf("port %d: kind %q", x.N, x.Kind)
		}
	}
	if !found {
		t.Errorf("no system in the tree: %+v", tp)
	}
}

// A system's alerts are closed here by administrators, as the unit's own (port 0), whatever the unit's
// policy; they are named by the system's label.
func TestSystemsAlertsClosedByAdministrators(t *testing.T) {
	f := newFixture(t)
	p := f.systemsUnit("unit-1", "manage", "manage")
	live := f.reg.Live(p.id)
	if ok, why := mayAck(p.id, 101, rights.Admin, live); !ok {
		t.Errorf("101 by an administrator: %q", why)
	}
	if ok, _ := mayAck(p.id, 101, rights.Operator, live); ok {
		t.Error("101 by an operator")
	}
	if ok, _ := mayAck(p.id, 1, rights.Admin, live); !ok {
		t.Error("serial port 1 refused")
	}
	if got := portLabel("unit-1", 101, "core-router"); got != "unit-1 – core-router (NET-A)" {
		t.Errorf("label %q", got)
	}
}

// The lookups by number: a unit with two serial ports and a system answers "no such port"
// for port 3, not with the system that follows port 2 in its list.
func TestSystemsLookedUpByNumber(t *testing.T) {
	f := newFixture(t)
	p := f.systemsUnit("unit-1", "manage", "use")
	oscar := f.person("oscar", p.operators)
	got, _ := getWindowPort(t, oscar, "/api/d/"+p.id+"/p/3")
	if got.State != "the unit has no such port" || got.Access != "" {
		t.Fatalf("port 3: %+v", got)
	}
	got, _ = getWindowPort(t, oscar, "/api/d/"+p.id+"/p/2")
	if got.Label != "unit-1 – port 2 (2)" {
		t.Fatalf("port 2: %+v", got)
	}
	if n := f.srv.cachedPortName(p.id, 101); n != "core-router" {
		t.Fatalf("cached name of 101: %q", n)
	}
	// A serial port's settings page, read-only for an operator, reads port 2 by its number.
	w := oscar.get("/d/" + p.id + "/p/2/settings")
	wantStatus(t, w, http.StatusOK)
	if strings.Contains(w.Body.String(), "core-router") {
		t.Fatal("port 2's page shows the system")
	}
}

// Asked at use for the systems, the serial ports stay at the policy's watch, whatever the
// unit's answer says.
func TestSystemsDoNotRaiseTheSerialPorts(t *testing.T) {
	f := newFixture(t)
	p := f.systemsUnit("unit-1", "watch", "use")
	ports, body := listPorts(t, f.person("oscar", p.operators), p.id)
	if len(ports) != 3 || ports[0].Access != "watch" || ports[1].Access != "watch" || ports[2].Access != "use" {
		t.Fatalf("%s", body)
	}
	if h := p.units.requests(); h[len(h)-1].Level != "use" {
		t.Fatalf("asked %+v", h[len(h)-1])
	}
}
