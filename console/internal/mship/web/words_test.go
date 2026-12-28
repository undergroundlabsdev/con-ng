// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"strings"
	"testing"

	unit "con-ng/console/internal/events"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
)

// What the branch's page says of the three lists is what accessOf gives.
func TestBranchRightsInWords(t *testing.T) {
	f := newFixture(t)
	page := f.person("ada", f.admins).get("/b/" + f.root + "/edit").Body.String()
	for _, c := range []struct {
		level  rights.Level
		access mpolicy.Level
		words  string
	}{
		{rights.Admin, mpolicy.Manage, "<legend>Admins</legend>\n<p class=\"dim\">Manage the branch, its units and their ports.</p>"},
		{rights.Operator, mpolicy.Use, "<legend>Operators</legend>\n<p class=\"dim\">Open the ports and type on them.</p>"},
		{rights.Viewer, mpolicy.Watch, "<legend>Viewers</legend>\n<p class=\"dim\">Watch the ports; no typing.</p>"},
	} {
		if accessOf(c.level) != c.access {
			t.Errorf("%v gives %v", c.level, accessOf(c.level))
		}
		wantIn(t, page, c.words)
	}
	wantIn(t, page, "Never more than the unit's own policy allows.")
	wantNotIn(t, page, "for now", "read logs")
}

// An alert leads to its port's terminal, at the person's own access; the counts lead to the unit's
// alerts alone.
func TestAlertsLeadToThePort(t *testing.T) {
	f := newFixture(t)
	st := f.eventStore()
	a := managedUnit(f, "manage")
	b := f.portsUnit("unit-b", "manage", "control", "port", "manage")
	root, _ := f.admin("root1")
	oscar, vera := f.person("oscar", a.operators), f.person("vera", a.viewers)
	unitAlert(t, st, a.id, "aaa", 1, 1, "alert of a")
	unitAlert(t, st, a.id, "aaa", 2, 0, "alert of the unit")
	unitAlert(t, st, b.id, "bbb", 1, 1, "alert of b")
	if _, err := st.Own("", 0, unit.Alert, "refusals", "link refusals running high", true); err != nil {
		t.Fatal(err)
	}
	link := `href="/?open=` + a.id + `:1">`
	wantIn(t, oscar.get("/alerts").Body.String(), link+"open</a>")
	wantIn(t, vera.get("/alerts").Body.String(), link+"watch</a>")
	all := root.get("/alerts").Body.String()
	if n := strings.Count(all, `href="/?open=`); n != 2 { // not the unit's own, not mothership's
		t.Fatalf("%d links to a terminal", n)
	}
	if n := len(a.units.requests()); n != 0 {
		t.Fatalf("the unit was asked %d times", n)
	}

	one := root.get("/alerts?device=" + a.id).Body.String()
	wantIn(t, one, "Alerts of unit-1", "alert of a", "alert of the unit", `href="/alerts">All alerts</a>`)
	wantNotIn(t, one, "alert of b", "link refusals")
	wantStatus(t, vera.get("/alerts?device="+b.id), 404)
	wantStatus(t, root.get("/alerts?device="+store.NewID()), 404)
	for _, page := range []string{"/devices", "/d/" + a.id} {
		wantIn(t, root.get(page).Body.String(), `href="/alerts?device=`+a.id+`"`)
	}

	// Acknowledged there, the person comes back there.
	form := ackForm(a.id, 0, openIDs(st, a.id, 0))
	form.Set("only", a.id)
	wantRedirect(t, root.post("/alerts/ack", form), "/alerts?device="+a.id)
	form = ackForm(b.id, 1, openIDs(st, b.id, 1))
	form.Set("only", "//evil.test")
	wantRedirect(t, root.post("/alerts/ack", form), "/alerts")

	// Offline, or with a policy that offers no ports: no link.
	f.reg.SetOffline(a.id, 1, f.clk.Now())
	wantNotIn(t, oscar.get("/alerts").Body.String(), `href="/?open=`)
}

// The unit's page: ports before the administration, internals last and folded.
func TestDevicePageOrder(t *testing.T) {
	f := newFixture(t)
	p := managedUnit(f, "manage")
	page := f.person("alice", p.admins).get("/d/" + p.id).Body.String()
	at := 0
	for _, x := range []string{"<th>Link</th>", "<th>Alerts</th>", "<th>Users</th>", "<h3>Ports</h3>", "<h3>Manage</h3>", "<h4>Restart</h4>",
		"<h4>Rename</h4>", "<h4>Remove</h4>", `<details class="more"><summary>Details</summary>`, "<h3>Health</h3>", "<th>Unit database</th>"} {
		i := strings.Index(page, x)
		if i < at {
			t.Fatalf("%s at %d, after %d", x, i, at)
		}
		at = i
	}
	wantNotIn(t, page, "<th>Join code</th>") // it has joined
	wantNotIn(t, f.person("vera", p.viewers).get("/d/"+p.id).Body.String(), "<h3>Manage</h3>")
	// A policy that cannot be read is said at the top.
	f.reg.SetPolicy(p.id, 1, map[string]string{"nonsense": "x"})
	top, _, _ := strings.Cut(f.person("al", p.admins).get("/d/"+p.id).Body.String(), "<h3>Ports</h3>")
	wantIn(t, top, "<th>Policy</th>", "is not a policy")
}

// The port's page: the way back to the terminal, the branches, its tags, the unit's headings.
func TestPortPageHeadings(t *testing.T) {
	f := newFixture(t)
	p := managedUnit(f, "manage")
	alice, vera := f.person("alice", p.admins), f.person("vera", p.viewers)
	_, rootID := f.admin("root1")
	f.portTags(rootID, p.id, 1, f.tag(rootID, "firewall", "#c0392b"))
	path := "/d/" + p.id + "/p/1/settings"
	page := alice.get(path).Body.String()
	wantIn(t, page, "<legend>Port</legend>", "<legend>Access</legend>", "<legend>Log and alerts</legend>",
		`href="/?open=`+p.id+`:1">open</a>`, ">firewall<", `href="/d/`+p.id+`/tags?port=1"`, `href="/b/`)
	wantNotIn(t, page, `<a href="/">Branches</a>`)
	page = vera.get(path).Body.String()
	wantIn(t, page, `href="/?open=`+p.id+`:1">watch</a>`, ">firewall<")
	wantNotIn(t, page, "/tags?port=")
}
