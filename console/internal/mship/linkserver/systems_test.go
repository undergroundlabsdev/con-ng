// SPDX-License-Identifier: GPL-2.0-only

package linkserver

import (
	"testing"
	"time"

	"con-ng/console/internal/mship/link"
)

// Mothership says it knows systems in its control stream's line, mothership's first word.
func TestControlLineSaysSystems(t *testing.T) {
	e := setup(t, true, 0)
	u := e.connect(e.enrol("unit-1"))
	if u.head.Type != "control" || !link.Can(u.head.Can, link.CanSystems) {
		t.Fatalf("control line %+v", u.head)
	}
}

// old-unit-new-mothership: a unit that does not offer systems (no setting systems in its
// hello) has none, whatever its policy messages say: their field is ignored, and its policy
// taken as before.
func TestSystemsOfAnOldUnitIgnored(t *testing.T) {
	e := setup(t, true, 0)
	u := e.connect(e.enrol("unit-1"))
	id := e.deviceID("unit-1")
	u.send(hello("SLC16", "b1"))
	u.mustRead("db")
	eventually(t, "online", func() bool { return e.reg.Live(id).Online })
	if l := e.reg.Live(id); l.Hello.Systems != "" {
		t.Fatalf("hello systems %q", l.Hello.Systems)
	}
	p := map[string]string{"ports": "watch", "shell": "off", "updates": "off", "restore": "off", "admin": "off"}
	u.send(link.Msg{Op: "policy", Policy: p, Systems: "use"})
	eventually(t, "the policy stored", func() bool { return e.reg.Live(id).Hello.Policy["ports"] == "watch" })
	time.Sleep(50 * time.Millisecond)
	if l := e.reg.Live(id); l.Hello.Systems != "" {
		t.Fatalf("systems %q after a policy message", l.Hello.Systems)
	}
}

// A unit that offers systems: its setting is kept from the hello, then from each policy
// message; one no version gives is taken as none.
func TestSystemsSettingStored(t *testing.T) {
	e := setup(t, true, 0)
	u := e.connect(e.enrol("unit-1"))
	id := e.deviceID("unit-1")
	h := hello("SLC16", "b1")
	h.Hello.Systems = "none"
	u.send(h)
	u.mustRead("db")
	eventually(t, "online", func() bool { return e.reg.Live(id).Online })
	if l := e.reg.Live(id); l.Hello.Systems != "none" {
		t.Fatalf("hello systems %q", l.Hello.Systems)
	}
	p := map[string]string{"ports": "use", "shell": "off", "updates": "off", "restore": "off", "admin": "off"}
	u.send(link.Msg{Op: "policy", Policy: p, Systems: "watch"})
	eventually(t, "systems watch", func() bool { return e.reg.Live(id).Hello.Systems == "watch" })
	if !e.logged("setting systems for mothership: watch") {
		t.Error("not logged")
	}
	u.send(link.Msg{Op: "policy", Policy: p, Systems: "all"})
	eventually(t, "systems none", func() bool { return e.reg.Live(id).Hello.Systems == "none" })
	// a policy message without the setting leaves it
	u.send(link.Msg{Op: "policy", Policy: p, Systems: "use"})
	eventually(t, "systems use", func() bool { return e.reg.Live(id).Hello.Systems == "use" })
	p["ports"] = "watch"
	u.send(link.Msg{Op: "policy", Policy: p})
	eventually(t, "the policy stored", func() bool { return e.reg.Live(id).Hello.Policy["ports"] == "watch" })
	if l := e.reg.Live(id); l.Hello.Systems != "use" {
		t.Fatalf("systems %q", l.Hello.Systems)
	}
}

// A hello's setting systems no version gives is taken as none.
func TestSystemsBadHelloValueIsNone(t *testing.T) {
	e := setup(t, true, 0)
	u := e.connect(e.enrol("unit-1"))
	id := e.deviceID("unit-1")
	h := hello("SLC16", "b1")
	h.Hello.Systems = "all"
	u.send(h)
	u.mustRead("db")
	eventually(t, "online", func() bool { return e.reg.Live(id).Online })
	if l := e.reg.Live(id); l.Hello.Systems != "none" {
		t.Fatalf("hello systems %q", l.Hello.Systems)
	}
}
