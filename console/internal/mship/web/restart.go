// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
)

// The restart of a unit from mothership: for the administrators of its branch, while the unit
// says the word (link.CanRestart: its own switch is on) and its policy has admin on. The unit
// looks at both again. A page asks first; there is no shutdown.

// restartLate is how long a unit has to come back.
const restartLate = 10 * time.Minute

// restarting is a unit's restart that it took on: when, and its link of that time. In memory only.
type restarting struct {
	at    time.Time
	since time.Time
}

// noRestart is why the unit takes no restart from mothership, as it last told; "" when it does.
func noRestart(live registry.Live) string {
	if !live.Online || live.Hello == nil {
		return "The unit is offline."
	}
	if p, _ := unitPolicy(live.Hello); p.Admin != "on" || !has(live.Hello.Can, link.CanRestart) {
		return "Not allowed by the unit: on the unit, Settings, Mothership."
	}
	return ""
}

func mayRestart(live registry.Live) bool { return noRestart(live) == "" }

// restartState is what the unit's page says of its last restart from here; "" once it is back.
func (s *Server) restartState(id string, live registry.Live) string {
	s.restartMu.Lock()
	defer s.restartMu.Unlock()
	r, ok := s.restarts[id]
	if !ok {
		return ""
	}
	same := live.Online && live.Since.Equal(r.since)
	late := s.now().Sub(r.at).Abs() >= restartLate
	switch {
	case live.Online && !same:
		delete(s.restarts, id)
		return ""
	case late && same:
		return "It was to restart at " + stamp(r.at) + ", but its link has not ended since."
	case late:
		return "It has not come back since its restart at " + stamp(r.at) + "."
	}
	return "It is restarting (asked at " + stamp(r.at) + ")."
}

// restartPage asks: the unit's name, and how many people are on its ports.
func (s *Server) restartPage(w http.ResponseWriter, r *http.Request, me string) {
	s.restartView(w, r, http.StatusOK, me, "")
}

func (s *Server) restartView(w http.ResponseWriter, r *http.Request, status int, me, errText string) {
	id := r.PathValue("id")
	d, l, ok := s.deviceLevel(me, id)
	switch {
	case !ok:
		http.NotFound(w, r)
		return
	case l < rights.Admin:
		http.Error(w, "this needs administrator rights on the device's branch", http.StatusForbidden)
		return
	}
	live := s.Reg.Live(id)
	may := mayRestart(live)
	people := ""
	if may {
		o := offerOf(l, live)
		if ports, err := s.unitPortsWith(id, s.nameOf(me), o.Level, o.Systems); o.ask() == mpolicy.None || err != nil {
			people = "Who is on its ports is not known."
		} else {
			var on []string
			for _, p := range ports {
				for _, a := range p.Attached {
					on = append(on, a.User)
				}
			}
			slices.Sort(on)
			on = slices.Compact(on)
			people = "On its ports now: " + count(len(on), "person") + "."
		}
	}
	render(w, status, "restart.html", map[string]any{"Me": s.viewerOf(me), "Title": "Restart " + d.Name,
		"ID": id, "Name": d.Name, "Why": noRestart(live), "People": strings.Replace(people, "persons", "people", 1), "Error": errText})
}

// restartDevice asks the unit, once, and waits for its word.
func (s *Server) restartDevice(w http.ResponseWriter, r *http.Request, me string) {
	id := r.PathValue("id")
	var d store.Device
	s.DB.View(func(v *store.View) { d, _ = v.Device(id) })
	if err := form(w, r); err != nil {
		s.restartView(w, r, statusOf(err), me, err.Error())
		return
	}
	if r.PostFormValue("confirm") != "yes" {
		s.restartView(w, r, http.StatusBadRequest, me, "Tick the box to confirm the restart.")
		return
	}
	live := s.Reg.Live(id)
	if !mayRestart(live) || s.Units == nil {
		s.restartView(w, r, http.StatusConflict, me, "")
		return
	}
	if !s.still(r, deviceNeed) {
		return
	}
	name := s.nameOf(me)
	s.logf("web: %s asks the unit %s to restart (from %s)", name, d.Name, addrOf(r))
	rep, err := s.control(r.Context(), id, link.Msg{Op: "restart", User: name, Level: mpolicy.Manage.String()})
	why := ""
	switch {
	case err != nil:
		why = "It is not known whether the unit restarts: " + unitText(err.Error()) + "."
	case strings.HasPrefix(rep.Error, link.NotKnown):
		why = "I" + unitText(rep.Error)[1:] + "."
	case rep.Error != "":
		why = "The unit refused: " + unitText(rep.Error) + "."
	case !rep.OK:
		why = "The unit gave no answer to that."
	}
	if why != "" {
		s.logf("web: the restart of %s for %s: %s", d.Name, name, why)
		s.restartView(w, r, http.StatusBadGateway, me, why)
		return
	}
	s.logf("web: the unit %s restarts, for %s", d.Name, name)
	s.restartMu.Lock()
	if s.restarts == nil {
		s.restarts = map[string]restarting{}
	}
	s.restarts[id] = restarting{s.now(), live.Since}
	s.restartMu.Unlock()
	http.Redirect(w, r, "/d/"+id, http.StatusSeeOther)
}
