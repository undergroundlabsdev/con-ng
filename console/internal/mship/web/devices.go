// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"fmt"
	"net/http"
	"slices"
	"sort"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/tags"
	"con-ng/console/internal/mship/unitdb"
)

// A device's page: its link's state, the unit's hello and its latest health in full, the
// unit's ports with a terminal for each as the person's rights and the unit allow
// (terminal.go), the tags its ports carry (tags.go); for the admins of its branch, setting
// those tags, renaming it, moving it, a new join code and removing it.

// deviceData is a device's page; GET /api/d/{id} gives it as JSON. Hello and Health are
// what the unit last told (also while it is offline), nil before the first.
type deviceData struct {
	Tile     deviceTile   `json:"device"`
	Branch   string       `json:"branch"`
	Path     []crumb      `json:"path"`
	Enrolled bool         `json:"enrolled"`
	Since    *time.Time   `json:"since,omitempty"` // online since, or offline since
	From     string       `json:"from"`            // "linked from ADDR since …", "last linked from ADDR", ""
	Hello    *link.Hello  `json:"hello"`
	Health   *link.Health `json:"health"`
	HealthAt *time.Time   `json:"health_at,omitempty"`
	Code     string       `json:"code"` // the join code's state, in words
	// Policy is the unit's policy for mothership as mothership takes it (nil before the
	// first hello): what the unit sent, or the closed policy when it sent none or one that
	// is not a policy, which PolicyNote then says.
	Policy     map[string]string `json:"policy"`
	PolicyNote string            `json:"policy_note,omitempty"`
	// DB and Tags are what mothership would send the unit now: its database and the tag
	// database, each by version and content hash, to compare with what the unit holds.
	DB     docState     `json:"db"`
	Tags   docState     `json:"tags"`
	level  rights.Level // the user's on the device's branch
	device store.Device
}

// docState is one of the documents mothership sends a unit: its version and content hash.
// Control: the unit's database goes by the control message, without a hash (a unit whose
// hello's can lacks "db"; such a unit gets no tag database: Tags stays empty).
type docState struct {
	Version uint64 `json:"version"`
	Hash    string `json:"hash"`
	Control bool   `json:"control,omitempty"`
}

// Short is the hash's first 12 hex digits, as people are shown it.
func (d docState) Short() string { return unitdb.ShortHash(d.Hash) }

// addDocs fills in DB and Tags, for the device's page and its API alone: the tag database
// is up to about 845 KB to hash, which the requests polled every few seconds need not do.
//
// A unit whose last hello's can lacks "db" gets its database by the control message,
// without a hash, and no tag database: so it is shown. One never linked is shown what a
// unit of this version would get.
func (dd *deviceData) addDocs(v *store.View, now time.Time) {
	db := unitdb.Build(v, dd.device.ID, now)
	if dd.Hello != nil && !slices.Contains(dd.Hello.Can, "db") {
		dd.DB = docState{Version: db.Version, Control: true}
		return
	}
	tg := unitdb.BuildTags(v, now)
	dd.DB = docState{Version: db.Version, Hash: unitdb.ContentHash(db)}
	dd.Tags = docState{Version: tg.Version, Hash: unitdb.TagsHash(tg)}
}

// deviceOf gathers a device's page for the user, or false if the user may not see it (or
// it does not exist).
func (s *Server) deviceOf(v *store.View, me, id string) (deviceData, bool) {
	d, ok := v.Device(id)
	if !ok {
		return deviceData{}, false
	}
	l := rights.LevelOn(v, me, d.Branch)
	if l == rights.None {
		return deviceData{}, false
	}
	now := s.now()
	live := s.Reg.Live(id)
	out := deviceData{Tile: deviceTileOf(d, live, now), Branch: d.Branch, Path: pathOf(v, d.Branch),
		Enrolled: d.Enrolled, Hello: live.Hello, Health: live.Health, level: l, device: d}
	if !live.Since.IsZero() {
		t := live.Since
		out.Since = &t
	}
	out.From = fromText(live, "linked ")
	if live.Hello != nil {
		p, note := unitPolicy(live.Hello)
		out.Policy, out.PolicyNote = p.Map(), note
	}
	if live.Health != nil {
		t := live.HealthAt
		out.HealthAt = &t
	}
	switch {
	case d.Enrolled:
		out.Code = "used: the unit has joined"
	case d.CodeHash != "" && now.Before(d.CodeExpires):
		out.Code = "waiting for the unit; good until " + stamp(d.CodeExpires)
	default:
		out.Code = "used up or expired before the unit joined: give it a new join code"
	}
	return out, true
}

// adminBranches are the branches the user administers, labelled by their paths ("Root ›
// Lab"), in the order of those.
func adminBranches(v *store.View, me string) []option {
	sc := scopeOf(v, me)
	var out []option
	for _, b := range v.Branches() {
		if sc.level[b.ID] == rights.Admin {
			out = append(out, option{b.ID, pathText(v, b.ID)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out
}

// deviceRow is a unit in the Devices page: its tile, where it stands, and how many alerts
// mothership holds open for it (an offline unit's too).
type deviceRow struct {
	deviceTile
	Branch string // the branch's path in words
	Alerts int
}

// AlertsText is the row's open alerts in words.
func (r deviceRow) AlertsText() string { return count(r.Alerts, "alert") }

// devicesView draws the Devices page: the units the user may see, by name, and for one
// who administers a branch, the form that adds a unit (into Root, or if the user does not
// administer Root, the first of their branches, unless the last attempt chose another).
func (s *Server) devicesView(w http.ResponseWriter, status int, me, chosen, errText string) {
	data := map[string]any{"Me": s.viewerOf(me), "Title": "Devices", "Error": errText}
	var rows []deviceRow
	open := s.openByDevice()
	s.DB.View(func(v *store.View) {
		now := s.now()
		for _, d := range v.Devices() {
			if rights.DeviceLevel(v, me, d.ID) == rights.None {
				continue
			}
			rows = append(rows, deviceRow{deviceTileOf(d, s.Reg.Live(d.ID), now), pathText(v, d.Branch), open[d.ID]})
		}
		targets := adminBranches(v, me)
		if chosen == "" {
			chosen = v.Meta().RootID
			if len(targets) > 0 && !slices.ContainsFunc(targets, func(o option) bool { return o.ID == chosen }) {
				chosen = targets[0].ID
			}
		}
		data["Targets"], data["Chosen"] = targets, chosen
	})
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
	data["Rows"] = rows
	render(w, status, "devices.html", data)
}

func (s *Server) devicesPage(w http.ResponseWriter, r *http.Request, me string) {
	s.devicesView(w, http.StatusOK, me, "", "")
}

// addDevice adds a unit (form name and branch, Root when none is given) and shows, this
// once, its join code with what the unit needs to join.
func (s *Server) addDevice(w http.ResponseWriter, r *http.Request, me string) {
	err := form(w, r)
	id, name := r.PostFormValue("branch"), r.PostFormValue("name")
	if id == "" {
		s.DB.View(func(v *store.View) { id = v.Meta().RootID })
	}
	if !s.manages(w, r, me, id) {
		return
	}
	if err == nil && !auth.ValidName(name) {
		err = badForm("A device name is 1 to 32 of a-z, 0-9, _ and -, starting with a letter or _.")
	}
	var code string
	if err == nil {
		code, err = s.Reg.On(s.saving(r, branchNeed(id))).AddDevice(me, name, id, s.now())
		err = registryRefusal(err)
	}
	if err != nil {
		s.devicesView(w, statusOf(err), me, id, err.Error())
		return
	}
	var where, devID string
	s.DB.View(func(v *store.View) {
		where = pathText(v, id)
		d, _ := v.DeviceByName(name)
		devID = d.ID
	})
	s.logf("web: device %s added in %s (by %s from %s)", name, where, s.nameOf(me), addrOf(r))
	render(w, http.StatusOK, "added.html", map[string]any{
		"Me": s.viewerOf(me), "Name": name, "ID": devID, "Branch": id, "Where": where, "Code": code,
		"Address": s.LinkAddress, "Fingerprint": s.CAFingerprint,
		"Join": JoinCommand(s.LinkAddress, name, code, s.CAFingerprint), "Opengear": JoinOpengear,
	})
}

// deviceView draws a device's page, with an error from the last form if there is one.
func (s *Server) deviceView(w http.ResponseWriter, r *http.Request, status int, me, id, errText string) {
	data := map[string]any{"Me": s.viewerOf(me), "Error": errText}
	var dd deviceData
	var ok bool
	s.DB.View(func(v *store.View) {
		if dd, ok = s.deviceOf(v, me, id); !ok {
			return
		}
		dd.addDocs(v, s.now())
		unitPorts := 0
		if dd.Hello != nil {
			unitPorts = dd.Hello.Unit.Ports
		}
		data["PortTags"], data["MaxPort"] = append(portTagRows(v, dd.device, unitPorts), s.usbTagRows(v, dd.device)...), tags.MaxPort
		if dd.level < rights.Admin {
			return
		}
		// Where it may be: the branches the user administers, its own among them.
		data["Targets"] = adminBranches(v, me)
		data["Current"] = dd.Branch
		data["People"] = unitPeople(v, dd.device)
	})
	if !ok {
		http.NotFound(w, r)
		return
	}
	data["D"], data["Admin"], data["Title"] = dd, dd.level == rights.Admin, dd.Tile.Name
	data["Open"] = s.openByDevice()[id]
	// The unit's ports are not waited for: device.js asks for them (portsAPI, which checks
	// the person's rights and the unit's answer again) at once and every 5 s. A unit whose
	// link is half dead holds up nothing of the page.
	o := offerOf(dd.level, s.Reg.Live(id))
	data["Offer"], data["Asking"] = o, o.ask() != mpolicy.None
	live := s.Reg.Live(id)
	data["NoRestart"], data["Restarting"] = noRestart(live), s.restartState(id, live)
	data["Joined"] = joinedText(dd.device)
	data["UnitUsers"] = unitUsersText(dd.device, live)
	render(w, status, "device.html", data)
}

func (s *Server) devicePage(w http.ResponseWriter, r *http.Request, me string) {
	s.deviceView(w, r, http.StatusOK, me, r.PathValue("id"), "")
}

func (s *Server) deviceAPI(w http.ResponseWriter, r *http.Request, me string) {
	var dd deviceData
	var ok bool
	s.DB.View(func(v *store.View) {
		if dd, ok = s.deviceOf(v, me, r.PathValue("id")); ok {
			dd.addDocs(v, s.now())
		}
	})
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such device"})
		return
	}
	writeJSON(w, http.StatusOK, dd)
}

// deviceLevel is the user's level on a device the user may see; false when the user may
// not see it (or it does not exist).
func (s *Server) deviceLevel(me, id string) (store.Device, rights.Level, bool) {
	var dd deviceData
	var ok bool
	s.DB.View(func(v *store.View) { dd, ok = s.deviceOf(v, me, id) })
	return dd.device, dd.level, ok
}

// deviceDone answers a form of a device's page: on to the page given on success (and the
// change logged), back to the device's page with the refusal otherwise.
func (s *Server) deviceDone(w http.ResponseWriter, r *http.Request, me, id string, err error, what, to string) {
	if err != nil {
		s.deviceView(w, r, statusOf(err), me, id, err.Error())
		return
	}
	s.logf("web: %s (by %s from %s)", what, s.nameOf(me), addrOf(r))
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// renameDevice gives a device a new name; nothing else of it changes, and the unit is not
// told (design 9.1).
func (s *Server) renameDevice(w http.ResponseWriter, r *http.Request, me string) {
	id := r.PathValue("id")
	d, l, ok := s.deviceLevel(me, id)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if l < rights.Admin {
		http.Error(w, "this needs administrator rights on the device's branch", http.StatusForbidden)
		return
	}
	err := form(w, r)
	name := r.PostFormValue("name")
	if err == nil {
		err = registryRefusal(s.Reg.On(s.saving(r)).RenameDevice(me, id, name))
	}
	s.deviceDone(w, r, me, id, err, "device "+d.Name+" renamed to "+name, "/d/"+id)
}

func (s *Server) moveDevice(w http.ResponseWriter, r *http.Request, me string) {
	id := r.PathValue("id")
	d, _, ok := s.deviceLevel(me, id)
	if !ok {
		http.NotFound(w, r)
		return
	}
	err := form(w, r)
	to := r.PostFormValue("branch")
	if err == nil {
		err = refusal(rights.MoveDevice(s.saving(r), me, id, to))
	}
	s.deviceDone(w, r, me, id, err, fmt.Sprintf("device %s moved to %s", d.Name, s.branchName(to)), "/d/"+id)
}

func (s *Server) removeDevice(w http.ResponseWriter, r *http.Request, me string) {
	id := r.PathValue("id")
	d, l, ok := s.deviceLevel(me, id)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if l < rights.Admin {
		http.Error(w, "this needs administrator rights on the device's branch", http.StatusForbidden)
		return
	}
	err := form(w, r)
	if err == nil && r.PostFormValue("confirm") != "yes" {
		err = badForm("Tick the box to confirm the removal.")
	}
	if err == nil {
		err = registryRefusal(s.Reg.On(s.saving(r)).RemoveDevice(me, id))
	}
	s.deviceDone(w, r, me, id, err, "device "+d.Name+" removed", "/b/"+d.Branch)
}

// newJoinCode withdraws the device's certificate (its link ends) and shows a new join
// code once, as adding a device does, for the unit to join again as the same device.
func (s *Server) newJoinCode(w http.ResponseWriter, r *http.Request, me string) {
	id := r.PathValue("id")
	d, l, ok := s.deviceLevel(me, id)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if l < rights.Admin {
		http.Error(w, "this needs administrator rights on the device's branch", http.StatusForbidden)
		return
	}
	err := form(w, r)
	if err == nil && r.PostFormValue("confirm") != "yes" {
		err = badForm("Tick the box to confirm the new join code.")
	}
	var code string
	if err == nil {
		code, err = s.Reg.On(s.saving(r)).NewJoinCode(me, id, s.now())
		err = registryRefusal(err)
	}
	if err != nil {
		s.deviceView(w, r, statusOf(err), me, id, err.Error())
		return
	}
	var where string
	s.DB.View(func(v *store.View) { where = pathText(v, d.Branch) })
	what := "new join code"
	if d.Enrolled {
		what += ", certificate withdrawn"
	}
	s.logf("web: device %s in %s: %s (by %s from %s)", d.Name, where, what, s.nameOf(me), addrOf(r))
	render(w, http.StatusOK, "added.html", map[string]any{
		"Me": s.viewerOf(me), "Name": d.Name, "ID": id, "Branch": d.Branch, "Where": where, "Code": code,
		"Again": true, "Address": s.LinkAddress, "Fingerprint": s.CAFingerprint,
		"Join": JoinCommand(s.LinkAddress, d.Name, code, s.CAFingerprint), "Opengear": JoinOpengear,
	})
}

// duration is a number of seconds in words: "3 d 4 h", "2 h 5 min", "40 s".
func duration(sec int64) string {
	d := time.Duration(sec) * time.Second
	switch {
	case d >= 24*time.Hour:
		return fmt.Sprintf("%d d %d h", d/(24*time.Hour), d%(24*time.Hour)/time.Hour)
	case d >= time.Hour:
		return fmt.Sprintf("%d h %d min", d/time.Hour, d%time.Hour/time.Minute)
	case d >= time.Minute:
		return fmt.Sprintf("%d min %d s", d/time.Minute, d%time.Minute/time.Second)
	}
	return fmt.Sprintf("%d s", sec)
}

// temperature is a temperature in words, or "not known".
func temperature(c *float64) string {
	if c == nil {
		return "not known"
	}
	return fmt.Sprintf("%.1f °C", *c)
}

// bankText is the bank a unit says it runs from: 1 or 2; 3 and 5 are the volumes of an ACM7000's flash.
func bankText(n int) string {
	if n >= 3 {
		return fmt.Sprintf("volume %d", n)
	}
	return fmt.Sprint(n)
}
