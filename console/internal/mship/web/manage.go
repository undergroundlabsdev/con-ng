// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"con-ng/console/internal/devices"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/tags"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portops"
)

// What those who manage a port do on mothership (design 5.2, 5.4): change its settings,
// disconnect a session, find its speed, acknowledge its alerts. Each is a POST from the
// port's settings page, one control request to the unit carrying the person's name at the
// level manage, and the unit's answer (or refusal) shown as it comes. Both mothership and
// the unit decide: mothership offers the actions to an administrator of the device's
// branch on a unit whose policy lets mothership manage, and checks that again on each POST;
// the unit checks its own policy. Everyone else sees the settings read-only.

// canManage says whether the person may manage the target's ports, or why not. The unit's
// policy is told first, as it is what a person cannot change.
func canManage(t portTarget, live registry.Live) (bool, string) {
	switch {
	case live.Hello == nil:
		return false, "the unit has not linked since mothership started"
	case !has(live.Hello.Can, "manage"):
		return false, notOffered
	}
	p, _ := unitPolicy(live.Hello)
	switch p.PortLevel() {
	case mpolicy.None:
		return false, noPorts
	case mpolicy.Watch:
		return false, "this unit's policy allows watch only"
	case mpolicy.Use:
		return false, "this unit's policy allows use only"
	}
	switch {
	case !live.Online:
		return false, "the unit is offline"
	case t.person < rights.Admin:
		return false, "only administrators of the device's branch change a port's settings"
	}
	return true, ""
}

// portForm is the port's settings as the form shows them (and as the person typed them).
type portForm struct {
	Name     string
	On       bool
	Baud     string
	DataBits string
	Parity   string
	StopBits string
	RTSCTS   bool
	Device   string
	SSH      bool
	SSHPort  string // "" for the default, 3000 + the port's number
	Idle     string
	Log      bool
	Alerts   string // one text a line
}

// formOfConfig is the form for settings the unit gave.
func formOfConfig(n int, c portcfg.Config) portForm {
	f := portForm{Name: c.Name, On: !c.Off, Baud: strconv.Itoa(c.Line.Baud), DataBits: strconv.Itoa(c.Line.DataBits),
		Parity: c.Line.Parity, StopBits: strconv.Itoa(c.Line.StopBits), RTSCTS: c.Line.RTSCTS, Device: c.Device,
		SSH: !c.SSHOff, Idle: strconv.Itoa(c.IdleMin), Log: !c.LogOff, Alerts: strings.Join(c.Alerts, "\n")}
	if c.SSHPort != 0 && c.SSHPort != portcfg.FirstSSHPort+n {
		f.SSHPort = strconv.Itoa(c.SSHPort)
	}
	return f
}

// formOfPort is the form for a port as the unit's list gave it (a person who may not
// manage it is shown that).
func formOfPort(p portops.Port) portForm {
	return formOfConfig(p.N, portcfg.Config{Name: p.Name, Off: p.Off, Line: p.Settings, SSHOff: p.SSHOff,
		SSHPort: p.SSHPort, LogOff: p.LogOff, Alerts: p.Alerts, IdleMin: p.IdleMin, Device: p.Device})
}

// postedPortForm reads the form as posted.
func postedPortForm(r *http.Request) portForm {
	v := r.PostFormValue
	return portForm{Name: v("name"), On: v("on") != "", Baud: v("baud"), DataBits: v("data_bits"), Parity: v("parity"),
		StopBits: v("stop_bits"), RTSCTS: v("flow") == "rtscts", Device: v("device"), SSH: v("ssh") != "",
		SSHPort: strings.TrimSpace(v("ssh_port")), Idle: strings.TrimSpace(v("idle")), Log: v("log") != "",
		Alerts: v("alerts")}
}

// number reads a whole number of the form; empty is 0 when empty is allowed.
func number(what, s string, empty bool) (int, error) {
	if s == "" && empty {
		return 0, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0, badForm(what + " must be a number.")
	}
	return n, nil
}

// config is the settings the form says. Whether they make sense is the unit's to say.
func (f portForm) config() (portcfg.Config, error) {
	c := portcfg.Config{Name: f.Name, Off: !f.On, SSHOff: !f.SSH, LogOff: !f.Log, Device: f.Device,
		Line: port.Settings{Parity: f.Parity, RTSCTS: f.RTSCTS}}
	var err error
	if c.Line.Baud, err = number("The speed", f.Baud, false); err != nil {
		return c, err
	}
	if c.Line.DataBits, err = number("The data bits", f.DataBits, false); err != nil {
		return c, err
	}
	if c.Line.StopBits, err = number("The stop bits", f.StopBits, false); err != nil {
		return c, err
	}
	if c.SSHPort, err = number("The TCP port", f.SSHPort, true); err != nil {
		return c, err
	}
	if c.IdleMin, err = number("The idle time", f.Idle, true); err != nil {
		return c, err
	}
	for _, l := range strings.Split(f.Alerts, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			c.Alerts = append(c.Alerts, l)
		}
	}
	return c, nil
}

// foundView is what Find speed gave, for the page.
type foundView struct {
	Best   string
	Probes []foundProbe
}

type foundProbe struct {
	Baud     int
	Bytes    int
	Readable string
	Sample   string
}

// portPageData is the port's settings page.
type portPageData struct {
	Me        viewer
	Title     string
	Device    store.Device
	N         int
	Ref       string // in addresses: the number, or "usb-ID"
	Called    string // "port 3", "USB-1"
	USB       bool   // a USB console: its TCP port is the unit's own page's
	Label     string
	Path      []crumb // the branches down to the unit's
	Open      string  // "open" or "watch": its terminal
	Tags      []chip
	Admin     bool // of the unit's branch: may set the tags
	ReadOnly  bool
	Why       string // why read-only
	Form      portForm
	Types     []devices.Type // the device types, and the port's own if mothership lacks it
	Bauds     []string       // the speeds, and the port's own if not among them
	Bare      bool           // only the refusal: the unit could not be asked, nothing is read again
	State     string
	Sessions  []portops.Attached
	Alerts    int
	LastAlert string
	Found     *foundView
	Notice    string
	Error     string
}

// what the page is told after an action: the notice or the refusal, and what was typed.
type pageNote struct {
	notice, err string
	found       *foundView
	posted      *portForm
	bare        bool // the link failed: the error, and what was typed, without asking again
}

// portPage draws the port's settings page with the given status. A manager's is from the
// unit's port-settings, anyone else's from its list of ports.
func (s *Server) portPage(w http.ResponseWriter, r *http.Request, status int, me string, t portTarget, note pageNote) {
	who := s.viewerOf(me)
	name := who.Name
	ok, why := canManage(t, s.Reg.Live(t.device.ID))
	d := portPageData{Me: who, Device: t.device, N: t.n, Ref: t.ref(), Called: t.called(), USB: t.usb != "", Label: t.called(), ReadOnly: !ok, Why: why,
		Notice: note.notice, Error: note.err, Found: note.found, Bare: note.bare}
	d.Open, d.Admin = openWord(t.offer.Level), t.person == rights.Admin
	s.DB.View(func(v *store.View) {
		d.Path = pathOf(v, t.device.Branch)
		if t.usb != "" {
			d.Tags = chipsOf(v, tags.USBTags(t.device, t.usb))
		} else {
			d.Tags = chipsOf(v, t.device.PortTags[t.n])
		}
	})
	var info portops.Port
	var form portForm
	if note.bare {
		// The link just failed: a second request would only make the person wait again.
		d.ReadOnly = true
		d.Why = "the unit could not be reached"
		if note.posted != nil {
			form, d.ReadOnly, d.Why = *note.posted, false, ""
		}
	} else if ok {
		rep, err := s.control(r.Context(), t.device.ID, link.Msg{Op: "port-settings", User: name, Level: mpolicy.Manage.String(), Port: t.n, USB: t.usb})
		if err == nil && rep.Error != "" {
			err = fmt.Errorf("%s", unitText(rep.Error))
		}
		var cfg portcfg.Config
		if err == nil {
			if err = json.Unmarshal(rep.Settings, &cfg); err == nil {
				err = json.Unmarshal(rep.PortInfo, &info)
			}
		}
		if err != nil {
			d.Error = joinText(d.Error, "The port's settings could not be read: "+err.Error())
			d.ReadOnly = true
			d.Why = "the unit's settings could not be read"
		} else {
			form = formOfConfig(t.n, cfg)
		}
	} else {
		ports, err := s.unitPorts(t.device.ID, name, t.offer.Level)
		var found bool
		if err == nil {
			if info, found = portByNumber(ports, t.n); found && t.usb != info.ID {
				found = false
			}
		}
		if err != nil || !found {
			if err == nil {
				err = fmt.Errorf("the unit has no %s", t.called())
			}
			d.Error = joinText(d.Error, "The port could not be read: "+err.Error())
		} else {
			form = formOfPort(info)
		}
	}
	if note.posted != nil {
		form = *note.posted
	}
	d.Form, d.State = form, info.State
	d.Types, d.Bauds = typesWith(form.Device), baudsWith(form.Baud)
	if info.Label != "" {
		d.Label = info.Label
	}
	d.Title = t.device.Name + " " + t.called()
	if !d.ReadOnly && !note.bare {
		d.Sessions, d.Alerts, d.LastAlert = info.Attached, info.Alert.Count, info.Alert.Last
	}
	render(w, status, "port.html", d)
}

// typesWith is the device types, with the port's own added when mothership does not know it
// (a unit of another version): saving must not change it unasked.
func typesWith(key string) []devices.Type {
	if _, ok := devices.Get(key); key == "" || ok {
		return devices.Types
	}
	return append(append([]devices.Type(nil), devices.Types...), devices.Type{Key: key, Label: key + " (not known to mothership)"})
}

// baudsWith is the speeds a port has, with the port's own added when it is not among them.
func baudsWith(baud string) []string {
	var out []string
	found := false
	for _, b := range port.Bauds() {
		out = append(out, strconv.Itoa(b))
		found = found || strconv.Itoa(b) == baud
	}
	if !found && baud != "" {
		out = append(out, baud)
	}
	return out
}

// control is Control for a request that ends when the person's request does (a closed tab
// does not leave the handler waiting out the unit's time).
func (s *Server) control(ctx context.Context, deviceID string, req link.Msg) (link.Msg, error) {
	type answer struct {
		rep link.Msg
		err error
	}
	ch := make(chan answer, 1)
	go func() {
		rep, err := s.Units.Control(deviceID, req)
		ch <- answer{rep, err}
	}()
	select {
	case a := <-ch:
		return a.rep, a.err
	case <-ctx.Done():
		return link.Msg{}, ctx.Err()
	}
}

// --- What a person is told after an action ---

// The result of an action is kept for the page it redirects to (post, redirect, get: a
// reload does not post the action again), for the person's next look at the port.
const flashLife = 2 * time.Minute

type flash struct {
	note pageNote
	at   time.Time
}

func flashKey(me string, t portTarget) string {
	return me + " " + t.device.ID + " " + t.ref()
}

func (s *Server) setFlash(me string, t portTarget, n pageNote) { s.setFlashKey(flashKey(me, t), n) }

// setFlashKey keeps what a page is to tell the person under a key of the page's own.
func (s *Server) setFlashKey(key string, n pageNote) {
	now := s.now()
	s.flashMu.Lock()
	defer s.flashMu.Unlock()
	if s.flashes == nil {
		s.flashes = map[string]flash{}
	}
	for k, f := range s.flashes {
		if now.Sub(f.at) > flashLife {
			delete(s.flashes, k)
		}
	}
	if len(s.flashes) < 256 {
		s.flashes[key] = flash{n, now}
	}
}

// takeFlash is the result waiting for the person at the port, once.
func (s *Server) takeFlash(me string, t portTarget) pageNote { return s.takeFlashKey(flashKey(me, t)) }

// takeFlashKey is what waits under a key, once.
func (s *Server) takeFlashKey(k string) pageNote {
	s.flashMu.Lock()
	defer s.flashMu.Unlock()
	f := s.flashes[k]
	delete(s.flashes, k)
	if s.now().Sub(f.at) > flashLife {
		return pageNote{}
	}
	return f.note
}

func joinText(a, b string) string {
	if a == "" {
		return b
	}
	return a + " " + b
}

// manageTarget finds the port the path names and checks the person may manage it, now (a
// page drawn a minute ago is no proof): 404 for what the person may not see, 403 with the
// reason otherwise, 503 when mothership reaches no unit.
func (s *Server) manageTarget(w http.ResponseWriter, r *http.Request, me string) (portTarget, bool) {
	t, ok := s.portGate(w, r, me)
	if !ok {
		return t, false
	}
	if ok, why := canManage(t, s.Reg.Live(t.device.ID)); !ok {
		http.Error(w, why, http.StatusForbidden)
		return t, false
	}
	return t, true
}

// portGate is what the settings page and each action need first: the port is one the person
// may see, the unit offers its ports to them, and mothership reaches units.
func (s *Server) portGate(w http.ResponseWriter, r *http.Request, me string) (portTarget, bool) {
	t, ok := s.targetOf(r, me)
	switch {
	case !ok:
		http.NotFound(w, r)
	case t.offer.Level == mpolicy.None:
		http.Error(w, t.offer.Why, http.StatusForbidden)
	case s.Units == nil:
		http.Error(w, "mothership reaches no unit", http.StatusServiceUnavailable)
	default:
		switch err := s.findTarget(&t, s.nameOf(me)); {
		case err == nil:
			return t, true
		case err.Error() == noUSB:
			http.Error(w, noUSB, http.StatusNotFound)
		default:
			http.Error(w, "The unit could not be asked: "+unitText(err.Error()), http.StatusBadGateway)
		}
	}
	return t, false
}

// settingsPage is GET /d/{id}/p/{n}/settings: the port's settings, to change for those who
// manage it, read-only for the others offered it.
func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request, me string) {
	t, ok := s.portGate(w, r, me)
	if !ok {
		return
	}
	s.portPage(w, r, http.StatusOK, me, t, s.takeFlash(me, t))
}

// act sends a manage request for the person and shows the unit's answer: on success the
// notice (and what the answer gave), on a refusal the unit's reason (escaped by the
// template: it is from the unit), logged either way as mothership's own record.
func (s *Server) act(w http.ResponseWriter, r *http.Request, me string, t portTarget, req link.Msg, did, ok, notice string, posted *portForm) {
	name := s.nameOf(me)
	req.User, req.Level, req.Port = name, mpolicy.Manage.String(), t.n
	req.USB = t.usb
	if !s.still(r) {
		return
	}
	rep, err := s.control(r.Context(), t.device.ID, req)
	switch {
	case err != nil:
		s.logf("web: %s could not %s on %s %s: %v (from %s)", name, did, t.device.Name, t.called(), err, addrOf(r))
		s.portPage(w, r, http.StatusBadGateway, me, t, pageNote{err: "The unit could not be asked: " + unitText(err.Error()), posted: posted, bare: true})
	case rep.Error != "":
		s.logf("web: %s refused on %s %s: %s: %q (from %s)", name, t.device.Name, t.called(), did, unitText(rep.Error), addrOf(r))
		s.portPage(w, r, http.StatusUnprocessableEntity, me, t, pageNote{err: "The unit refused: " + unitText(rep.Error), posted: posted})
	default:
		var found *foundView
		if req.Op == "findspeed" {
			found = foundOf(rep.Found)
		}
		s.logf("web: %s %s (from %s)", name, ok, addrOf(r))
		s.setFlash(me, t, pageNote{notice: notice, found: found})
		http.Redirect(w, r, fmt.Sprintf("/d/%s/p/%s/settings", t.device.ID, t.ref()), http.StatusSeeOther)
	}
}

// foundOf reads what the unit's find speed gave; nil if it is not what a unit gives.
func foundOf(raw json.RawMessage) *foundView {
	var f portops.Found
	if json.Unmarshal(raw, &f) != nil {
		return nil
	}
	v := &foundView{Best: "none of the speeds read as text"}
	if f.Best > 0 {
		v.Best = strconv.Itoa(f.Best)
	}
	for i, p := range f.Probes {
		if i == maxProbes {
			break
		}
		v.Probes = append(v.Probes, foundProbe{p.Baud, p.Bytes, fmt.Sprintf("%.0f%%", p.Readable*100), unitText(p.Sample)})
	}
	return v
}

// maxProbes bounds what is shown of a find speed answer.
const maxProbes = 32

// settingsNow asks the unit for the port's settings.
func (s *Server) settingsNow(r *http.Request, me string, t portTarget) (cfg portcfg.Config, err error) {
	rep, err := s.control(r.Context(), t.device.ID, link.Msg{Op: "port-settings", User: s.nameOf(me),
		Level: mpolicy.Manage.String(), Port: t.n, USB: t.usb})
	switch {
	case err != nil:
		return cfg, err
	case rep.Error != "":
		return cfg, errors.New(rep.Error)
	}
	return cfg, json.Unmarshal(rep.Settings, &cfg)
}

// saveSettings is POST /d/{id}/p/{n}/settings.
func (s *Server) saveSettings(w http.ResponseWriter, r *http.Request, me string) {
	t, ok := s.manageTarget(w, r, me)
	if !ok {
		return
	}
	var cfg portcfg.Config
	err := form(w, r)
	posted := postedPortForm(r)
	if err == nil {
		cfg, err = posted.config()
	}
	if err == nil && t.usb != "" {
		// Its TCP port is set on the unit alone: it stays as the unit has it.
		var now portcfg.Config
		if now, err = s.settingsNow(r, me, t); err != nil {
			err = badForm("The port's settings could not be read: " + unitText(err.Error()))
		}
		cfg.SSHOff, cfg.SSHPort = now.SSHOff, now.SSHPort
	}
	var raw []byte
	if err == nil {
		raw, err = json.Marshal(cfg)
	}
	if err == nil && len(raw) > portops.MaxSettings {
		err = badForm(fmt.Sprintf("The settings are too large (at most %d bytes).", portops.MaxSettings))
	}
	if err != nil {
		s.portPage(w, r, statusOf(err), me, t, pageNote{err: err.Error(), posted: &posted})
		return
	}
	req := link.Msg{Op: "port-set", Settings: raw}
	words := strings.TrimPrefix(portops.SettingsRecord(t.n, cfg), t.called()+" ")
	s.act(w, r, me, t, req, "save the settings",
		fmt.Sprintf("changed %s %s: %s", t.device.Name, t.called(), words), "The settings were saved.", &posted)
}

// disconnect is POST /d/{id}/p/{n}/disconnect: field session, a session's id from the list.
func (s *Server) disconnect(w http.ResponseWriter, r *http.Request, me string) {
	t, ok := s.manageTarget(w, r, me)
	if !ok {
		return
	}
	e := form(w, r)
	id, err := strconv.ParseUint(r.PostFormValue("session"), 10, 64)
	if e != nil || err != nil || id == 0 {
		http.Error(w, "no such session", http.StatusBadRequest)
		return
	}
	s.act(w, r, me, t, link.Msg{Op: "disconnect", Session: id}, "disconnect the session",
		fmt.Sprintf("disconnected session %d on %s %s", id, t.device.Name, t.called()), "The session was disconnected.", nil)
}

// findSpeed is POST /d/{id}/p/{n}/findspeed.
func (s *Server) findSpeed(w http.ResponseWriter, r *http.Request, me string) {
	t, ok := s.manageTarget(w, r, me)
	if !ok {
		return
	}
	s.act(w, r, me, t, link.Msg{Op: "findspeed"}, "find the speed",
		fmt.Sprintf("found %s %s's speed", t.device.Name, t.called()), "The speeds were tried; nothing was saved.", nil)
}

// ack is POST /d/{id}/p/{n}/ack: field seen, how many alerts the person was shown (at
// least 1: the unit takes 0 as all of them, those nobody was shown too). The unit's ack
// event then closes as many of its present run on mothership; the Alerts page acknowledges
// those of earlier runs.
func (s *Server) ack(w http.ResponseWriter, r *http.Request, me string) {
	t, ok := s.manageTarget(w, r, me)
	if !ok {
		return
	}
	e := form(w, r)
	seen, err := strconv.Atoi(r.PostFormValue("seen"))
	if e != nil || err != nil || seen < 1 || seen > 1<<20 {
		http.Error(w, "not a number of alerts shown", http.StatusBadRequest)
		return
	}
	s.act(w, r, me, t, link.Msg{Op: "ack", Seen: seen}, "acknowledge the alerts",
		fmt.Sprintf("acknowledged %s %s's alerts", t.device.Name, t.called()), "The alerts were acknowledged.", nil)
}
