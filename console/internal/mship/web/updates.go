// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"cmp"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"con-ng/console/internal/mship/images"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/updates"
)

// The updates of units (package updates): administrators of a branch choose an image that is there
// and units of theirs. Starting, going on and a new window need the password again; ending does
// not. Everybody's times here are UTC, as on mothership's other pages.

const windowForm = "2006-01-02T15:04"

// scopeAdmin is what a person administers: whether anything, and Root.
func (s *Server) scopeAdmin(me string) (some, root bool) {
	s.DB.View(func(v *store.View) {
		some = anyBranchNeed(v, nil, me) == nil
		root = rights.LevelOn(v, me, v.Meta().RootID) == rights.Admin
	})
	return some, root
}

// jobUnit is a unit of a job as its page shows it.
type jobUnit struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	State string `json:"state"`
	Text  string `json:"text"`
	Bad   bool   `json:"bad"`
	Red   bool   `json:"red"`
}

// jobView is a job as a person may see it: the units on branches they administer.
type jobView struct {
	updates.Job
	Shown  []jobUnit
	Hidden int  // units on other people's branches
	Mine   bool // the person may steer it: who started it, and Root's admins; it shows no unit
}

func (s *Server) jobView(j updates.Job, me string) (jobView, bool) {
	_, root := s.scopeAdmin(me)
	out := jobView{Job: j, Mine: root || j.By == me}
	may := map[string]bool{}
	s.DB.View(func(v *store.View) {
		for _, u := range j.Units {
			may[u.Device] = root || rights.DeviceLevel(v, me, u.Device) == rights.Admin
		}
	})
	for _, u := range j.Units {
		if !may[u.Device] {
			out.Hidden++
			continue
		}
		out.Shown = append(out.Shown, s.jobUnit(&j, u))
	}
	return out, root || len(out.Shown) > 0
}

func (s *Server) jobUnit(j *updates.Job, u updates.Unit) jobUnit {
	out := jobUnit{ID: u.Device, Name: u.Name, Text: u.Text, Bad: u.Phase == updates.Failed, Red: u.Red}
	switch u.Phase {
	case updates.Waiting:
		out.State = "waiting for its turn"
	case updates.Sending:
		var all int64
		for _, p := range j.Parts {
			all += p.Size
		}
		out.State = "the image is sent"
		if n := s.Updates.Sent(u.Device); n > 0 && all > 0 {
			out.State += ": " + strconv.FormatInt(n*100/all, 10) + " %"
		}
	case updates.Ready:
		out.State = "it has the image and waits for its restart"
		if !j.Ended() && !j.InWindow(s.now()) {
			out.State = "it has the image and waits for the window"
		}
	case updates.AskedTrial:
		out.State = "it starts the new version from its drive, once (asked at " + stamp(u.At) + ")"
	case updates.TrialOK:
		out.State = "the new version has started well from its drive; the flash comes next"
	case updates.AskedFinal:
		out.State = "it restarts with the new version (asked at " + stamp(u.At) + ")"
	case updates.Done:
		out.State = "done: it runs the new version since " + stamp(u.At)
	case updates.Failed:
		out.State = "failed"
	case updates.NotDone:
		out.State = "not done"
	case updates.LeftOut:
		out.State = "left out"
	}
	if u.Late != "" {
		out.Text = strings.TrimPrefix(out.Text+"; "+u.Late, "; ")
	}
	if u.Red {
		out.Text = "DO NOT RESTART OR SWITCH OFF THIS UNIT: an image must be written to its flash first. " + out.Text
	}
	return out
}

// jobState is a job in a few words.
func (s *Server) jobState(j *updates.Job) string {
	now := s.now()
	switch {
	case j.Ended():
		return j.End
	case j.Stop != "":
		return "stopped: " + j.Stop
	case !now.Before(j.Until):
		return "the window has ended: it waits for a new one"
	case now.Before(j.From):
		return "under way; restarts begin at " + stamp(j.From)
	}
	return "under way"
}

func (s *Server) updatesPage(w http.ResponseWriter, r *http.Request, me string) {
	some, _ := s.scopeAdmin(me)
	if !some || s.Updates == nil {
		http.Error(w, "this needs administrator rights on a branch", http.StatusForbidden)
		return
	}
	type row struct {
		jobView
		State string
	}
	var rows []row
	busy := false
	for _, j := range s.Updates.Jobs() {
		busy = busy || !j.Ended()
		if v, ok := s.jobView(j, me); ok {
			rows = append(rows, row{v, s.jobState(&j)})
		}
	}
	render(w, http.StatusOK, "updates.html", map[string]any{"Me": s.viewerOf(me), "Title": "Updates", "Jobs": rows, "Busy": busy,
		"Images": s.Images.List()})
}

// choice is a unit on the page that starts an update.
type choice struct {
	ID, Name, Branch, Version string
	Why                       string // why it cannot be chosen
	Chosen, First             bool
}

func (s *Server) newUpdatePage(w http.ResponseWriter, r *http.Request, me string) {
	s.newUpdateView(w, r, http.StatusOK, me, r.FormValue("image"), "")
}

func (s *Server) newUpdateView(w http.ResponseWriter, r *http.Request, status int, me, image, errText string) {
	some, _ := s.scopeAdmin(me)
	if !some || s.Updates == nil {
		http.Error(w, "this needs administrator rights on a branch", http.StatusForbidden)
		return
	}
	im, err := s.Images.Get(image)
	if err != nil {
		http.Error(w, "there is no such image", http.StatusNotFound)
		return
	}
	var units []choice
	chosen := r.PostForm["unit"]
	s.DB.View(func(v *store.View) {
		for _, d := range v.Devices() {
			if rights.DeviceLevel(v, me, d.ID) == rights.Admin {
				units = append(units, choice{ID: d.ID, Name: d.Name, Branch: pathText(v, d.Branch), Chosen: slices.Contains(chosen, d.ID),
					First: r.PostFormValue("first") == d.ID})
			}
		}
	})
	for i := range units {
		live := s.Reg.Live(units[i].ID)
		units[i].Why = updates.Offered(live, im.Family)
		if live.Hello != nil {
			units[i].Version = live.Hello.Unit.Version
		}
	}
	slices.SortFunc(units, func(a, b choice) int {
		return cmp.Or(cmp.Compare(btoi(a.Why != ""), btoi(b.Why != "")), strings.Compare(a.Name, b.Name))
	})
	now := s.now().UTC()
	val := func(name, def string) string {
		if r.PostForm.Has(name) {
			return r.PostFormValue(name)
		}
		return def
	}
	render(w, status, "update-new.html", map[string]any{"Me": s.viewerOf(me), "Title": "Update units", "Image": im, "Units": units, "Error": errText,
		"Code": s.totpOn(me), "Now": stamp(now), "From": val("from", now.Format(windowForm)), "Until": val("until", now.Add(4*time.Hour).Format(windowForm)),
		"Settle": val("settle", "30"), "AtOnce": val("at_once", "1"), "MaxAtOnce": updates.MaxAtOnce, "Idle": !r.PostForm.Has("from") || r.PostFormValue("idle") == "yes",
		"IM4248": im.Family == images.IM42xx, "ACM7000": im.Family == images.ACM7000})
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// window reads the two times of a form.
func (s *Server) window(r *http.Request) (from, until time.Time, err error) {
	if from, err = time.Parse(windowForm, r.PostFormValue("from")); err == nil {
		until, err = time.Parse(windowForm, r.PostFormValue("until"))
	}
	if err != nil {
		return from, until, badForm("The window needs its two times, such as 2026-12-31T22:00 (UTC).")
	}
	return from, until, nil
}

func (s *Server) startUpdate(w http.ResponseWriter, r *http.Request, me string) {
	if s.Updates == nil {
		http.NotFound(w, r)
		return
	}
	err := form(w, r)
	image := r.PostFormValue("image")
	o := updates.Order{Image: image, By: me, ByName: s.nameOf(me), Idle: r.PostFormValue("idle") == "yes"}
	if err == nil {
		o.From, o.Until, err = s.window(r)
	}
	if err == nil {
		settle, err1 := strconv.Atoi(r.PostFormValue("settle"))
		atOnce, err2 := strconv.Atoi(r.PostFormValue("at_once"))
		if err1 != nil || err2 != nil || settle < 0 || settle > 1e6 {
			err = badForm("The minutes and the number of units are whole numbers.")
		}
		o.Settle, o.AtOnce = time.Duration(settle)*time.Minute, atOnce
	}
	if err == nil {
		// The first one first; without a choice, the first in the list.
		o.Units = slices.Clone(r.PostForm["unit"])
		if first := r.PostFormValue("first"); first != "" {
			i := slices.Index(o.Units, first)
			if i < 0 {
				err = badForm("The unit that goes first is not among those chosen.")
			} else {
				o.Units = append([]string{first}, slices.Delete(o.Units, i, i+1)...)
			}
		}
	}
	if err == nil && r.PostFormValue("confirm") != "yes" {
		err = badForm("Tick the box to say that you have read what can happen.")
	}
	if err == nil {
		err = s.confirmPerson(r, me, "an update")
	}
	if err != nil {
		s.newUpdateView(w, r, statusOf(err), me, image, err.Error())
		return
	}
	if !s.still(r) {
		return
	}
	id, err := s.Updates.Start(o)
	if err != nil {
		s.newUpdateView(w, r, http.StatusConflict, me, image, "The update was not started: "+err.Error()+".")
		return
	}
	http.Redirect(w, r, "/updates/"+id, http.StatusSeeOther)
}

func (s *Server) updatePage(w http.ResponseWriter, r *http.Request, me string) {
	s.updateView(w, r, http.StatusOK, me, "")
}

func (s *Server) updateView(w http.ResponseWriter, r *http.Request, status int, me, errText string) {
	v, ok := s.jobOf(r, me)
	if !ok {
		http.NotFound(w, r)
		return
	}
	now := s.now().UTC()
	render(w, status, "update.html", map[string]any{"Me": s.viewerOf(me), "Title": "Update to " + v.Label, "Job": v, "State": s.jobState(&v.Job),
		"Error": errText, "Code": s.totpOn(me), "Now": stamp(now), "From": now.Format(windowForm), "Until": now.Add(4 * time.Hour).Format(windowForm)})
}

func (s *Server) jobOf(r *http.Request, me string) (jobView, bool) {
	if s.Updates == nil {
		return jobView{}, false
	}
	j, ok := s.Updates.Job(r.PathValue("id"))
	if !ok {
		return jobView{}, false
	}
	return s.jobView(j, me)
}

// updateAPI is what the page of an update asks for every few seconds.
func (s *Server) updateAPI(w http.ResponseWriter, r *http.Request, me string) {
	v, ok := s.jobOf(r, me)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such update"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"state": s.jobState(&v.Job), "ended": v.Ended(), "stopped": v.Stop != "", "units": v.Shown})
}

// steer is the way to what ends, goes on with, or puts off an update.
func (s *Server) steer(w http.ResponseWriter, r *http.Request, me, what string, do func(id, name string) error) {
	v, ok := s.jobOf(r, me)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if !v.Mine {
		http.Error(w, "only who started the update, and Root's administrators, may do this", http.StatusForbidden)
		return
	}
	err := form(w, r)
	if err == nil && what != "" {
		err = s.confirmPerson(r, me, what)
	}
	if err != nil {
		s.updateView(w, r, statusOf(err), me, err.Error())
		return
	}
	if !s.still(r) {
		return
	}
	if err := do(v.ID, s.nameOf(me)); err != nil {
		s.updateView(w, r, http.StatusConflict, me, "This was not done: "+err.Error()+".")
		return
	}
	http.Redirect(w, r, "/updates/"+v.ID, http.StatusSeeOther)
}

func (s *Server) endUpdate(w http.ResponseWriter, r *http.Request, me string) {
	s.steer(w, r, me, "", func(id, name string) error { return s.Updates.End(id, name) })
}

func (s *Server) resumeUpdate(w http.ResponseWriter, r *http.Request, me string) {
	s.steer(w, r, me, "going on with an update", func(id, name string) error { return s.Updates.Resume(id, me, name) })
}

func (s *Server) moveWindow(w http.ResponseWriter, r *http.Request, me string) {
	s.steer(w, r, me, "a new window for an update", func(id, name string) error {
		from, until, err := s.window(r)
		if err != nil {
			return err
		}
		return s.Updates.SetWindow(id, me, name, from, until)
	})
}
