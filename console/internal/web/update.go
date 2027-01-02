// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/flashimage"
	"con-ng/console/internal/mupdate"
	"con-ng/console/internal/sysupdate"
)

// The update (package sysupdate), for administrators: a kernel and a system image, each
// streamed to the bank not running with its SHA-256, then a restart into that bank. On an ACM7000 it is
// one image, and a volume of the flash.

// Updater is sysupdate.Client.
type Updater interface {
	State() sysupdate.State
	Write(ctx context.Context, kind, sha256, with string, size int64, image io.Reader, progress func(int64)) (sysupdate.Reply, error)
	Restart(ctx context.Context, oneSocket bool) (sysupdate.Reply, error)
	Back(ctx context.Context, oneSocket bool) (sysupdate.Reply, error)
	Startable(ctx context.Context) error
}

// withUpdate answers 404 on a unit that is not updated this way.
func (s *Server) withUpdate(h func(http.ResponseWriter, *http.Request, string)) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, user string) {
		if s.Update == nil {
			fail(w, http.StatusNotFound, "this unit is not updated from the web UI")
			return
		}
		h(w, r, user)
	}
}

// Updating is the one place for an update of the unit, for the mothership's too.
func (s *Server) Updating() *sysupdate.Place { return &s.updating }

// getUpdate answers how it stands: in the words of the one image (oneImage) on a unit that takes that.
func (s *Server) getUpdate(w http.ResponseWriter, r *http.Request, user string) {
	st := s.Update.State()
	if st.One {
		writeJSON(w, http.StatusOK, s.oneImage(st, false))
		return
	}
	var held *mupdate.Job
	if s.FromMothership != nil {
		held = s.FromMothership.Held()
	}
	writeJSON(w, http.StatusOK, struct {
		sysupdate.State
		Last       sysupdate.Progress `json:"last"`
		Mothership *mupdate.Job       `json:"mothership,omitempty"` // the update it brings, or the last one
	}{st, s.updating.Get(), held})
}

// oneImage is the state of a unit whose update is one image (an ACM7000), in the IM4248's words (its
// GET /api/update/image), with the volumes of the flash beside them: volume runs, target is written.
func (s *Server) oneImage(st sysupdate.State, restarting bool) map[string]any {
	last := s.updating.Get()
	v := map[string]any{"busy": "", "looking": false, "restarting": restarting, "size": last.Size, "sent": last.Sent,
		"booted": "flash", "flash": "con-ng", "flash_version": st.Version, "confirmed": st.Unsound == "", "refuse": st.Refuse,
		"volume": st.Running, "target": st.Target, "next": st.Next, "ready": nil, "error": last.Error}
	switch {
	case !last.Busy:
	case last.Kind == "restart":
		v["busy"] = "restart"
	case last.Sent < last.Size:
		v["busy"] = "send"
	default:
		v["busy"] = "check"
	}
	if st.Ready {
		v["ready"] = map[string]any{"version": st.Image.Version, "sha256": st.Image.SHA256, "size": st.Image.Size, "where": "flash"}
	}
	if s.FromMothership != nil {
		if held := s.FromMothership.Held(); held != nil {
			v["mothership"] = held
		}
	}
	return v
}

// getUpdateImage and startUpdateImage are for a unit whose update is one image.
func (s *Server) getUpdateImage(w http.ResponseWriter, r *http.Request, user string) {
	if !s.Update.State().One {
		fail(w, http.StatusNotFound, "this unit's update is a kernel and a system")
		return
	}
	s.getUpdate(w, r, user)
}

// startUpdateImage restarts the unit into the image that was written, if it is that one: {"sha256": HEX}.
func (s *Server) startUpdateImage(w http.ResponseWriter, r *http.Request, user string) {
	var q struct {
		SHA256 string `json:"sha256"`
	}
	if !decode(w, r, &q) {
		return
	}
	st := s.Update.State()
	switch {
	case !st.One:
		fail(w, http.StatusNotFound, "this unit's update is a kernel and a system")
		return
	case st.Ready && !st.Holds(q.SHA256, ""):
		fail(w, http.StatusConflict, "another image has been written meanwhile")
		return
	}
	if _, ok := s.startUpdate(w, r, user, st, false); ok {
		writeJSON(w, http.StatusOK, s.oneImage(st, true))
	}
}

// dropMothershipUpdate forgets the update that mothership brings, until its restart.
func (s *Server) dropMothershipUpdate(w http.ResponseWriter, r *http.Request, user string) {
	if s.FromMothership == nil {
		fail(w, http.StatusNotFound, "this unit is not updated from mothership")
		return
	}
	if err := s.FromMothership.DropHere(user); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	s.record(r, audit.AdminChange, user, "update: the one from mothership is dropped")
	s.getUpdate(w, r, user)
}

// putUpdate takes one image as the request's whole body, with its Content-Length:
// PUT /api/update/kernel?sha256=HEX&with=HEX (or rootfs); with is the SHA-256 of the other
// image of the same update, sent before or after it. PUT /api/update/image?sha256=HEX on a unit whose
// update is that alone.
func (s *Server) putUpdate(w http.ResponseWriter, r *http.Request, user string) {
	kind, sum, with := r.PathValue("kind"), r.URL.Query().Get("sha256"), r.URL.Query().Get("with")
	st := s.Update.State()
	limit := int64(sysupdate.MaxImage)
	if st.One {
		limit = flashimage.Max
	}
	switch {
	case st.One && kind != sysupdate.Image:
		fail(w, http.StatusNotFound, "no such image: this unit takes one image")
		return
	case !st.One && kind != sysupdate.Kernel && kind != sysupdate.Rootfs:
		fail(w, http.StatusNotFound, "no such image: kernel or rootfs")
		return
	case !sysupdate.ValidSHA256(sum):
		fail(w, http.StatusBadRequest, "sha256: the image's SHA-256 is needed, 64 hexadecimal digits in lower case")
		return
	case !st.One && !sysupdate.ValidSHA256(with):
		fail(w, http.StatusBadRequest, "with: the SHA-256 of the other image, kernel or system, of the same update is needed, 64 hexadecimal digits in lower case")
		return
	case r.ContentLength < 1:
		fail(w, http.StatusLengthRequired, "the image's size (Content-Length) is needed")
		return
	case r.ContentLength > limit:
		fail(w, http.StatusRequestEntityTooLarge, "the image is too big")
		return
	}
	if !s.updating.Begin(kind, r.ContentLength) {
		fail(w, http.StatusConflict, sysupdate.ErrBusy.Error())
		return
	}
	st = s.Update.State()
	if st.One {
		with = ""
	}
	if st.Refuse != "" { // before the image is taken; the helper and con-update look themselves
		s.updating.End("", errors.New(st.Refuse))
		fail(w, http.StatusConflict, st.Refuse)
		return
	}
	bank := st.Copy(st.Target)
	s.record(r, audit.AdminChange, user, fmt.Sprintf("update: writing the %s of %s, SHA-256 %s", kind, bank, sum))
	ctl := http.NewResponseController(w)
	defer ctl.SetReadDeadline(time.Time{})
	body := s.streaming(w, r, user, limit)
	rep, err := s.Update.Write(r.Context(), kind, sum, with, r.ContentLength, body, s.updating.Sent)
	if err == nil {
		err = body.err // nothing is taken that did not come whole
	}
	s.updating.End(rep.Text, err)
	if err != nil {
		s.record(r, audit.AdminChange, user, fmt.Sprintf("update: the %s of %s was not written: %v", kind, bank, err))
		if streamFailed(w, body.err) {
			return
		}
		fail(w, updateStatus(err), err.Error())
		return
	}
	s.record(r, audit.AdminChange, user, fmt.Sprintf("update: the %s of %s is written and verified", kind, bank))
	s.getUpdate(w, r, user)
}

func updateStatus(err error) int {
	if errors.Is(err, sysupdate.ErrBusy) {
		return http.StatusConflict
	}
	return http.StatusBadRequest
}

// getUpdateBack says whether the unit can go back to the other bank as it is: {bank, why}, why ""
// if it can.
func (s *Server) getUpdateBack(w http.ResponseWriter, r *http.Request, user string) {
	st := s.Update.State()
	why := st.Untouched()
	if why == "" {
		if err := s.Update.Startable(r.Context()); err != nil {
			why = err.Error()
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"bank": st.Target, "why": why})
}

// restartUpdate restarts the unit into the bank just written, or with ?back=1 into the other bank as
// it was when the unit started. ?one_socket=1 is the second yes, asked
// for when its system does not know that the two network sockets are joined.
func (s *Server) restartUpdate(w http.ResponseWriter, r *http.Request, user string) {
	if rep, ok := s.startUpdate(w, r, user, s.Update.State(), r.URL.Query().Get("back") == "1"); ok {
		writeJSON(w, http.StatusOK, map[string]any{"bank": rep.Bank, "text": rep.Text})
	}
}

// startUpdate does it; not ok: it has answered why not.
func (s *Server) startUpdate(w http.ResponseWriter, r *http.Request, user string, st sysupdate.State, back bool) (rep sysupdate.Reply, ok bool) {
	if why := st.Untouched(); back && why != "" {
		fail(w, http.StatusConflict, why)
		return
	}
	if !back && !st.Ready {
		fail(w, http.StatusConflict, st.First())
		return
	}
	if !s.updating.Begin("restart", 0) {
		fail(w, http.StatusConflict, sysupdate.ErrBusy.Error())
		return
	}
	one := r.URL.Query().Get("one_socket") == "1"
	s.record(r, audit.AdminChange, user, "update: "+map[bool]string{true: "back: "}[back]+"restart into "+st.Copy(st.Target)+map[bool]string{true: ", although its system runs one network socket alone"}[one])
	restart := s.Update.Restart
	if back {
		restart = s.Update.Back
	}
	rep, err := restart(r.Context(), one)
	s.updating.End(rep.Text, err)
	if err != nil {
		s.record(r, audit.AdminChange, user, fmt.Sprintf("update: no restart into %s: %v", st.Copy(st.Target), err))
		if rep.OneSocket {
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "one_socket": true})
			return
		}
		fail(w, updateStatus(err), err.Error())
		return
	}
	return rep, true
}
