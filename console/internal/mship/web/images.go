// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/mship/images"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
)

// The con-ng images that units are updated with (package images), for Root's admins: put there
// from the browser, each part as the plain body of a request of its own, after a form with the
// person's password that says what will come.

// confirmPerson checks the password, and the code of a user with TOTP on, of the person logged in
// already: what follows can change the software of every unit. It counts as a login does, so that
// a stolen session cannot guess here.
func (s *Server) confirmPerson(r *http.Request, me, what string) error {
	name, addr := s.nameOf(me), addrOf(r)
	done, allowed := s.attempt(name, addr)
	if !allowed {
		s.logf("web: %s refused (locked out): %s from %s", what, name, addr)
		return &formError{http.StatusTooManyRequests, msgLocked}
	}
	defer s.checking(r)()
	var u store.User
	var ok bool
	s.DB.View(func(v *store.View) { u, ok = v.User(me) })
	ok = ok && auth.VerifyPassword(u.Hash, r.PostFormValue("password"))
	if ok && u.TOTPEnabled {
		ok = s.checkCode(u.ID, u.TOTPSecret, r.PostFormValue("code"))
	}
	if !ok {
		done(failed)
		s.logf("web: %s refused (wrong password or code): %s from %s", what, name, addr)
		return badForm("Wrong password or code: nothing was done.")
	}
	done(passed)
	return nil
}

// totpOn says whether a form has to ask for a code.
func (s *Server) totpOn(me string) (on bool) {
	s.DB.View(func(v *store.View) { u, _ := v.User(me); on = u.TOTPEnabled })
	return on
}

func (s *Server) imagesPage(w http.ResponseWriter, r *http.Request, me string) {
	s.imagesView(w, http.StatusOK, me, "")
}

func (s *Server) imagesView(w http.ResponseWriter, status int, me, errText string) {
	data := map[string]any{"Me": s.viewerOf(me), "Title": "Images", "Error": errText, "Code": s.totpOn(me),
		"MaxLabel": images.MaxLabel, "MaxImages": images.MaxImages}
	if s.Images == nil {
		http.Error(w, "this mothership keeps no images", http.StatusNotFound)
		return
	}
	type row struct {
		images.Image
		Used bool
	}
	var rows []row
	for _, im := range s.Images.List() {
		rows = append(rows, row{im, s.Updates != nil && s.Updates.Uses(im.ID)})
	}
	data["Images"] = rows
	render(w, status, "images.html", data)
}

// familyName is what a family of images is for, in words.
func familyName(f string) string {
	switch f {
	case images.SLC:
		return "SLC family"
	case images.IM42xx:
		return "IM4248"
	case images.ACM7000:
		return "ACM7004-2"
	}
	return f
}

// beginImage takes the form before an image; the answer has the id that its parts are sent to.
func (s *Server) beginImage(w http.ResponseWriter, r *http.Request, me string) {
	no := func(err error) { writeJSON(w, statusOf(err), map[string]string{"error": err.Error()}) }
	if s.Images == nil {
		no(notFound("This mothership keeps no images."))
		return
	}
	if err := form(w, r); err != nil {
		no(err)
		return
	}
	family, sizes := r.PostFormValue("family"), map[string]int64{}
	for _, k := range images.Kinds(family) {
		n, err := strconv.ParseInt(r.PostFormValue(k), 10, 64)
		if err != nil {
			no(badForm("The size of the " + k + " is missing."))
			return
		}
		sizes[k] = n
	}
	if err := s.confirmPerson(r, me, "an image"); err != nil {
		no(err)
		return
	}
	if !s.still(r) {
		return
	}
	id, err := s.Images.Begin(s.nameOf(me), family, r.PostFormValue("label"), r.PostFormValue("knows") == "yes", sizes)
	if err != nil {
		no(conflict("It was not taken: " + err.Error() + "."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "kinds": images.Kinds(family)})
}

// An upload may take its time, but not for ever: a minute with less than slowest bytes ends it.
const slowest = 16 << 10 * 60

var paceEvery = time.Minute

// paced reads an upload's body.
type paced struct {
	r     io.Reader
	ctl   *http.ResponseController
	since time.Time
	n     int64
}

var errSlow = errors.New("it came too slowly: at least 16 KB a second are needed")

func (p *paced) Read(b []byte) (int, error) {
	now := time.Now()
	if p.since.IsZero() || now.Sub(p.since) >= paceEvery {
		if !p.since.IsZero() && p.n < slowest {
			return 0, errSlow
		}
		p.since, p.n = now, 0
	}
	p.ctl.SetReadDeadline(p.since.Add(paceEvery + time.Second)) // (none in the tests' recorder)
	n, err := p.r.Read(b)
	p.n += int64(n)
	return n, err
}

// uploadImage takes one part of an image. The body is not taken in first, as a form's is: it goes
// to the disk as it comes. Who may not send it is refused before a byte of it is read, and looked
// at again before the image counts as there.
func (s *Server) uploadImage(w http.ResponseWriter, r *http.Request) {
	no := func(status int, text string) {
		w.Header().Set("Connection", "close") // the rest of the body is not wanted
		writeJSON(w, status, map[string]string{"error": text})
	}
	if !sameOrigin(r) {
		s.lone(r)
		no(http.StatusForbidden, "This must be sent from mothership's own pages.")
		return
	}
	se, ok := s.lookup(r, true)
	if !ok || se.half {
		s.lone(r)
		no(http.StatusUnauthorized, "not logged in")
		return
	}
	c, _ := r.Cookie(cookieName)
	p := &pending{route: route{need: rootNeed(rights.Admin), api: true}, s: s, r: r, cookie: c.Value, user: se.user}
	may := func() (err error) {
		s.DB.View(func(v *store.View) { _, err = p.look(v) })
		return err
	}
	if may() != nil {
		no(p.refused.status, p.refused.text)
		return
	}
	if s.Images == nil {
		no(http.StatusNotFound, "This mothership keeps no images.")
		return
	}
	id, kind := r.PathValue("id"), r.PathValue("kind")
	next, size, err := s.Images.Next(id)
	switch {
	case err != nil:
		no(http.StatusConflict, "It was not taken: "+err.Error()+".")
		return
	case next != kind || r.ContentLength != size:
		s.Images.Cancel(id)
		no(http.StatusBadRequest, "This is not the file that was announced.")
		return
	}
	ctl := http.NewResponseController(w)
	im, whole, err := s.Images.Put(id, kind, &paced{r: r.Body, ctl: ctl}, func() error {
		if s.lastMoment != nil {
			s.lastMoment()
		}
		return may()
	})
	ctl.SetReadDeadline(time.Now().Add(bodyWait))
	who := s.nameOf(se.user)
	if err != nil {
		s.logf("web: an image from %s (from %s) was not taken: %v", who, addrOf(r), err)
		if p.refused != nil {
			no(p.refused.status, p.refused.text)
			return
		}
		no(http.StatusBadRequest, "It was not taken: "+err.Error()+".")
		return
	}
	if whole {
		for _, part := range im.Parts {
			s.logf("web: %s (from %s) put the image %s there: %q, %s, %s, %d bytes, SHA-256 %s", who, addrOf(r), im.ID, im.Label, im.Family, part.Kind, part.Size, part.SHA256)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"whole": whole})
}

func (s *Server) removeImage(w http.ResponseWriter, r *http.Request, me string) {
	id := r.PathValue("id")
	if s.Images == nil {
		http.NotFound(w, r)
		return
	}
	im, err := s.Images.Get(id)
	if errors.Is(err, images.ErrNone) {
		http.NotFound(w, r)
		return
	}
	if err := form(w, r); err != nil {
		s.imagesView(w, statusOf(err), me, err.Error())
		return
	}
	if err := s.confirmPerson(r, me, "removing an image"); err != nil {
		s.imagesView(w, statusOf(err), me, err.Error())
		return
	}
	if !s.still(r) {
		return
	}
	if err := s.Images.Remove(id); err != nil {
		s.imagesView(w, http.StatusConflict, me, "The image was not removed: "+err.Error()+".")
		return
	}
	s.logf("web: %s (from %s) removed the image %s, %q", s.nameOf(me), addrOf(r), id, im.Label)
	http.Redirect(w, r, "/images", http.StatusSeeOther)
}
