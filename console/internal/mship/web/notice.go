// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"

	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/notice"
)

// The login notice: the text shown on the login page before anyone gives a name and a
// password (who may use this system, that it is watched). There is none until Root's
// administrators write one; it is kept in the database as notice.Check leaves it (plain
// ASCII, at most notice.MaxLen bytes and notice.MaxLines lines), so the rules are the
// units' own.

// notice is the login notice ("" for none).
func (s *Server) notice() string {
	var n string
	s.DB.View(func(v *store.View) { n = v.Meta().Notice })
	return n
}

func (s *Server) noticeView(w http.ResponseWriter, status int, me, text, errText string) {
	render(w, status, "notice.html", map[string]any{"Me": s.viewerOf(me), "Error": errText, "Notice": text,
		"Set": s.notice() != "", "MaxLen": notice.MaxLen, "MaxLines": notice.MaxLines})
}

func (s *Server) noticePage(w http.ResponseWriter, r *http.Request, me string) {
	s.noticeView(w, http.StatusOK, me, s.notice(), "")
}

// saveNotice keeps the notice written on the page; a blank one is no notice.
func (s *Server) saveNotice(w http.ResponseWriter, r *http.Request, me string) {
	if err := form(w, r); err != nil {
		s.noticeView(w, statusOf(err), me, s.notice(), err.Error())
		return
	}
	typed := r.PostFormValue("notice")
	text, err := SetNotice(s.saving(r), me, typed)
	if err != nil {
		s.noticeView(w, http.StatusBadRequest, me, typed, sentence(err.Error()))
		return
	}
	what := "the login notice set"
	if text == "" {
		what = "the login notice removed"
	}
	s.logf("web: %s (by %s from %s)", what, s.nameOf(me), addrOf(r))
	http.Redirect(w, r, "/notice", http.StatusSeeOther)
}

// SetNotice checks text and keeps it as the login notice (by is who changes it); it
// returns the text as kept, "" when the notice is gone.
func SetNotice(db *store.DB, by, text string) (string, error) {
	kept, err := notice.Check(text)
	if err != nil {
		return "", err
	}
	err = db.Update(by, func(tx *store.Tx) error {
		m := tx.Meta()
		m.Notice = kept
		return tx.Put(m)
	})
	return kept, err
}
