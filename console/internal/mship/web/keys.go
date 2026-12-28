// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/userdb"
	"con-ng/console/internal/pushed"
)

// The SSH keys that a user logs in with on units (the design of the users given to units, section 2).
// Mothership itself takes none.

// keyRow is a key as a page shows it: OpenSSH's fingerprint tells which one it is.
type keyRow struct{ Type, Fingerprint string }

func keyRows(keys []string) []keyRow {
	var rows []keyRow
	for _, k := range keys {
		kind, data, _ := strings.Cut(k, " ")
		blob, _ := base64.StdEncoding.DecodeString(data)
		sum := sha256.Sum256(blob)
		rows = append(rows, keyRow{kind, "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])})
	}
	return rows
}

// keysView draws one's own page; text is what the form shows (after a refusal what was typed).
func (s *Server) keysView(w http.ResponseWriter, status int, se session, text, errText string, saved bool) {
	var u store.User
	still := ""
	s.DB.View(func(v *store.View) {
		u, _ = v.User(se.user)
		if saved {
			offline, _ := s.reaches(v, u)
			still = stillThere(offline, oldKeys)
		}
	})
	if errText == "" {
		text = strings.Join(u.Keys, "\n")
	}
	render(w, status, "keys.html", map[string]any{"Name": u.Name, "Rows": keyRows(u.Keys), "Text": text, "Most": pushed.MostKeys,
		"Error": errText, "Saved": saved, "Still": still})
}

// keysPage is GET /keys.
func (s *Server) keysPage(w http.ResponseWriter, r *http.Request, se session) {
	if mustRefuse(w, r, se) {
		return
	}
	s.keysView(w, http.StatusOK, se, "", "", r.URL.Query().Has("saved"))
}

// changeKeys is POST /keys: one's own keys, all of them, with the password again, counted as a login
// is: a key is a lasting way in, and an open browser must not be enough to add one.
func (s *Server) changeKeys(w http.ResponseWriter, r *http.Request, se session) {
	text := r.PostFormValue("keys")
	keys, err := userdb.CleanKeys(text)
	if err != nil {
		s.keysView(w, http.StatusBadRequest, se, text, err.Error(), false)
		return
	}
	addr := addrOf(r)
	done, allowed := s.attempt(se.name, addr)
	if !allowed {
		s.logf("SSH keys: change refused (locked out): %s from %s", se.name, addr)
		s.keysView(w, http.StatusTooManyRequests, se, text, msgLocked, false)
		return
	}
	var u store.User
	var ok bool
	s.DB.View(func(v *store.View) { u, ok = v.User(se.user) })
	if !ok || !auth.VerifyPassword(u.Hash, r.PostFormValue("password")) {
		done(failed)
		s.logf("SSH keys: change refused (wrong password): %s from %s", se.name, addr)
		s.keysView(w, http.StatusUnauthorized, se, text, "The password is wrong.", false)
		return
	}
	done(passed)
	if err := SetKeys(s.saving(r), se.user, se.user, keys); err != nil {
		s.keysView(w, statusOf(err), se, text, err.Error(), false)
		return
	}
	s.logf("web: %s set their SSH keys: %s (from %s)", u.Name, keyList(keys), addr)
	http.Redirect(w, r, "/keys?saved", http.StatusSeeOther)
}

// SetKeys gives a user these SSH keys (userdb.CleanKeys) in the place of all there were.
func SetKeys(db *store.DB, by, userID string, keys []string) error {
	return db.Update(by, func(tx *store.Tx) error {
		u, ok := tx.User(userID)
		if !ok {
			return notFound("There is no such user.")
		}
		u.Keys = keys
		return tx.Put(u)
	})
}

// setKeys is POST /users/{id}/keys: an administrator sets another's keys, as the password; never
// the own ones.
func (s *Server) setKeys(w http.ResponseWriter, r *http.Request, me string) {
	id := r.PathValue("id")
	err := form(w, r)
	if err == nil && id == me {
		// One's own go in on one's own page, with the password: a session left open must not add one.
		err = badForm("Set your own keys on your SSH keys page.")
	}
	var keys []string
	if err == nil {
		if keys, err = userdb.CleanKeys(r.PostFormValue("keys")); err != nil {
			err = badForm(err.Error())
		}
	}
	if err == nil {
		err = SetKeys(s.saving(r), me, id, keys)
	}
	if err == nil {
		u, offline, _ := s.reachesOf(id)
		s.setNote(me, usersNote, pageNote{notice: strings.TrimSpace("The SSH keys of " + u.Name + " are set. " + stillThere(offline, oldKeys))})
	}
	s.done(w, r, me, "users", err, "SSH keys of "+s.nameOf(id)+" set: "+keyList(keys))
}

// keyList is the keys for the log.
func keyList(keys []string) string {
	if len(keys) == 0 {
		return "none"
	}
	var b strings.Builder
	for i, k := range keyRows(keys) {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %s", k.Type, k.Fingerprint)
	}
	return b.String()
}
