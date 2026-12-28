// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/userdb"
)

// formError is a refusal to show on the form, with its HTTP status.
type formError struct {
	status int
	msg    string
}

func (e *formError) Error() string { return e.msg }

func badForm(msg string) error  { return &formError{http.StatusBadRequest, msg} }
func conflict(msg string) error { return &formError{http.StatusConflict, msg} }
func notFound(msg string) error { return &formError{http.StatusNotFound, msg} }

func statusOf(err error) int {
	var fe *formError
	if errors.As(err, &fe) {
		return fe.status
	}
	return http.StatusInternalServerError
}

const maxGroupName = 100

// keepsAWayIn refuses a change that would leave no user among Root's admins (mothership's
// administrators): nobody could manage mothership any more. Run it inside the Update, on
// the state after the change.
func keepsAWayIn(v *store.View) error {
	root := v.Meta().RootID
	for _, u := range v.Users() {
		if rights.LevelOn(v, u.ID, root) == rights.Admin {
			return nil
		}
	}
	return conflict("Refused: no user would be left among Root's administrators, and nobody could manage mothership any more.")
}

// cleanGroups checks that every group exists and drops repeats.
func cleanGroups(v *store.View, ids []string) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		if _, ok := v.Group(id); !ok {
			return nil, badForm("There is no such group.")
		}
		seen[id] = true
		out = append(out, id)
	}
	return out, nil
}

// CreateUser adds a user with a password and groups; TOTP starts off (the user may turn it
// on). It returns the new user's id.
func CreateUser(db *store.DB, by, name, password string, groups []string) (string, error) {
	if !validUserName(name) {
		return "", badForm("A user name is 1 to 32 of a-z, 0-9, _ and -, starting with a letter or _.")
	}
	hash, err := newHash(password)
	if err != nil {
		return "", err
	}
	u := store.User{ID: store.NewID(), Name: name, Hash: hash, LongPassword: true}
	err = db.Update(by, func(tx *store.Tx) error {
		if _, taken := tx.UserByName(name); taken {
			return badForm("There is already a user " + name + ".")
		}
		var err error
		if u.Groups, err = cleanGroups(&tx.View, groups); err != nil {
			return err
		}
		if err := userdb.Number(tx, &u); err != nil {
			return err
		}
		return tx.Put(u)
	})
	if err != nil {
		return "", err
	}
	return u.ID, nil
}

// newHash is the hash of a new password, on every way one is set: it has userdb.MinPassword
// characters or more, so whoever stores it notes it as long.
func newHash(password string) (string, error) {
	if password == "" {
		return "", badForm("The password is empty.")
	}
	if !userdb.LongEnough(password) {
		return "", badForm("The new password is shorter than " + strconv.Itoa(userdb.MinPassword) + " characters.")
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return "", badForm("The password cannot be used: " + err.Error() + ".")
	}
	return hash, nil
}

// RenameUser gives a user a new login name, checked as CreateUser checks it; the user's
// own name is no change and no refusal. Nothing else of the user changes: the caller ends
// the user's sessions and moves the count of failed logins (Server.EndUser, MoveLockout).
func RenameUser(db *store.DB, by, userID, name string) error {
	if !validUserName(name) {
		return badForm("A user name is 1 to 32 of a-z, 0-9, _ and -, starting with a letter or _.")
	}
	return db.Update(by, func(tx *store.Tx) error {
		u, ok := tx.User(userID)
		if !ok {
			return notFound("There is no such user.")
		}
		if other, taken := tx.UserByName(name); taken && other.ID != userID {
			return badForm("There is already a user " + name + ".")
		}
		u.Name = name
		return tx.Put(u)
	})
}

// SetPassword gives a user a new password, which is no longer the default one (MustChange
// is cleared). The user's sessions end (see Server.current).
func SetPassword(db *store.DB, by, userID, password string) error {
	hash, err := newHash(password)
	if err != nil {
		return err
	}
	return db.Update(by, func(tx *store.Tx) error {
		u, ok := tx.User(userID)
		if !ok {
			return notFound("There is no such user.")
		}
		u.Hash, u.MustChange, u.LongPassword = hash, false, true
		return tx.Put(u)
	})
}

// ResetTOTP turns a user's TOTP off (a lost phone): the user logs in with the password
// alone, and may turn it on again.
func ResetTOTP(db *store.DB, by, userID string) error {
	return db.Update(by, func(tx *store.Tx) error {
		u, ok := tx.User(userID)
		if !ok {
			return notFound("There is no such user.")
		}
		u.TOTPSecret, u.TOTPEnabled = nil, false
		return tx.Put(u)
	})
}

func deleteUser(db *store.DB, by, userID string) error {
	return db.Update(by, func(tx *store.Tx) error {
		if _, ok := tx.User(userID); !ok {
			return notFound("There is no such user.")
		}
		if err := tx.Delete(store.KindUser, userID); err != nil {
			return err
		}
		return keepsAWayIn(&tx.View)
	})
}

func setGroups(db *store.DB, by, userID string, groups []string) error {
	return db.Update(by, func(tx *store.Tx) error {
		u, ok := tx.User(userID)
		if !ok {
			return notFound("There is no such user.")
		}
		var err error
		if u.Groups, err = cleanGroups(&tx.View, groups); err != nil {
			return err
		}
		if err := tx.Put(u); err != nil {
			return err
		}
		return keepsAWayIn(&tx.View)
	})
}

// checkGroupName trims a group's name and checks it: 1 to 100 characters, no control
// characters, no other group of the same name (in any case).
func checkGroupName(v *store.View, id, name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > maxGroupName {
		return "", badForm("A group's name is 1 to 100 characters.")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", badForm("A group's name has no control characters.")
		}
	}
	for _, g := range v.Groups() {
		if g.ID != id && strings.EqualFold(g.Name, name) {
			return "", badForm("There is already a group " + g.Name + ".")
		}
	}
	return name, nil
}

func createGroup(db *store.DB, by, name string) error {
	return db.Update(by, func(tx *store.Tx) error {
		g := store.Group{ID: store.NewID()}
		var err error
		if g.Name, err = checkGroupName(&tx.View, g.ID, name); err != nil {
			return err
		}
		return tx.Put(g)
	})
}

func renameGroup(db *store.DB, by, id, name string) error {
	return db.Update(by, func(tx *store.Tx) error {
		g, ok := tx.Group(id)
		if !ok {
			return notFound("There is no such group.")
		}
		var err error
		if g.Name, err = checkGroupName(&tx.View, id, name); err != nil {
			return err
		}
		return tx.Put(g)
	})
}

// branchesUsing names the branches that list a group as admins, operators or viewers.
func branchesUsing(v *store.View, id string) []string {
	var names []string
	for _, b := range v.Branches() {
		for _, list := range [][]string{b.Admins, b.Operators, b.Viewers} {
			if has(list, id) {
				names = append(names, b.Name)
				break
			}
		}
	}
	return names
}

func has(list []string, id string) bool {
	for _, x := range list {
		if x == id {
			return true
		}
	}
	return false
}

// deleteGroup removes a group no branch uses, and takes it out of its members' lists.
func deleteGroup(db *store.DB, by, id string) error {
	return db.Update(by, func(tx *store.Tx) error {
		g, ok := tx.Group(id)
		if !ok {
			return notFound("There is no such group.")
		}
		if used := branchesUsing(&tx.View, id); len(used) > 0 {
			return conflict("The group " + g.Name + " is still used by: " + strings.Join(used, ", ") + ".")
		}
		for _, u := range tx.Users() {
			if !has(u.Groups, id) {
				continue
			}
			kept := []string{}
			for _, x := range u.Groups {
				if x != id {
					kept = append(kept, x)
				}
			}
			u.Groups = kept
			if err := tx.Put(u); err != nil {
				return err
			}
		}
		if err := tx.Delete(store.KindGroup, id); err != nil {
			return err
		}
		return keepsAWayIn(&tx.View)
	})
}

// --- The pages ---

type userRow struct {
	ID, Name string
	Groups   []string // ids
	Names    []string // the groups' names
	TOTP     bool
	Admin    bool     // one of Root's admins
	Units    []string // why not on units (userdb.OnUnits)
	Keys     []string // the SSH keys
}

type groupRow struct {
	ID, Name string
	Members  int
	UsedBy   []string // branch names
}

// adminView draws the users page (tab "users") or the groups page (tab "groups"), with an
// error from the last form if there is one.
func (s *Server) adminView(w http.ResponseWriter, status int, me, tab, errText string) {
	data := map[string]any{"Tab": tab, "Error": errText, "Me": s.viewerOf(me)}
	if tab == "users" {
		note := s.takeNote(me, usersNote)
		data["Notice"], data["NoteErr"] = note.notice, note.err
	}
	s.DB.View(func(v *store.View) {
		root := v.Meta().RootID
		groups := v.Groups()
		names := map[string]string{}
		for _, g := range groups {
			names[g.ID] = g.Name
		}
		var users []userRow
		members := map[string]int{}
		none, bare := 0, []string{}
		for _, u := range v.Users() {
			row := userRow{ID: u.ID, Name: u.Name, Groups: u.Groups, TOTP: u.TOTPEnabled,
				Admin: rights.LevelOn(v, u.ID, root) == rights.Admin}
			var no bool
			if row.Units, no = userdb.OnUnits(u); no {
				none++
			}
			if row.Admin && !u.TOTPEnabled {
				bare = append(bare, u.Name)
			}
			row.Keys = u.Keys
			for _, g := range u.Groups {
				members[g]++
				row.Names = append(row.Names, names[g])
			}
			sort.Strings(row.Names)
			users = append(users, row)
		}
		var rows []groupRow
		for _, g := range groups {
			rows = append(rows, groupRow{ID: g.ID, Name: g.Name, Members: members[g.ID], UsedBy: branchesUsing(v, g.ID)})
		}
		data["Users"], data["Groups"] = users, rows
		if tab == "users" {
			keys, held := s.waitingUnits(v)
			data["MoreUnits"] = max(len(keys)-waitingMost, 0) + max(len(held)-waitingMost, 0)
			data["HeldCount"] = count(len(held), "unit")
			data["Keys"], data["Held"] = keys[:min(len(keys), waitingMost)], held[:min(len(held), waitingMost)]
		}
		data["None"], data["Bare"], data["Min"] = none, strings.Join(bare, ", "), userdb.MinPassword
	})
	render(w, status, "users.html", data)
}

func (s *Server) usersPage(w http.ResponseWriter, r *http.Request, me string) {
	s.adminView(w, http.StatusOK, me, "users", "")
}

func (s *Server) groupsPage(w http.ResponseWriter, r *http.Request, me string) {
	s.adminView(w, http.StatusOK, me, "groups", "")
}

// done answers a form: back to the tab on success (and the change logged), the tab with the
// refusal otherwise.
func (s *Server) done(w http.ResponseWriter, r *http.Request, me, tab string, err error, what string) {
	if err != nil {
		s.adminView(w, statusOf(err), me, tab, err.Error())
		return
	}
	s.logf("web: %s (by %s from %s)", what, s.nameOf(me), addrOf(r))
	http.Redirect(w, r, "/"+tab, http.StatusSeeOther)
}

func (s *Server) nameOf(id string) string {
	name := id
	s.DB.View(func(v *store.View) {
		if u, ok := v.User(id); ok {
			name = u.Name
		}
	})
	return name
}

// form reads a form of at most 64 KiB.
func form(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		return badForm("The form cannot be read.")
	}
	return nil
}

// twice reads a password typed twice.
func twice(r *http.Request) (string, error) {
	p, again := r.PostFormValue("password"), r.PostFormValue("again")
	if p == "" {
		return "", badForm("The password is empty.")
	}
	if p != again {
		return "", badForm("The two passwords are not the same.")
	}
	return p, nil
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request, me string) {
	err := form(w, r)
	name := r.PostFormValue("name")
	var password string
	if err == nil {
		password, err = twice(r)
	}
	if err == nil {
		_, err = CreateUser(s.saving(r), me, name, password, r.PostForm["groups"])
	}
	s.done(w, r, me, "users", err, "user "+name+" created")
}

func (s *Server) renameUser(w http.ResponseWriter, r *http.Request, me string) {
	id := r.PathValue("id")
	old := s.nameOf(id)
	err := form(w, r)
	name := r.PostFormValue("name")
	if err == nil {
		err = RenameUser(s.saving(r), me, id, name)
	}
	if err == nil && name != old {
		s.EndUser(id)
		s.MoveLockout(old, name)
	}
	s.done(w, r, me, "users", err, "user "+old+" renamed to "+name)
}

func (s *Server) resetPassword(w http.ResponseWriter, r *http.Request, me string) {
	id := r.PathValue("id")
	err := form(w, r)
	var password string
	if err == nil {
		password, err = twice(r)
	}
	if err == nil {
		err = SetPassword(s.saving(r), me, id, password)
	}
	if err == nil {
		s.EndUser(id)
		s.ClearLockout(s.nameOf(id))
		u, offline, _ := s.reachesOf(id)
		s.setNote(me, usersNote, pageNote{notice: strings.TrimSpace("The password of " + u.Name + " is changed. " + stillThere(offline, oldPassword))})
	}
	s.done(w, r, me, "users", err, "password of "+s.nameOf(id)+" reset")
}

func (s *Server) resetTOTP(w http.ResponseWriter, r *http.Request, me string) {
	id := r.PathValue("id")
	name := s.nameOf(id)
	var err error
	if id == me {
		// One's own TOTP goes off on one's TOTP page, with the password and a code: a
		// session left open must not turn it off.
		err = badForm("Turn your own TOTP off on your TOTP page.")
	} else {
		err = ResetTOTP(s.saving(r), me, id)
	}
	if err == nil {
		s.EndUser(id)
	}
	s.done(w, r, me, "users", err, "TOTP of "+name+" turned off")
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, me string) {
	id := r.PathValue("id")
	name := s.nameOf(id)
	err := form(w, r)
	if err == nil && r.PostFormValue("confirm") != "yes" {
		err = badForm("Tick the box to confirm the deletion.")
	}
	_, offline, admin := s.reachesOf(id)
	if err == nil {
		err = deleteUser(s.saving(r), me, id)
	}
	if err == nil {
		s.EndUser(id)
		s.forgetLast(id)
		n := name + " is deleted. " + stillThere(offline, oldPerson)
		if len(admin) > 0 {
			n += " Look at the local users of these units, where " + name + " was an administrator and may have made some, or added keys: " + names(admin) + "."
		}
		s.setNote(me, usersNote, pageNote{notice: strings.TrimSpace(n)})
	}
	s.done(w, r, me, "users", err, "user "+name+" deleted")
}

func (s *Server) setGroups(w http.ResponseWriter, r *http.Request, me string) {
	id := r.PathValue("id")
	err := form(w, r)
	if err == nil {
		err = setGroups(s.saving(r), me, id, r.PostForm["groups"])
	}
	s.done(w, r, me, "users", err, "groups of "+s.nameOf(id)+" set")
}

func (s *Server) createGroup(w http.ResponseWriter, r *http.Request, me string) {
	err := form(w, r)
	name := strings.TrimSpace(r.PostFormValue("name"))
	if err == nil {
		err = createGroup(s.saving(r), me, name)
	}
	s.done(w, r, me, "groups", err, "group "+name+" created")
}

func (s *Server) renameGroup(w http.ResponseWriter, r *http.Request, me string) {
	err := form(w, r)
	name := strings.TrimSpace(r.PostFormValue("name"))
	if err == nil {
		err = renameGroup(s.saving(r), me, r.PathValue("id"), name)
	}
	s.done(w, r, me, "groups", err, "group renamed to "+name)
}

func (s *Server) deleteGroup(w http.ResponseWriter, r *http.Request, me string) {
	id := r.PathValue("id")
	var name string
	s.DB.View(func(v *store.View) {
		g, _ := v.Group(id)
		name = g.Name
	})
	s.done(w, r, me, "groups", deleteGroup(s.saving(r), me, id), "group "+name+" deleted")
}
