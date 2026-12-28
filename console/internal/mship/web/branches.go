// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"errors"
	"net/http"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
)

// Managing a branch (its admins only): editing it (and moving it), making a sub-branch,
// deleting it, adding a device to it.

// refusal turns a refusal of rights into one to show on a form: 403 when the user lacks
// the rights, 400 otherwise. Other errors are kept as they are (500).
func refusal(err error) error {
	var fe *formError
	if err == nil || errors.As(err, &fe) {
		return err
	}
	rest, ok := strings.CutPrefix(err.Error(), "rights: ")
	if !ok {
		return err
	}
	status := http.StatusBadRequest
	if errors.Is(err, rights.ErrDenied) {
		status = http.StatusForbidden
	}
	return &formError{status, sentence(rest)}
}

// sentence starts a message with a capital and ends it with a full stop.
func sentence(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	s = string(unicode.ToUpper(r)) + s[n:]
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

// branchLevel is the user's level on a branch the user may see; false when the user may
// not see it (or it does not exist).
func (s *Server) branchLevel(me, id string) (rights.Level, bool) {
	var l rights.Level
	var ok bool
	s.DB.View(func(v *store.View) {
		sc := scopeOf(v, me)
		_, exists := v.Branch(id)
		ok, l = exists && sc.canView(id), sc.level[id]
	})
	return l, ok
}

// manages checks that the user may manage the branch, answering for the request if not:
// 404 for a branch the user may not see (as for one that does not exist), 403 for one the
// user may see but not manage.
func (s *Server) manages(w http.ResponseWriter, r *http.Request, me, id string) bool {
	l, ok := s.branchLevel(me, id)
	if !ok {
		http.NotFound(w, r)
		return false
	}
	if l < rights.Admin {
		http.Error(w, "this needs administrator rights on the branch", http.StatusForbidden)
		return false
	}
	return true
}

// branchForm is the edit form of a branch.
type branchForm struct {
	Name, Note, Color, Parent  string
	Admins, Operators, Viewers []string
}

func formOf(b store.Branch) branchForm {
	return branchForm{Name: b.Name, Note: b.Note, Color: b.Color, Parent: b.Parent,
		Admins: b.Admins, Operators: b.Operators, Viewers: b.Viewers}
}

func postedForm(r *http.Request) branchForm {
	return branchForm{Name: r.PostFormValue("name"), Note: r.PostFormValue("note"),
		Color: r.PostFormValue("color"), Parent: r.PostFormValue("parent"),
		Admins:    r.PostForm["admins"],
		Operators: r.PostForm["operators"], Viewers: r.PostForm["viewers"]}
}

// option is a branch to choose, by its path.
type option struct{ ID, Label string }

// saveBranch moves (if the parent changed) and edits a branch in one change. An edit of
// Root is refused if it would leave nobody among Root's admins (rights only sees that Root
// keeps an admin group, which may have no members); only Root's own lists make Root's
// admins, so no other branch's edit can.
func saveBranch(db *store.DB, by, id string, f branchForm) error {
	return refusal(db.Update(by, func(tx *store.Tx) error {
		old, ok := tx.Branch(id)
		if !ok {
			return notFound("There is no such branch.")
		}
		if f.Parent != "" && f.Parent != old.Parent {
			if err := rights.MoveBranchTx(tx, by, id, f.Parent); err != nil {
				return err
			}
		}
		// Pinned has no box: it does nothing now, and stays as it is stored.
		b := store.Branch{ID: id, Name: f.Name, Note: f.Note, Color: f.Color, Pinned: old.Pinned}
		var err error
		if b.Admins, err = cleanGroups(&tx.View, f.Admins); err != nil {
			return err
		}
		if b.Operators, err = cleanGroups(&tx.View, f.Operators); err != nil {
			return err
		}
		if b.Viewers, err = cleanGroups(&tx.View, f.Viewers); err != nil {
			return err
		}
		if err := rights.EditBranchTx(tx, by, b); err != nil {
			return err
		}
		if old.Parent == "" {
			return keepsAWayIn(&tx.View)
		}
		return nil
	}))
}

// editView draws a branch's management page, with the edit form as given (nil: as the
// branch stands) and an error from the last form if there is one.
func (s *Server) editView(w http.ResponseWriter, status int, me, id string, f *branchForm, errText string) {
	data := map[string]any{"Me": s.viewerOf(me), "ID": id, "Error": errText}
	found := false
	s.DB.View(func(v *store.View) {
		b, ok := v.Branch(id)
		if !ok {
			return
		}
		found = true
		sc := scopeOf(v, me)
		form := formOf(b)
		if f != nil {
			form = *f
		}
		data["Form"], data["Root"], data["Path"] = form, b.Parent == "", pathOf(v, id)
		data["Title"] = b.Name
		// The groups to pick from: all of them for Root's admins; for any other branch's
		// admin the groups they belong to and those already on this branch (so that nobody
		// learns the names of groups they have nothing to do with).
		groups := v.Groups()
		if rights.LevelOn(v, me, sc.root) != rights.Admin {
			mine := map[string]bool{}
			if u, ok := v.User(me); ok {
				for _, g := range u.Groups {
					mine[g] = true
				}
			}
			for _, l := range [][]string{b.Admins, b.Operators, b.Viewers} {
				for _, g := range l {
					mine[g] = true
				}
			}
			groups = slices.DeleteFunc(slices.Clone(groups), func(g store.Group) bool { return !mine[g.ID] })
		}
		data["Groups"] = groups

		// The parents it may go under: where the user is admin, not itself or beneath it;
		// and the one it has.
		var parents []option
		for _, o := range v.Branches() {
			beneath := false
			sc.up(o.ID, func(a string) { beneath = beneath || a == id })
			if o.ID == b.Parent || (!beneath && sc.level[o.ID] == rights.Admin) {
				parents = append(parents, option{o.ID, pathText(v, o.ID)})
			}
		}
		sort.Slice(parents, func(i, j int) bool { return parents[i].Label < parents[j].Label })
		data["Parents"] = parents

		// The groups it has from above, which it cannot take away.
		names := map[string]string{}
		for _, g := range v.Groups() {
			names[g.ID] = g.Name
		}
		above := map[string][]string{}
		seen := map[string]bool{}
		sc.up(b.Parent, func(a string) {
			p := sc.byID[a]
			for list, ids := range map[string][]string{"admins": p.Admins, "operators": p.Operators, "viewers": p.Viewers} {
				for _, g := range ids {
					if !seen[list+g] {
						seen[list+g] = true
						above[list] = append(above[list], names[g])
					}
				}
			}
		})
		for _, l := range above {
			sort.Strings(l)
		}
		data["Above"] = above
	})
	if !found { // deleted meanwhile
		http.Error(w, "404 page not found", http.StatusNotFound)
		return
	}
	render(w, status, "branch-edit.html", data)
}

func (s *Server) editPage(w http.ResponseWriter, r *http.Request, me string) {
	id := r.PathValue("id")
	if s.manages(w, r, me, id) {
		s.editView(w, http.StatusOK, me, id, nil, "")
	}
}

// changed answers a form of the management page: on to the page given on success (and the
// change logged), back to the management page with the refusal otherwise.
func (s *Server) changed(w http.ResponseWriter, r *http.Request, me, id string, f *branchForm, err error, what, to string) {
	if err != nil {
		s.editView(w, statusOf(err), me, id, f, err.Error())
		return
	}
	s.logf("web: %s (by %s from %s)", what, s.nameOf(me), addrOf(r))
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *Server) editBranch(w http.ResponseWriter, r *http.Request, me string) {
	id := r.PathValue("id")
	if !s.manages(w, r, me, id) {
		return
	}
	err := form(w, r)
	f := postedForm(r)
	if err == nil {
		err = saveBranch(s.saving(r), me, id, f)
	}
	s.changed(w, r, me, id, &f, err, "branch "+s.branchName(id)+" edited", "/b/"+id)
}

func (s *Server) newBranch(w http.ResponseWriter, r *http.Request, me string) {
	id := r.PathValue("id")
	if !s.manages(w, r, me, id) {
		return
	}
	err := form(w, r)
	name := strings.TrimSpace(r.PostFormValue("name"))
	if err == nil {
		color := defaultColor
		s.DB.View(func(v *store.View) {
			if p, ok := v.Branch(id); ok {
				color = safeColor(p.Color)
			}
		})
		_, err = rights.CreateBranch(s.saving(r), me, id, store.Branch{Name: name, Color: color})
		err = refusal(err)
	}
	s.changed(w, r, me, id, nil, err, "branch "+name+" made in "+s.branchName(id), "/b/"+id)
}

func (s *Server) deleteBranch(w http.ResponseWriter, r *http.Request, me string) {
	id := r.PathValue("id")
	if !s.manages(w, r, me, id) {
		return
	}
	var name, parent string
	s.DB.View(func(v *store.View) {
		b, _ := v.Branch(id)
		name, parent = b.Name, b.Parent
	})
	err := form(w, r)
	if err == nil && r.PostFormValue("confirm") != "yes" {
		err = badForm("Tick the box to confirm the deletion.")
	}
	if err == nil {
		err = refusal(rights.DeleteBranch(s.saving(r), me, id))
	}
	s.changed(w, r, me, id, nil, err, "branch "+name+" deleted", "/b/"+parent)
}

// JoinOpengear is said beside JoinCommand's line.
const JoinOpengear = "On an Opengear: log in as root and leave out doas."

// JoinCommand is the line a unit's administrator types to join it to mothership: the unit's
// con-mothership, run as root, takes con-uplink's join arguments in this order.
func JoinCommand(address, name, code, fingerprint string) string {
	return "doas con-mothership join " + address + " " + name + " " + code + " " + fingerprint
}

func (s *Server) branchName(id string) string {
	name := id
	s.DB.View(func(v *store.View) {
		if b, ok := v.Branch(id); ok {
			name = b.Name
		}
	})
	return name
}

// registryRefusal turns a refusal of the registry into one to show on a form, in plain
// words: 404 for a device or branch gone meanwhile, 409 for a name taken, 400 for a bad
// name. Other errors are kept as they are (500).
func registryRefusal(err error) error {
	switch {
	case errors.Is(err, registry.ErrNoDevice):
		return notFound("There is no such device (any more).")
	case errors.Is(err, registry.ErrNoBranch):
		return notFound("There is no such branch (any more).")
	case errors.Is(err, registry.ErrNameTaken):
		return conflict("There is already a device of that name.")
	case errors.Is(err, registry.ErrBadName):
		return badForm("A device name is 1 to 32 of a-z, 0-9, _ and -, starting with a letter or _.")
	}
	return err
}
