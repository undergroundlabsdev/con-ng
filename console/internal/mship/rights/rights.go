// SPDX-License-Identifier: GPL-2.0-only

// Package rights is the tree of branches under Root and who may do what on it. Users belong
// to groups; a branch lists the groups that are its admins, operators and viewers; a group's
// level on a branch holds on everything beneath it, and a branch can add groups but never
// take an inherited right away. All edits check the acting user's level first.
package rights

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"con-ng/console/internal/mship/store"
)

// Level is what a user may do on a branch. Phase 1 has no ports on mothership yet, so
// Viewer and Operator both mean "may see".
type Level int

const (
	None Level = iota
	Viewer
	Operator
	Admin
)

func (l Level) String() string {
	switch l {
	case Viewer:
		return "viewer"
	case Operator:
		return "operator"
	case Admin:
		return "admin"
	}
	return "none"
}

// ErrDenied is returned (wrapped) when the acting user lacks the Admin level an edit needs.
var ErrDenied = errors.New("rights: not allowed (administrator rights are needed)")

const (
	maxName = 100
	maxNote = 2000
	// maxDepth bounds every walk up the tree, so a damaged database cannot loop.
	maxDepth = 1000

	rootName  = "Root"
	rootColor = "#4a5262"
	adminName = "administrators"
)

var colorRE = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

func has(list []string, id string) bool {
	for _, x := range list {
		if x == id {
			return true
		}
	}
	return false
}

func hasAny(list, ids []string) bool {
	for _, id := range ids {
		if has(list, id) {
			return true
		}
	}
	return false
}

// own is the level the groups have through this branch's own lists.
func own(b store.Branch, groups []string) Level {
	switch {
	case hasAny(b.Admins, groups):
		return Admin
	case hasAny(b.Operators, groups):
		return Operator
	case hasAny(b.Viewers, groups):
		return Viewer
	}
	return None
}

// LevelOn is the highest level any of the user's groups has on the branch or any ancestor.
func LevelOn(v *store.View, userID, branchID string) Level {
	u, ok := v.User(userID)
	if !ok {
		return None
	}
	return levelFor(v.Branch, u.Groups, branchID)
}

// Tree is the branches of one look at the database, to ask for many levels without reading them
// from it each time.
type Tree map[string]store.Branch

// NewTree is the tree as v has it.
func NewTree(v *store.View) Tree {
	t := Tree{}
	for _, b := range v.Branches() {
		t[b.ID] = b
	}
	return t
}

// Level is LevelOn for somebody in these groups.
func (t Tree) Level(groups []string, branchID string) Level {
	return levelFor(func(id string) (store.Branch, bool) { b, ok := t[id]; return b, ok }, groups, branchID)
}

func levelFor(branch func(id string) (store.Branch, bool), groups []string, branchID string) Level {
	best := None
	id := branchID
	for i := 0; id != "" && i < maxDepth; i++ {
		b, ok := branch(id)
		if !ok {
			break
		}
		if l := own(b, groups); l > best {
			best = l
		}
		id = b.Parent
	}
	return best
}

// DeviceLevel is the level on the device's branch.
func DeviceLevel(v *store.View, userID, deviceID string) Level {
	d, ok := v.Device(deviceID)
	if !ok {
		return None
	}
	return LevelOn(v, userID, d.Branch)
}

// VisibleChildren lists the sub-branches and devices directly in a branch that the user may
// see. A branch is also shown when the user has a level on something beneath it, so the way
// to it can be walked.
func VisibleChildren(v *store.View, userID, branchID string) (branches []store.Branch, devices []store.Device) {
	u, ok := v.User(userID)
	if !ok {
		return nil, nil
	}
	all := v.Branches()
	children := map[string][]string{}
	byID := map[string]store.Branch{}
	for _, b := range all {
		byID[b.ID] = b
		children[b.Parent] = append(children[b.Parent], b.ID)
	}
	var seesBelow func(id string, depth int) bool
	seesBelow = func(id string, depth int) bool {
		if depth > maxDepth {
			return false
		}
		if levelFor(v.Branch, u.Groups, id) > None {
			return true
		}
		for _, c := range children[id] {
			if seesBelow(c, depth+1) {
				return true
			}
		}
		return false
	}
	for _, c := range children[branchID] {
		if seesBelow(c, 0) {
			branches = append(branches, byID[c])
		}
	}
	if levelFor(v.Branch, u.Groups, branchID) > None {
		for _, d := range v.Devices() {
			if d.Branch == branchID {
				devices = append(devices, d)
			}
		}
	}
	return branches, devices
}

// Path is the branch and its ancestors, Root first. It is empty for an unknown branch.
func Path(v *store.View, branchID string) []store.Branch {
	var rev []store.Branch
	id := branchID
	for i := 0; id != "" && i < maxDepth; i++ {
		b, ok := v.Branch(id)
		if !ok {
			return nil
		}
		rev = append(rev, b)
		id = b.Parent
	}
	out := make([]store.Branch, len(rev))
	for i, b := range rev {
		out[len(rev)-1-i] = b
	}
	return out
}

func isUnder(v *store.View, id, ancestor string) bool {
	cur := id
	for i := 0; cur != "" && i < maxDepth; i++ {
		if cur == ancestor {
			return true
		}
		b, ok := v.Branch(cur)
		if !ok {
			return false
		}
		cur = b.Parent
	}
	return false
}

func needAdmin(v *store.View, by, branchID, what string) error {
	if LevelOn(v, by, branchID) != Admin {
		return fmt.Errorf("%w: %s", ErrDenied, what)
	}
	return nil
}

func validate(v *store.View, b *store.Branch) error {
	b.Name = strings.TrimSpace(b.Name)
	if b.Name == "" {
		return errors.New("rights: a branch needs a name")
	}
	if utf8.RuneCountInString(b.Name) > maxName {
		return fmt.Errorf("rights: a branch name is at most %d characters", maxName)
	}
	for _, r := range b.Name {
		if unicode.IsControl(r) {
			return errors.New("rights: a branch name has no control characters")
		}
	}
	if utf8.RuneCountInString(b.Note) > maxNote {
		return fmt.Errorf("rights: a branch note is at most %d characters", maxNote)
	}
	if !colorRE.MatchString(b.Color) {
		return errors.New("rights: the colour must be #rrggbb")
	}
	b.Color = strings.ToLower(b.Color)
	for _, list := range [][]string{b.Admins, b.Operators, b.Viewers} {
		for _, g := range list {
			if _, ok := v.Group(g); !ok {
				return fmt.Errorf("rights: unknown group %q", g)
			}
		}
	}
	return nil
}

// CreateBranch adds a branch under parentID (Admin there needed). The id, and the parent,
// of b are ignored; the new id is returned.
func CreateBranch(db *store.DB, by, parentID string, b store.Branch) (id string, err error) {
	err = db.Update(by, func(tx *store.Tx) error {
		if _, ok := tx.Branch(parentID); !ok {
			return errors.New("rights: the parent branch does not exist")
		}
		if err := needAdmin(&tx.View, by, parentID, "create a branch here"); err != nil {
			return err
		}
		var err error
		id, err = AddBranchTx(tx, parentID, b)
		return err
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// AddBranchTx adds a branch under parentID as a part of a change the caller makes, checked
// as CreateBranch checks it but with no check of who acts: for mothership's own command
// line, whose user is trusted as Root's admins are. The id, and the parent, of b are
// ignored; the new id is returned.
func AddBranchTx(tx *store.Tx, parentID string, b store.Branch) (string, error) {
	if _, ok := tx.Branch(parentID); !ok {
		return "", errors.New("rights: the parent branch does not exist")
	}
	if err := validate(&tx.View, &b); err != nil {
		return "", err
	}
	b.ID, b.Parent = store.NewID(), parentID
	if err := tx.Put(b); err != nil {
		return "", err
	}
	return b.ID, nil
}

// EditBranch changes name, note, colour, pinned and the three group lists of the branch
// b.ID (Admin on it needed). Its place in the tree is not changed; see MoveBranch.
func EditBranch(db *store.DB, by string, b store.Branch) error {
	return db.Update(by, func(tx *store.Tx) error { return EditBranchTx(tx, by, b) })
}

// EditBranchTx is EditBranch as a part of a change the caller makes (with checks of its own
// in the same change).
func EditBranchTx(tx *store.Tx, by string, b store.Branch) error {
	old, ok := tx.Branch(b.ID)
	if !ok {
		return errors.New("rights: the branch does not exist")
	}
	if err := needAdmin(&tx.View, by, old.ID, "edit this branch"); err != nil {
		return err
	}
	if err := validate(&tx.View, &b); err != nil {
		return err
	}
	if old.Parent == "" && len(b.Admins) == 0 {
		return errors.New("rights: Root must keep at least one administrator group")
	}
	b.Parent = old.Parent
	return tx.Put(b)
}

// MoveBranch gives a branch a new parent (Admin on the branch and on the new parent needed).
// Root cannot move, and a branch cannot go under itself or one of its descendants.
func MoveBranch(db *store.DB, by, id, newParent string) error {
	return db.Update(by, func(tx *store.Tx) error { return MoveBranchTx(tx, by, id, newParent) })
}

// MoveBranchTx is MoveBranch as a part of a change the caller makes.
func MoveBranchTx(tx *store.Tx, by, id, newParent string) error {
	b, ok := tx.Branch(id)
	if !ok {
		return errors.New("rights: the branch does not exist")
	}
	if b.Parent == "" {
		return errors.New("rights: Root cannot be moved")
	}
	// The rights come before anything about the target: a missing branch and one the user
	// has no Admin on are refused alike (LevelOn of a missing branch is None).
	if err := needAdmin(&tx.View, by, id, "move this branch"); err != nil {
		return err
	}
	if err := needAdmin(&tx.View, by, newParent, "move a branch there"); err != nil {
		return err
	}
	if isUnder(&tx.View, newParent, id) {
		return errors.New("rights: a branch cannot go under itself or one of its own sub-branches")
	}
	b.Parent = newParent
	return tx.Put(b)
}

// DeleteBranch removes an empty branch (Admin on it needed); never Root. A branch that is
// a constellation's scope is not empty either.
func DeleteBranch(db *store.DB, by, id string) error {
	return db.Update(by, func(tx *store.Tx) error {
		b, ok := tx.Branch(id)
		if !ok {
			return errors.New("rights: the branch does not exist")
		}
		if b.Parent == "" {
			return errors.New("rights: Root cannot be deleted")
		}
		if err := needAdmin(&tx.View, by, id, "delete this branch"); err != nil {
			return err
		}
		for _, o := range tx.Branches() {
			if o.Parent == id {
				return errors.New("rights: the branch still has sub-branches")
			}
		}
		for _, d := range tx.Devices() {
			if d.Branch == id {
				return errors.New("rights: the branch still has devices")
			}
		}
		for _, c := range tx.Constellations() {
			if c.Scope == id {
				return fmt.Errorf("rights: the branch is the scope of the constellation %q", c.Name)
			}
		}
		return tx.Delete(store.KindBranch, id)
	})
}

// MoveDevice puts a device into another branch (Admin on its current branch and on the
// target needed).
func MoveDevice(db *store.DB, by, deviceID, branchID string) error {
	return db.Update(by, func(tx *store.Tx) error {
		d, ok := tx.Device(deviceID)
		if !ok {
			return errors.New("rights: the device does not exist")
		}
		// The rights come before the target's existence: see MoveBranchTx.
		if err := needAdmin(&tx.View, by, d.Branch, "move a device out of its branch"); err != nil {
			return err
		}
		if err := needAdmin(&tx.View, by, branchID, "move a device into this branch"); err != nil {
			return err
		}
		if _, ok := tx.Branch(branchID); !ok { // a guard: not reached while a missing branch gives None
			return errors.New("rights: the branch does not exist")
		}
		d.Branch = branchID
		return tx.Put(d)
	})
}

// Bootstrap creates Root and the group "administrators" (Root's admins) in a new database.
// It refuses if Root already exists.
func Bootstrap(db *store.DB) error {
	return db.Update("init", func(tx *store.Tx) error {
		m := tx.Meta()
		if m.RootID != "" {
			return errors.New("rights: the database already has a Root")
		}
		g := store.Group{ID: store.NewID(), Name: adminName}
		root := store.Branch{ID: store.NewID(), Name: rootName, Color: rootColor, Admins: []string{g.ID}}
		m.RootID = root.ID
		if m.Generation == 0 {
			m.Generation = 1
		}
		for _, r := range []any{g, root, m} {
			if err := tx.Put(r); err != nil {
				return err
			}
		}
		return nil
	})
}
