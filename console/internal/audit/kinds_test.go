// SPDX-License-Identifier: GPL-2.0-only

package audit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// Every kind has a limit in the second file, or a place among the exceptions; and those that
// have none are these.
func TestEveryKindHasALimit(t *testing.T) {
	free := []Kind{AdminChange, Reset, Restore, count}
	for k, r := range rules {
		limited := r.name != "" && r.bytes > 0 && r.slots > 0
		n := 0
		for _, is := range []bool{limited, r.free != "", r.never} {
			if is {
				n++
			}
		}
		if n != 1 || r.free != "" != slices.Contains(free, Kind(k)) {
			t.Errorf("kind %d: %+v", k, r)
		}
	}
	if rules[0].name != "other lines" {
		t.Error("a line whose kind was forgotten has no limit")
	}
}

// Whatever the kind with a limit, a user without rights pushes nothing out, and leaves room for
// the first line of others.
func TestLimitsByUser(t *testing.T) {
	for k, r := range rules {
		if r.name == "" {
			continue
		}
		a := newKeep(t, Size)
		a.Record(AdminChange, "admin", "", "user bob created")
		for range 3000 {
			a.record("bob", "", "x", true, Mark{}, Kind(k), "", "")
		}
		a.record("eve", "", "x", true, Mark{}, Kind(k), "", "")
		got := a.keep(t)
		if n := strings.Count(got, " bob - x\n"); n < 1 || r.each > 0 && n > r.each {
			t.Errorf("%s: %d lines of bob's", r.name, n)
		}
		for i := range 200 { // more users than are kept apart
			a.record(fmt.Sprintf("v%d", i), "", "x", true, Mark{}, Kind(k), "", "")
		}
		if !strings.Contains(got, "user bob created") || strings.Count(got, " eve - x\n") != 1 {
			t.Errorf("%s: a first line was not kept: %s", r.name, got)
		}
		all, n := a.keep(t), 0
		for _, l := range strings.SplitAfter(all, "\n") {
			if strings.HasSuffix(l, " - x\n") {
				n += len(l)
			}
		}
		if n > r.bytes {
			t.Errorf("%s: %d bytes a day", r.name, n)
		}
	}
}

// A week in which every account does all it can, all day, leaves the administrators' changes of
// the week.
func TestAWeekStays(t *testing.T) {
	a := newKeep(t, Size)
	step := 0 * time.Second
	a.now = func() time.Time { return a.at.Add(step) }
	const changes = 100
	for i := range 7 * 24 * 2 { // every half hour
		step = time.Duration(i) * 30 * time.Minute
		if i%(7*24*2/changes) == 0 {
			a.Record(AdminChange, "administrator", "192.0.2.1", fmt.Sprintf("user a-new-colleague changed: use 1-8, manage none, %d keys", i))
		}
		for u := range 40 {
			who, from := fmt.Sprintf("account-number-%d", u), fmt.Sprintf("2001:db8:1234:%x::1", (i*7+u)%0xffff)
			for k, r := range rules {
				if r.name != "" {
					a.record(who, from, "SSH password from "+from+" accepted (the unit's own password)", true, Mark{}, Kind(k),
						"by "+who+" from "+from, from)
				}
			}
		}
	}
	if n := strings.Count(a.all(t, "a-new-colleague"), "\n"); n < changes {
		t.Errorf("%d of %d changes are left", n, changes)
	}
}

// freeUses are the functions, but for the web's handlers of administrators' routes, that may
// write a line without a limit in the second file: each is reached only by an administrator,
// by root on the unit, or by a reset.
var freeUses = []string{
	"cmd/con-consoled/main.go command",               // root's programs for an administrator; con-power from the front panel too, but only when the unit does restart
	"cmd/con-consoled/main.go run",                   // the systems' and keys' changes: administrators' routes
	"cmd/con-consoled/panel.go event",                // a reset from the front panel
	"cmd/con-consoled/erasebutton.go event",          // a reset from the Erase button
	"cmd/con-consoled/panelcmd.go panelCommand",      // con-panel, as root
	"cmd/con-consoled/port1cmd.go port1Command",      // con-port1, as root
	"cmd/con-consoled/policy.go policyRecord",        // con-mothership policy, as root
	"cmd/con-consoled/users.go usersRecord",          // con-users, as root
	"internal/web/mothership.go putMothershipSwitch", // registered with s.admin for each switch
	"cmd/con-consoled/recovery.go recordRecovery",    // con-recovery, as root
	"internal/web/offbox.go offboxDone",              // of the off-box backup's handlers, all administrators'
	"internal/web/recovery.go changeRecovery",        // of putRecovery and putRecoveryKeys
	"internal/web/ups.go upsChange",                  // the UPS's setting, administrators' alone
	"internal/web/update.go startUpdate",             // of restartUpdate and startUpdateImage, administrators' alone
}

// What to do about a call the scan does not like.
const (
	noKind = "%s: name the line's kind in its call of %s: audit.AdminChange for what only an administrator or root " +
		"changes, audit.Other (a few a day for each user) if in doubt. For what may come in any number (sessions, " +
		"alerts, a device's doing) call Event instead. See type Kind in audit.go."
	noLimit = "%s adds lines without a limit (audit.%s) to the record's second file. If only an administrator, root " +
		"or a reset gets there, add %q to freeUses here; if not, use audit.Other or Event."
	noPlace = "(*Audit).%s is not known to this test. If it adds a line, decide in record() whether the second file " +
		"takes it, by its kind; if it takes a Kind, add it to takes in TestEveryCallHasItsKind; then add its name here."
)

// A new way to add a line is looked at too.
func TestEveryMethodKnown(t *testing.T) {
	known := []string{"Record", "TryRecord", "RecordMarked", "Event", "TryEvent", "RecordOnly", "Refused", "Login", "Change", "LogStop", "RestartRefused", // add lines
		"Count", "Close", "Unsaved"}
	for i, a := 0, reflect.TypeFor[*Audit](); i < a.NumMethod(); i++ {
		if name := a.Method(i).Name; !slices.Contains(known, name) {
			t.Errorf(noPlace, name)
		}
	}
}

// Every line that goes to the second file is given one of the kinds, and one without a limit
// only where an administrator, root or a reset writes it. What has a new place fails here
// until it is looked at.
func TestEveryCallHasItsKind(t *testing.T) {
	// the functions that take a kind, and the ones that pass theirs on
	takes := map[string]int{"Record": 0, "TryRecord": 0, "RecordMarked": 0, "Append": 1, "record": 1, "recordMarked": 1}
	names := []string{"Other", "OwnPassword", "AdminChange", "Reset", "Restore"}
	routes, err := os.ReadFile("../web/web.go")
	if err != nil {
		t.Fatal(err)
	}
	admins := func(where string) bool { // a handler whose route is for administrators
		name, ok := strings.CutPrefix(where, "internal/web/")
		return ok && regexp.MustCompile(`mux\.HandleFunc\(.*s\.admin(Long)?\(.*s\.`+name[strings.Index(name, " ")+1:]+`\)`).Match(routes)
	}
	calls := 0
	err = filepath.WalkDir("../..", func(path string, d fs.DirEntry, err error) error {
		rel, _ := filepath.Rel("../..", path)
		if err != nil || d.IsDir() && (rel == "vendor" || rel == "internal/audit" || rel == "internal/mship") {
			if err == nil {
				err = filepath.SkipDir
			}
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		uses := false
		for _, im := range file.Imports {
			uses = uses || im.Path.Value == `"con-ng/console/internal/audit"`
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || !uses {
				continue
			}
			where := rel + " " + fn.Name.Name
			ast.Inspect(fn, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CallExpr:
					f, ok := n.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					at, ok := takes[f.Sel.Name]
					if !ok || len(n.Args) <= at || f.Sel.Name == "Append" && fmt.Sprint(f.X) != "audit" ||
						f.Sel.Name == "record" && (rel == "internal/msock/msock.go" || rel == "internal/msock/usb.go" || rel == "internal/attach/signal.go") || // their own: Event
						rel == "internal/aaa/pam.go" || rel == "internal/offbox/offbox.go" { // callbacks
						return true
					}
					calls++
					switch arg := n.Args[at].(type) {
					case *ast.SelectorExpr:
						if fmt.Sprint(arg.X) != "audit" || !slices.Contains(names, arg.Sel.Name) {
							t.Errorf(noKind, where, f.Sel.Name)
						}
					case *ast.Ident:
						if arg.Name != "k" {
							t.Errorf(noKind, where, f.Sel.Name)
						}
					default:
						t.Errorf(noKind, where, f.Sel.Name)
					}
				case *ast.SelectorExpr:
					if fmt.Sprint(n.X) == "audit" && slices.Contains([]string{"AdminChange", "Reset", "Restore"}, n.Sel.Name) &&
						!slices.Contains(freeUses, where) && !admins(where) {
						t.Errorf(noLimit, where, n.Sel.Name, where)
					}
				}
				return true
			})
		}
		return nil
	})
	if err != nil || calls < 40 {
		t.Errorf("%d calls seen: %v", calls, err)
	}
}
