// SPDX-License-Identifier: GPL-2.0-only

package store

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// A record that is changed is the one that was read, changed: one built anew in its place would lose
// the fields its writer does not know. Only what makes a new one builds it.
func TestRecordsAreNotBuiltAnew(t *testing.T) {
	creates := map[string]bool{
		"internal/mship/registry/registry.go Device": false,
		"internal/mship/web/users.go User":           false,
		"cmd/mothership/main.go User":                false, // the first administrator
	}
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"internal/mship", "cmd/mothership"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				lit, ok := n.(*ast.CompositeLit)
				if !ok || len(lit.Elts) == 0 {
					return true
				}
				name := ""
				switch x := lit.Type.(type) {
				case *ast.Ident:
					if f.Name.Name == "store" {
						name = x.Name
					}
				case *ast.SelectorExpr:
					if p, ok := x.X.(*ast.Ident); ok && p.Name == "store" {
						name = x.Sel.Name
					}
				}
				if name != "Device" && name != "User" && name != "Meta" {
					return true
				}
				at := filepath.ToSlash(rel) + " " + name
				if seen, ok := creates[at]; !ok || seen {
					t.Errorf("%s is built anew: change the one that was read, or add the place here if it makes a new one", at)
				} else {
					creates[at] = true
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for at, seen := range creates {
		if !seen {
			t.Errorf("%s: no such place any more", at)
		}
	}
}
