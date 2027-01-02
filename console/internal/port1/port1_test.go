// SPDX-License-Identifier: GPL-2.0-only

package port1

import (
	"os"
	"path/filepath"
	"testing"
)

// Off by default, on and off as written; anything else is off, and said.
func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, File)
	if on, err := Load(dir); on || err != nil {
		t.Errorf("no file: %v %v", on, err)
	}
	for _, want := range []bool{true, false} {
		os.WriteFile(path, Encode(want), 0o600)
		if on, err := Load(dir); on != want || err != nil {
			t.Errorf("%v: %v %v", want, on, err)
		}
	}
	for _, bad := range []string{"", "nope", "{\"console\": tr", "{\"console\":true}\n", "{\"console\": \"login\"}\n", "{\"console\": true}\nmore", "{\"console\": 1}\n"} {
		os.WriteFile(path, []byte(bad), 0o600)
		if on, err := Load(dir); on || err == nil {
			t.Errorf("%q: %v %v", bad, on, err)
		}
	}
	os.Remove(path)
	os.WriteFile(filepath.Join(dir, "else"), Encode(true), 0o600)
	os.Symlink("else", path)
	if on, err := Load(dir); on || err == nil {
		t.Errorf("a link: %v %v", on, err)
	}
}

func TestStart(t *testing.T) {
	root := t.TempDir()
	os.Mkdir(filepath.Join(root, "dev"), 0o755)
	if Now(root) || !RAM(root) {
		t.Error("nothing there: a system in RAM, its port 1 not made by the setting")
	}
	os.WriteFile(filepath.Join(root, flash), nil, 0o644)
	os.WriteFile(filepath.Join(root, Mark), nil, 0o644)
	if !Now(root) || RAM(root) {
		t.Error("the marks are not seen")
	}
}
