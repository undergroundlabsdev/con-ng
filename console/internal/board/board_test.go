// SPDX-License-Identifier: GPL-2.0-only

package board

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRead(t *testing.T) {
	if b, ok := Read(t.TempDir()); ok || b != (Board{}) {
		t.Errorf("an SLC has no such file, and %+v was read", b)
	}
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	write := func(s string) { os.WriteFile(filepath.Join(root, File), []byte(s), 0o644) }
	write("make=Opengear\nmodel=ACM7004-2\nports=4\nusb=yes\nerase=yes\nport1=yes\n")
	if b, ok := Read(root); !ok || b != (Board{"Opengear", "ACM7004-2", 4, true, true, true}) {
		t.Errorf("read %+v, %v", b, ok)
	}
	// Without a root it is the unit's, not one in the folder the command was called in.
	t.Chdir(root)
	want, wantOK := Read("/")
	if b, ok := Read(""); ok != wantOK || b != want {
		t.Errorf("without a root: read %+v, %v; want %+v, %v", b, ok, want, wantOK)
	}
	write("ports=4\n")
	if _, ok := Read(root); ok {
		t.Error("a file without a model names a board")
	}
}

func TestRunning(t *testing.T) {
	acm := "make=Opengear\nmodel=ACM7004-2\n"
	for name, c := range map[string]struct {
		board, flash, cmdline string
		want                  string
		n                     int
	}{
		"an SLC's bank 1":  {"", "", "console=ttyS0 x15.bank=1 quiet\n", Bank, 1},
		"an SLC's bank 2":  {"", "", "console=ttyS0 x15.bank=2\n", Bank, 2},
		"an SLC, not said": {"", "", "", Bank, 2},
		"volume 3":         {acm, "3\n", "ubi.mtd=ubi\n", Volume, 3},
		"volume 5":         {acm, "5\n", "ubi.mtd=ubi\n", Volume, 5},
		"a wrong mark":     {acm, "2\n", "", Volume, 0},
		"an empty mark":    {acm, "\n", "", Volume, 0},
		"from RAM":         {acm, "", "x15.bank=1\n", Volume, 0},
	} {
		root := t.TempDir()
		for file, text := range map[string]string{File: c.board, Flash: c.flash, "proc/cmdline": c.cmdline} {
			if text != "" {
				os.MkdirAll(filepath.Dir(filepath.Join(root, file)), 0o755)
				os.WriteFile(filepath.Join(root, file), []byte(text), 0o644)
			}
		}
		if what, n := Running(root); what != c.want || n != c.n {
			t.Errorf("%s: %s %d, want %s %d", name, what, n, c.want, c.n)
		}
	}
}

// The file in the image is one that Read takes.
func TestTheImagesFile(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	b, err := os.ReadFile("../../../br-external/board/opengear-acm7000/rootfs-overlay/etc/con-ng-board")
	if err != nil {
		t.Skip("not in the whole source tree")
	}
	os.WriteFile(filepath.Join(root, File), b, 0o644)
	if b, ok := Read(root); !ok || b.Ports != 4 || !b.USB || !b.Erase || !b.Port1 || b.Make == "" {
		t.Errorf("read %+v, %v", b, ok)
	}
	if here, slc := LogStore(root), LogStore(t.TempDir()); here != "log drive" || slc != "log card" {
		t.Errorf("the port logs are on the %s, on an SLC on the %s", here, slc)
	}
}
