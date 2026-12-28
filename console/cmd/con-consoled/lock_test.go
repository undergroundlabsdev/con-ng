// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/auth"
)

// The commands that change the accounts, or put others in their place, wait for the
// service's change to be complete.
func TestCommandsWaitForTheService(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	cfg := config{state: dir}
	run := func(in string, args ...string) error { return command(cfg, args, strings.NewReader(in), io.Discard) }
	if err := run("a first password\n", "passwd", "root1"); err != nil {
		t.Fatal(err)
	}
	saved := filepath.Join(t.TempDir(), "saved.tar.gz")
	if err := run("", "settings-backup", saved); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][]string{{"passwd", "bob"}, {"role", "bob", "admin"}, {"keys", "bob"}, {"deluser", "bob"}, {"password-policy", "min-length", "9"}, {"settings-restore", saved}} {
		d, err := os.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		in := ""
		if c[0] == "passwd" {
			in = "another password\n"
		}
		go func() { done <- run(in, c...) }()
		select {
		case err := <-done:
			t.Errorf("%v did not wait (%v)", c, err)
			d.Close()
			continue
		case <-time.After(200 * time.Millisecond):
		}
		d.Close()
		if err := <-done; err != nil {
			t.Errorf("%v: %v", c, err)
		}
	}
}

// Who must stay an administrator is asked when the command's turn has come: the service may
// have changed it while the command waited.
func TestCommandsKeepTheRuleOfThen(t *testing.T) {
	for _, c := range [][]string{{"deluser", "bob"}, {"role", "bob", "user"}} {
		dir := t.TempDir()
		os.Chmod(dir, 0o700)
		cfg := config{state: dir}
		run := func(in string, args ...string) error { return command(cfg, args, strings.NewReader(in), io.Discard) }
		for _, args := range [][]string{{"passwd", "root1"}, {"passwd", "bob"}, {"role", "bob", "admin"}} {
			if err := run("a first password\n", args...); err != nil {
				t.Fatal(err)
			}
		}
		d, err := os.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- run("", c...) }()
		time.Sleep(200 * time.Millisecond)
		rule := auth.Rule{On: true, Level: "use", Ports: "all", Except: []string{"bob"}}
		if err := aaa.Save(filepath.Join(dir, aaa.File), aaa.Config{Mode: "radius", Servers: []string{"192.0.2.9:1812"}, Secret: "s3cret", TimeoutS: 1, Rights: &rule}); err != nil {
			t.Fatal(err)
		}
		d.Close()
		if err := <-done; err == nil || !strings.Contains(err.Error(), "last administrator who keeps") {
			t.Errorf("%v: %v", c, err)
		}
	}
}
