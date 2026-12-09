// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/mpolicy"
)

// con-mothership policy: shown with what is in force; KEY VALUE sets one value, "default"
// unsets it; a key or a value that cannot be is refused and nothing is written.
func TestPolicyCommand(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	cfg := config{state: dir}
	path := filepath.Join(dir, mpolicy.File)
	var msg bytes.Buffer
	if err := command(cfg, []string{"policy"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"ports use (not set: the default)", "shell on (not set: the default; off while this unit reaches mothership over the Internet)",
		"updates off (not set: the default)", "restore off", "admin off"} {
		if !strings.Contains(msg.String(), w) {
			t.Errorf("show, nothing set: no %q in\n%s", w, msg.String())
		}
	}

	msg.Reset()
	if err := command(cfg, []string{"policy", "shell", "off"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if p, err := mpolicy.Load(path); err != nil || p != (mpolicy.Policy{Shell: "off"}) {
		t.Fatalf("after shell off: %+v (%v)", p, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the file: %v (%v)", fi, err)
	}
	if !strings.Contains(msg.String(), "shell off") || !strings.Contains(msg.String(), "10 s") {
		t.Errorf("said %q", msg.String())
	}
	command(cfg, []string{"policy", "ports", "manage"}, nil, &msg)
	msg.Reset()
	command(cfg, []string{"policy"}, nil, &msg)
	if !strings.Contains(msg.String(), "shell off (set)") || !strings.Contains(msg.String(), "ports manage (set)") {
		t.Errorf("show: %s", msg.String())
	}

	// default unsets
	if err := command(cfg, []string{"policy", "shell", "default"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if p, _ := mpolicy.Load(path); p != (mpolicy.Policy{Ports: "manage"}) {
		t.Fatalf("after shell default: %+v", p)
	}

	for _, args := range [][]string{{"policy", "ports", "all"}, {"policy", "reboot", "on"}, {"policy", "shell"}, {"policy", "shell", "on", "off"}} {
		if err := command(cfg, args, nil, &msg); err == nil {
			t.Errorf("%q: accepted", args)
		}
	}
	if p, _ := mpolicy.Load(path); p != (mpolicy.Policy{Ports: "manage"}) {
		t.Fatalf("after refused commands: %+v", p)
	}

	// a damaged file: shown as such, the closed policy in force; a change starts from it
	os.WriteFile(path, []byte("{damaged"), 0o600)
	msg.Reset()
	if err := command(cfg, []string{"policy"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg.String(), "damaged") || !strings.Contains(msg.String(), "ports none") {
		t.Errorf("show, damaged: %s", msg.String())
	}
	if err := command(cfg, []string{"policy", "ports", "watch"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	want := mpolicy.Closed()
	want.Ports = "watch"
	if p, err := mpolicy.Load(path); err != nil || p != want {
		t.Fatalf("a change over a damaged file: %+v (%v)", p, err)
	}
}

// Run without root (an administrator without doas), the policy's file cannot be read: that
// is not damage. The command says it needs root, lists nothing, sets nothing and fails; a
// file that really is damaged (not JSON, not a plain file) is still called so.
func TestPolicyCommandNeedsRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	dir := t.TempDir()
	cfg := config{state: dir}
	path := filepath.Join(dir, mpolicy.File)
	if err := mpolicy.Save(path, mpolicy.Policy{Ports: "manage"}); err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o000) // the service account's directory, as another account sees it
	defer os.Chmod(dir, 0o700)
	for _, args := range [][]string{{"policy"}, {"policy", "ports", "watch"}} {
		var msg bytes.Buffer
		err := command(cfg, args, nil, &msg)
		if err == nil || !strings.Contains(err.Error(), "doas con-mothership policy") {
			t.Errorf("%q: %v, want an error saying to use doas", args, err)
		}
		if out := msg.String(); strings.Contains(out, "damaged") || strings.Contains(out, "ports") {
			t.Errorf("%q said %q", args, out)
		}
	}
	os.Chmod(dir, 0o700)
	if p, err := mpolicy.Load(path); err != nil || p != (mpolicy.Policy{Ports: "manage"}) {
		t.Fatalf("the file after: %+v (%v)", p, err)
	}

	// not a plain file: damaged
	os.Remove(path)
	os.Mkdir(path, 0o700)
	var msg bytes.Buffer
	if err := command(cfg, []string{"policy"}, nil, &msg); err != nil || !strings.Contains(msg.String(), "damaged") {
		t.Errorf("a directory in the file's place: %v, %q", err, msg.String())
	}
}
