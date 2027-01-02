// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/port1"
)

// acmRoot is a root folder of an ACM7004-2 that runs from its flash.
func acmRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"etc", "dev", "proc", "sys"} {
		os.Mkdir(filepath.Join(root, d), 0o755)
	}
	os.WriteFile(filepath.Join(root, "etc/con-ng-board"), []byte("make=Opengear\nmodel=ACM7004-2\nports=4\nerase=yes\nport1=yes\n"), 0o644)
	os.WriteFile(filepath.Join(root, "dev/con-ng-flash"), nil, 0o644)
	return root
}

func TestPort1Command(t *testing.T) {
	dir, root := t.TempDir(), acmRoot(t)
	os.Chmod(dir, 0o700)
	cfg := config{state: dir, root: root}
	t.Setenv("DOAS_USER", "alice")
	var msg bytes.Buffer
	run := func(typed string, args ...string) (string, error) {
		msg.Reset()
		err := command(cfg, append([]string{"port1"}, args...), strings.NewReader(typed), &msg)
		return msg.String(), err
	}
	is := func(want string) {
		t.Helper()
		if got, err := run(""); got != want || err != nil {
			t.Errorf("shown: %q %v, want %q", got, err, want)
		}
	}
	set := func() bool { on, _ := port1.Load(dir); return on }
	is("port 1 is a device port\n")
	for _, no := range []string{"", "no\n", "y\n"} {
		if got, err := run(no, "console"); err == nil || !strings.Contains(got, "gets that prompt as typed input") || set() {
			t.Errorf("answered %q: %q %v", no, got, err)
		}
	}
	if got, err := run("yes\n", "console"); err != nil || !set() || !strings.Contains(got, "from the next restart on") {
		t.Errorf("yes: %q %v", got, err)
	}
	if got, _ := audit.Tail(filepath.Join(dir, "audit.log"), 5, ""); !strings.HasSuffix(got, " alice - port 1 from the next restart on: the unit's own console (con-port1)\n") {
		t.Errorf("recorded: %q", got)
	}
	is("port 1 is a device port now, and the unit's own console after the next restart (con-power restart)\n")
	os.WriteFile(filepath.Join(root, port1.Mark), nil, 0o644) // the restart
	is("port 1 is the unit's own console\n")
	if _, err := run("", "device"); err != nil || set() {
		t.Errorf("device: %v", err)
	}
	for _, args := range [][]string{{"console", "-y"}, {"-y", "console"}} {
		run("", "device")
		if got, err := run("", args...); err != nil || !set() || !strings.Contains(got, "and stays so") {
			t.Errorf("%v: %q %v", args, got, err)
		}
	}
	for _, bad := range [][]string{{"on"}, {"-y"}, {"console", "x"}, {"device", "x"}, {"on", "-y"}, {"console", "-y", "x"}} {
		if _, err := run("yes\n", bad...); err == nil || !strings.Contains(err.Error(), "usage") {
			t.Errorf("%v: %v", bad, err)
		}
	}
	// Damaged: a device port, and said; set again it is whole.
	os.WriteFile(filepath.Join(dir, port1.File), []byte("nope"), 0o600)
	if got, _ := run(""); !strings.Contains(got, "could not be read") || !strings.Contains(got, "a device port after the next restart") {
		t.Errorf("damaged: %q", got)
	}
	run("", "device")
	if on, err := port1.Load(dir); on || err != nil {
		t.Errorf("set over a damaged one: %v %v", on, err)
	}
	// In RAM nothing is set; a unit without the setting says so.
	os.Remove(filepath.Join(root, "dev/con-ng-flash"))
	if got, err := run(""); err != nil || !strings.Contains(got, "runs from RAM") {
		t.Errorf("in RAM: %q %v", got, err)
	}
	if _, err := run("yes\n", "console"); err != port1.ErrRAM || set() {
		t.Errorf("in RAM: %v", err)
	}
	cfg.root = t.TempDir()
	if _, err := run("yes\n", "console"); err == nil || set() {
		t.Errorf("an SLC: %v", err)
	}
}

// The service takes port 1 as the console where the start made it so, and only there: without the start's
// mark, or on a unit that has no such setting, it is a port as ever. (What a port is then: hub's TestBeConsole,
// attach's TestRefusedConsole, web's TestPort1Shown.)
func TestPort1Service(t *testing.T) {
	for _, c := range []struct {
		name       string
		mark, unit bool
	}{{"console", true, true}, {"set, not restarted", false, true}, {"an SLC", true, false}} {
		t.Run(c.name, func(t *testing.T) {
			dir, root := stateDir(t, true), acmRoot(t)
			os.WriteFile(filepath.Join(dir, port1.File), port1.Encode(true), 0o600)
			if c.mark {
				os.WriteFile(filepath.Join(root, port1.Mark), []byte("ttyS0\n"), 0o644)
			}
			if !c.unit {
				os.Remove(filepath.Join(root, "etc/con-ng-board"))
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ready, done := make(chan string, 1), make(chan error, 1)
			var log bytes.Buffer // read once the service has ended
			cfg := config{state: dir, root: root, listen: "127.0.0.1:0", attachSocket: filepath.Join(dir, "attach.sock"), msockPath: filepath.Join(dir, "m.sock"), sim: true}
			go func() { done <- run(ctx, cfg, &log, ready) }()
			select {
			case <-ready:
			case err := <-done:
				t.Fatal(err)
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(log.String(), "port 1 is the unit's own console"); got != (c.mark && c.unit) {
				t.Errorf("port 1 the console: %v; log: %s", got, log.String())
			}
		})
	}
}

// SSH to port 1 as the console still has its listener, so that who comes there is told.
func TestPort1Listener(t *testing.T) {
	dir, root := stateDir(t, true), acmRoot(t)
	os.WriteFile(filepath.Join(root, port1.Mark), []byte("ttyS0\n"), 0o644)
	for i := range 4 {
		os.WriteFile(filepath.Join(root, "dev", "ttyM"+string(rune('0'+i))), nil, 0o600)
	}
	conf := filepath.Join(dir, "inetd.conf")
	var msg bytes.Buffer
	if err := listeners(config{state: dir, root: root, ports: filepath.Join(root, "dev/ttyM%d")}, conf, filepath.Join(dir, "gate"), &msg); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(conf); !strings.Contains(string(got), "\tssh-gate 1\n") || !strings.Contains(string(got), "\tssh-gate 4\n") {
		t.Errorf("the listeners: %s", got)
	}
}
