// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/auth"
)

func TestConfigValidate(t *testing.T) {
	good := Config{Mode: "tacacs", Servers: []string{"10.0.0.9:49", "[2001:db8::9]:49"}, Secret: "k3y", TimeoutS: 3}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (Config{Mode: "off"}).Validate(); err != nil {
		t.Fatalf("off: %v", err)
	}
	for name, c := range map[string]Config{
		"unknown mode":  {Mode: "ldap", Servers: []string{"a:1"}, Secret: "k"},
		"no server":     {Mode: "radius", Secret: "k"},
		"no port":       {Mode: "radius", Servers: []string{"10.0.0.9"}, Secret: "k"},
		"four servers":  {Mode: "radius", Servers: []string{"a:1", "b:1", "c:1", "d:1"}, Secret: "k"},
		"no secret":     {Mode: "radius", Servers: []string{"a:1"}},
		"a long wait":   {Mode: "radius", Servers: []string{"a:1"}, Secret: "k", TimeoutS: 60},
		"a line in one": {Mode: "radius", Servers: []string{"a:1\nb:2"}, Secret: "k"},
	} {
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadSaveKeepsItPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "aaa.json")
	c, err := Load(path)
	if err != nil || c.Mode != "off" {
		t.Fatalf("missing: %v %+v", err, c)
	}
	want := Config{Mode: "radius", Servers: []string{"10.0.0.9:1812"}, Secret: "s3cret", TimeoutS: 2}
	if err := Save(path, want); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	got, err := Load(path)
	if err != nil || got.Secret != "s3cret" || got.Servers[0] != "10.0.0.9:1812" {
		t.Fatalf("%v %+v", err, got)
	}
}

// The login decision: a server's answer is final; with none reachable, the unit's own
// password; a user the unit does not have is refused whatever a server says.
func TestCheckerLogin(t *testing.T) {
	dir := t.TempDir()
	users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	users.Create("alice", "local password", auth.RoleUser, nil, nil, false)
	var logged []string
	ch := &Checker{Users: users, Path: filepath.Join(dir, "aaa.json"), Log: func(s string) { logged = append(logged, s) }}
	server := Result{}
	ch.ask = func(_ context.Context, _ Config, user, pw, _ string) Result {
		r := server
		if r.Reached {
			r.OK = pw == "server password"
		}
		return r
	}
	ctx := context.Background()
	// Off: the unit's own password.
	if _, ok, _ := ch.Login(ctx, "alice", "local password", ""); !ok {
		t.Fatal("off: local password refused")
	}
	Save(ch.Path, Config{Mode: "tacacs", Servers: []string{"10.0.0.9:49"}, Secret: "k"})
	server = Result{Reached: true, Server: "10.0.0.9:49"}
	if _, ok, how := ch.Login(ctx, "alice", "server password", ""); !ok || !strings.Contains(how, "TACACS+") {
		t.Fatalf("the server's yes: %v %q", ok, how)
	}
	if _, ok, _ := ch.Login(ctx, "alice", "local password", ""); ok {
		t.Fatal("the server said no, the local password let in")
	}
	if _, ok, _ := ch.Login(ctx, "mallory", "server password", ""); ok {
		t.Fatal("a user the unit does not have")
	}
	server = Result{Reached: false, Message: "connection refused"}
	if _, ok, how := ch.Login(ctx, "alice", "local password", ""); !ok || !strings.Contains(how, "unit's own") {
		t.Fatalf("no server: local password: %v %q", ok, how)
	}
	if _, ok, _ := ch.Login(ctx, "alice", "server password", ""); ok {
		t.Fatal("no server: the server's password let in")
	}
	if !strings.Contains(strings.Join(logged, "\n"), "no TACACS+ server answered") {
		t.Fatalf("log %q", logged)
	}
}

// Too long for the protocol: a final no, not "no server answered" (which would let the
// unit's own password decide, and log the server as down).
func TestOverLongIsANo(t *testing.T) {
	for _, mode := range []string{"tacacs", "radius"} {
		r := Check(context.Background(), Config{Mode: mode, Servers: []string{"127.0.0.1:9"}, Secret: "k", TimeoutS: 1},
			"alice", strings.Repeat("x", 300), "")
		if r.OK || !r.Reached {
			t.Errorf("%s: %+v", mode, r)
		}
	}
}

// A name the unit does not have costs what a known one does: the server is asked for it
// too (and its answer thrown away), and no hash is computed for it.
func TestUnknownNameAsksTheServerToo(t *testing.T) {
	dir := t.TempDir()
	users, _ := auth.OpenStore(filepath.Join(dir, "users.json"))
	ch := &Checker{Users: users, Path: filepath.Join(dir, "aaa.json")}
	Save(ch.Path, Config{Mode: "radius", Servers: []string{"10.0.0.9:1812"}, Secret: "k"})
	asked := ""
	ch.ask = func(_ context.Context, _ Config, user, _, _ string) Result {
		asked = user
		return Result{Reached: true, OK: true}
	}
	if _, ok, _ := ch.Login(context.Background(), "mallory", "x", ""); ok || asked != "mallory" {
		t.Fatalf("ok %v, asked %q", ok, asked)
	}
}

// What a server says goes into the log as one printable line.
func TestServerTextIsCleaned(t *testing.T) {
	if got := clean("bad\nINJECTED line\x1b[2J"); strings.ContainsAny(got, "\n\x1b") {
		t.Fatalf("%q", got)
	}
}

// A login a server decided is marked so whether or not the server gives the rights too: the
// expiry of the unit's own password has no part in it.
func TestServerLoginIsOutside(t *testing.T) {
	for _, on := range []bool{false, true} {
		dir := t.TempDir()
		users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
		if err != nil {
			t.Fatal(err)
		}
		users.Create("root1", "local password", auth.RoleAdmin, nil, nil, false)
		users.Create("alice", "local password", auth.RoleUser, nil, nil, false)
		ch := &Checker{Users: users, Path: filepath.Join(dir, File)}
		c := Config{Mode: "tacacs", Servers: []string{"10.0.0.9:49"}, Secret: "k"}
		if on {
			c.Rights = &auth.Rule{On: true, Level: "use", Ports: "all", Except: []string{"root1"}}
		}
		if err := ch.Change(ch.Users, c); err != nil {
			t.Fatal(err)
		}
		ch.ask = func(context.Context, Config, string, string, string) Result { return Result{Reached: true, OK: true} }
		if u, ok, how := ch.Login(context.Background(), "alice", "x", ""); !ok || !u.Outside {
			t.Errorf("rights %v: %v, outside %v (%s)", on, ok, u.Outside, how)
		}
	}
}
