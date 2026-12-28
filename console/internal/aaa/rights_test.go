// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"con-ng/console/internal/auth"
)

func rule() *auth.Rule {
	r := auth.DefaultRule()
	r.On, r.Admin, r.Level, r.Except = true, true, "manage", []string{"keeper"}
	return &r
}

func TestRightsFromFilters(t *testing.T) {
	got, err := rightsFromFilters([]string{"std.ppp.in", "con-ng:role=user;use=1-3;watch=8;manage=101"})
	if want := (auth.Rights{Use: []int{1, 2, 3}, Watch: []int{8}, Manage: []int{101}}); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v %v", got, err)
	}
	if got, err := rightsFromFilters([]string{"con-ng:role=admin"}); err != nil || !got.Admin {
		t.Fatalf("%+v %v", got, err)
	}
	if got, err := rightsFromFilters([]string{"con-ng:use=4"}); err != nil || got.Admin || len(got.Use) != 1 {
		t.Fatalf("no role: %+v %v", got, err)
	}
	// Missing, malformed or unknown: nothing at all, even with an administrator's role in it.
	for _, f := range [][]string{
		nil, {""}, {"admin"}, {"con-ng"}, {"con-ng:"}, {"con-ng:role"}, {"con-ng:role="}, {"con-ng:role=root"}, {"con-ng:role=Admin"},
		{"con-ng:role=admin "}, {"con-ng: role=admin"}, {"CON-NG:role=admin"}, {"con-ng:role=admin;"}, {"con-ng:role=admin;role=admin"},
		{"con-ng:role=admin;use=99"}, {"con-ng:role=admin;use="}, {"con-ng:role=admin;level=3"}, {"con-ng:role=admin\x00"},
		{"con-ng:role=admin", "con-ng:role=admin"}, {"con-ng:role=admin", "con-ng:use=1"},
	} {
		if got, err := rightsFromFilters(f); err == nil || !reflect.DeepEqual(got, auth.Rights{}) {
			t.Errorf("%q: %+v %v", f, got, err)
		}
	}
}

func TestRightsFromArgs(t *testing.T) {
	got, err := rightsFromArgs([]string{"service=con-ng", "role*user", "use=1", "timeout*5"})
	if err != nil || !reflect.DeepEqual(got, auth.Rights{Use: []int{1}}) {
		t.Fatalf("%+v %v", got, err)
	}
	for _, a := range [][]string{nil, {"service=con-ng"}, {"service=shell", "role=admin"}, {"role=admin", "priv-lvl=15"}, {"role=admin", "x"}, {"role=admin", "role*admin"}} {
		if got, err := rightsFromArgs(a); err == nil || got.Admin {
			t.Errorf("%q: %+v %v", a, got, err)
		}
	}
}

func TestAuthorReply(t *testing.T) {
	good := append([]byte{1, 2, 0, 1, 0, 1, 1, 2}, "mdabb"...)
	if s, a, err := authorReply(good); err != nil || s != 1 || !reflect.DeepEqual(a, []string{"a", "bb"}) {
		t.Fatalf("%v %v %v", s, a, err)
	}
	for i := 0; i < len(good); i++ {
		if _, _, err := authorReply(good[:i]); err == nil {
			t.Errorf("cut to %d: taken", i)
		}
	}
	if _, _, err := authorReply(append(good, 0)); err == nil {
		t.Error("more after it: taken")
	}
	if _, _, err := authorReply([]byte{1, 255, 255, 255, 255, 255, 1, 1}); err == nil {
		t.Error("lengths past the end: taken")
	}
}

func TestRADIUSRights(t *testing.T) {
	ctx := context.Background()
	c := Config{Mode: "radius", Secret: "s3cret", TimeoutS: 1, Rights: rule()}
	c.Servers = []string{fakeRADIUS(t, "s3cret", true, "other", "con-ng:use=1-2")}
	if r := Check(ctx, c, "alice", "right", ""); !r.OK || r.RightsErr != nil || len(r.Rights.Use) != 2 {
		t.Fatalf("%+v", r)
	}
	if r := Check(ctx, c, "alice", "wrong", ""); r.OK || r.Rights.Use != nil {
		t.Fatalf("refused, with rights: %+v", r)
	}
	c.Servers = []string{fakeRADIUS(t, "s3cret", true)}
	if r := Check(ctx, c, "alice", "right", ""); !r.OK || r.RightsErr == nil {
		t.Fatalf("no Filter-Id: %+v", r)
	}
	c.Rights = nil
	if r := Check(ctx, c, "alice", "right", ""); !r.OK || r.RightsErr != nil {
		t.Fatalf("off: %+v", r)
	}
}

func TestTACACSRights(t *testing.T) {
	ctx := context.Background()
	c := Config{Mode: "tacacs", Secret: "k", TimeoutS: 1, Rights: rule()}
	for _, x := range []struct {
		status byte
		args   []string
		ok     bool
	}{
		{1, []string{"role=user", "use=3"}, true}, {2, []string{"use=3"}, true},
		{0x10, []string{"use=3"}, false}, {0x11, []string{"use=3"}, false}, {0x21, []string{"use=3"}, false}, {1, nil, false}, {1, []string{"use=0"}, false},
	} {
		c.Servers = []string{fakeTACACSRights(t, "k", x.status, x.args...)}
		r := Check(ctx, c, "alice", "right", "10.0.0.5")
		if !r.OK || (r.RightsErr == nil) != x.ok || x.ok != (len(r.Rights.Use) == 1) {
			t.Errorf("%+v: %+v", x, r)
		}
	}
}

func TestRightsSetting(t *testing.T) {
	good := Config{Mode: "radius", Servers: []string{"10.0.0.9:1812"}, Secret: "k", Rights: rule()}
	if err := good.Validate(); err != nil || good.Rule() == nil {
		t.Fatal(err)
	}
	c := good
	c.MAOptional = true
	if c.Validate() == nil {
		t.Error("rights from unsigned answers")
	}
	c = good
	c.Rights = &auth.Rule{On: true, Level: "use", Ports: "all"}
	if c.Validate() == nil {
		t.Error("nobody keeps the unit's own rights")
	}
	off := *rule()
	off.On = false
	c = good
	if c.Rights = &off; c.Rule() != nil {
		t.Error("a rule while off")
	}
	if c = good; c.Mode == "radius" {
		if c.Mode = "off"; c.Rule() != nil {
			t.Error("a rule with no server")
		}
	}
}

// The whole of a login: the server's rights, none when it says nothing it should, the
// unit's own when no server answers, and nothing changed while the setting is off.
func TestLoginGivesRights(t *testing.T) {
	dir := t.TempDir()
	users, _ := auth.OpenStore(filepath.Join(dir, "users.json"))
	users.Create("keeper", "local password", auth.RoleAdmin, nil, nil, false)
	users.Create("amy", "local password", auth.RoleAdmin, nil, nil, false)
	ch := &Checker{Users: users, Path: filepath.Join(dir, File)}
	answer := Result{Reached: true, OK: true, Server: "s:1", Rights: auth.Rights{Use: []int{2}}}
	ch.ask = func(context.Context, Config, string, string, string) Result { return answer }
	c := Config{Mode: "tacacs", Servers: []string{"s:1"}, Secret: "k"}
	login := func(name, pw string) (auth.User, bool, string) { return ch.Login(context.Background(), name, pw, "") }
	Save(ch.Path, c)
	if u, ok, _ := login("amy", "x"); !ok || u.Role != auth.RoleAdmin {
		t.Fatal("off: the rights changed")
	}
	c.Rights = rule()
	Save(ch.Path, c)
	if u, ok, _ := login("amy", "x"); !ok || u.Role != auth.RoleUser || u.Access(2) != auth.Use || u.Access(1) != auth.None {
		t.Fatalf("the server's rights: %+v", u)
	}
	if u, ok, _ := login("keeper", "x"); !ok || u.Role != auth.RoleAdmin {
		t.Fatal("the one who keeps the unit's rights")
	}
	// Rights beside an error are not taken.
	answer.RightsErr = errors.New("not\nunderstood")
	answer.Rights.Admin = true
	u, ok, how := login("amy", "x")
	if !ok || u.Role != auth.RoleUser || u.Access(2) != auth.None || !strings.Contains(how, "which gave no rights: not understood") {
		t.Fatalf("%+v %v %q", u, ok, how)
	}
	// A refusal changes nothing; nor does a wrong local password with the servers down.
	answer = Result{Reached: true}
	login("amy", "x")
	answer = Result{}
	login("amy", "wrong")
	if users.ServerRights("amy") != "none" {
		t.Fatal("a refused login changed the rights")
	}
	if u, ok, _ := login("amy", "local password"); !ok || u.Role != auth.RoleAdmin {
		t.Fatal("no server: the unit's own rights")
	}
}

// Rights just lost: the SSH server has already looked the account up, so it waits.
func TestPAMWaitsForTheAccounts(t *testing.T) {
	dir := t.TempDir()
	users, _ := auth.OpenStore(filepath.Join(dir, "users.json"))
	users.Create("keeper", "local password", auth.RoleAdmin, nil, nil, false)
	users.Create("amy", "local password", auth.RoleAdmin, nil, nil, false)
	c := Config{Mode: "tacacs", Servers: []string{"s:1"}, Secret: "k", Rights: rule()}
	Save(filepath.Join(dir, File), c)
	ch := &Checker{Users: users, Path: filepath.Join(dir, File), ask: func(context.Context, Config, string, string, string) Result {
		return Result{Reached: true, OK: true, Rights: auth.Rights{Use: []int{1}}}
	}}
	path := filepath.Join(dir, "p.sock")
	l, err := ListenPAM(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	wheel := make(chan bool, 1)
	wheel <- true
	in := func(string) bool { v := <-wheel; wheel <- v; return v }
	go (&PAMServer{Checker: ch, InWheel: in, peerUID: func(net.Conn) (uint32, error) { return 0, nil }}).Serve(l)
	if got := askPAM(t, path, "amy", "x", ""); got != "NO\n" {
		t.Fatalf("still in wheel: %q", got)
	}
	if got := askPAM(t, path, "keeper", "x", ""); got != "OK\n" {
		t.Fatalf("an administrator: %q", got)
	}
	<-wheel
	wheel <- false
	if got := askPAM(t, path, "amy", "x", ""); got != "OK\n" {
		t.Fatalf("the accounts written: %q", got)
	}
}
