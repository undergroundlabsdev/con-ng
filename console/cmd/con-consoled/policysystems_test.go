// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/events"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/msock"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/systems"
)

// withMothershipSocket has the mothership socket made with its Systems set (offering) or
// not, for the test.
func withMothershipSocket(t *testing.T, offering bool) {
	t.Helper()
	was := mothershipSocket
	t.Cleanup(func() { mothershipSocket = was })
	mothershipSocket = func(hubs *portset.Set, ports *portcfg.Manager, state string, record *audit.Audit, ring *events.Ring, store *systems.Store, users *auth.Store) *msock.Server {
		s := was(hubs, ports, state, record, ring, store, users)
		if offering {
			s.Systems, s.SystemsPolicy = store, filepath.Join(state, mpolicy.SystemsFile)
		} else {
			s.Systems, s.SystemsPolicy = nil, ""
		}
		return s
	}
}

// The mothership socket refuses a serial port's SSH port that a system's listener uses (M1),
// from the store, or from the definitions on file when the store is broken.
func TestMothershipSocketChecksSystemsSSHPorts(t *testing.T) {
	dir := stateDir(t, false)
	st, err := systems.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Set(systems.Def{N: 101, Name: "core", Host: "192.0.2.1", TCPPort: 22, Username: "a", SSHPort: 4101}, "test"); err != nil {
		t.Fatal(err)
	}
	for _, store := range []*systems.Store{st, systems.Broken(errors.New("damaged secrets"))} {
		s := mothershipSocket(nil, nil, dir, nil, nil, store, nil)
		if s.SSHClash == nil {
			t.Fatal("no SSHClash")
		}
		if err := s.SSHClash(2, 4101); err == nil || err.Error() != "SSH to port 2 and NET-A would both be on TCP port 4101" {
			t.Errorf("store %v: %v", store.Err(), err)
		}
		if err := s.SSHClash(2, 3002); err != nil {
			t.Errorf("store %v, a free port: %v", store.Err(), err)
		}
	}
}

// From a restore until the service starts again the mothership's socket refuses everything.
func TestMothershipSocketFrozen(t *testing.T) {
	dir := stateDir(t, true)
	users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	s := mothershipSocket(nil, nil, dir, nil, nil, systems.Broken(nil), users)
	if s.Frozen == nil || s.Frozen() {
		t.Fatal("the socket does not ask, or is frozen from the start")
	}
	if users.Freeze(true); !s.Frozen() {
		t.Error("not frozen after a restore")
	}
}

// The unit offers its systems to a mothership exactly when its mothership socket has them.
func TestOffersSystemsFollowsTheSocket(t *testing.T) {
	if offersSystems(&msock.Server{}) {
		t.Error("a socket without Systems offers them")
	}
	if !offersSystems(&msock.Server{Systems: systems.Broken(nil)}) {
		t.Error("a socket with Systems does not offer them")
	}
}

// The service's offers (the page's Mothership tab), the setting's route and the socket's
// "offers" (what con-uplink asks) follow the mothership socket: none of it without its
// Systems, all of it with them (I3).
func TestServiceOffersSystemsFollowsTheSocket(t *testing.T) {
	for _, offering := range []bool{false, true} {
		withMothershipSocket(t, offering)
		dir := stateDir(t, true)
		admin := webAs(t, serve(t, dir), "admin", "a password")
		_, me := admin("GET", "/api/me", "")
		if strings.Contains(me, `"mship-systems"`) != offering || !strings.Contains(me, `"systems"`) {
			t.Errorf("offering %v: /api/me %s", offering, me)
		}
		st, body := admin("PUT", "/api/mothership/systems", `{"systems":"use"}`)
		if want := map[bool]int{false: http.StatusConflict, true: http.StatusOK}[offering]; st != want {
			t.Errorf("offering %v: PUT %d %s", offering, st, body)
		}
		if !offering && !strings.Contains(body, "this unit does not offer its systems to a mothership") {
			t.Errorf("not offering: %s", body)
		}
		c, err := net.Dial("unix", filepath.Join(dir, "mothership.sock"))
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte(`{"op":"offers"}` + "\n"))
		line, _ := bufio.NewReader(c).ReadString('\n')
		c.Close()
		if strings.Contains(line, `"systems":true`) != offering || !strings.Contains(line, `"ok":true`) {
			t.Errorf("offering %v: offers %s", offering, line)
		}
	}
}

// While the unit's mothership socket does not offer its systems, con-mothership policy
// systems VALUE says so and changes nothing; policy's list says so too (I3).
func TestPolicySystemsCommandNotOffered(t *testing.T) {
	withMothershipSocket(t, false)
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	cfg := config{state: dir}
	var msg bytes.Buffer
	err := command(cfg, []string{"policy", "systems", "use"}, nil, &msg)
	if err == nil || err.Error() != "this unit does not offer its systems to a mothership" {
		t.Errorf("policy systems use: %v (%s)", err, msg.String())
	}
	if _, err := os.Stat(filepath.Join(dir, mpolicy.SystemsFile)); !os.IsNotExist(err) {
		t.Errorf("the setting's file was written: %v", err)
	}
	msg.Reset()
	if err := command(cfg, []string{"policy"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg.String(), "systems none (this unit does not offer its systems to a mothership)") {
		t.Errorf("show:\n%s", msg.String())
	}
}

// con-mothership policy systems VALUE sets the defined systems' setting, in its own file
// (the policy's file is not touched); policy shows it with the rest; the usage names it.
func TestPolicySystemsCommand(t *testing.T) {
	withMothershipSocket(t, true)
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	cfg := config{state: dir}
	path := filepath.Join(dir, mpolicy.SystemsFile)
	var msg bytes.Buffer
	if err := command(cfg, []string{"policy"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg.String(), "systems none (not set: the default)") {
		t.Errorf("show, nothing set:\n%s", msg.String())
	}
	for _, v := range []string{"watch", "use", "manage", "none"} {
		msg.Reset()
		if err := command(cfg, []string{"policy", "systems", v}, nil, &msg); err != nil {
			t.Fatalf("%s: %v", v, err)
		}
		if got, err := mpolicy.LoadSystems(path); err != nil || got != v {
			t.Fatalf("%s: the file %q %v", v, got, err)
		}
		if !strings.Contains(msg.String(), "systems "+v) || !strings.Contains(msg.String(), "10 s") {
			t.Errorf("%s: said %q", v, msg.String())
		}
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the file: %v (%v)", fi, err)
	}
	if _, err := os.Stat(filepath.Join(dir, mpolicy.File)); err == nil {
		t.Error("the policy's own file was written")
	}
	command(cfg, []string{"policy", "systems", "use"}, nil, &msg)
	msg.Reset()
	command(cfg, []string{"policy"}, nil, &msg)
	if !strings.Contains(msg.String(), "systems use (set)") {
		t.Errorf("show: %s", msg.String())
	}
	if err := command(cfg, []string{"policy", "systems", "default"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if got, err := mpolicy.LoadSystems(path); err != nil || got != "" {
		t.Errorf("default: %q %v", got, err)
	}
	for _, args := range [][]string{{"policy", "systems", "all"}, {"policy", "systems", "Use"}} {
		if err := command(cfg, args, nil, &msg); err == nil {
			t.Errorf("%q: accepted", args)
		}
	}
	err := command(cfg, []string{"policy", "x"}, nil, &msg)
	if err == nil || !strings.Contains(err.Error(), "systems none|watch|use|manage|default") {
		t.Errorf("usage: %v", err)
	}
	// A damaged file is said; none is in force.
	os.WriteFile(path, []byte("{"), 0o600)
	msg.Reset()
	command(cfg, []string{"policy"}, nil, &msg)
	if !strings.Contains(msg.String(), "systems none") || !strings.Contains(msg.String(), "damaged") {
		t.Errorf("damaged: %s", msg.String())
	}
}
