// SPDX-License-Identifier: GPL-2.0-only

package msock

import (
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/mpolicy"
)

// restartRig is a unit that has joined a mothership, both settings as given.
func restartRig(t *testing.T, on bool, admin string, answer error) (f *fixture, asked *[]string) {
	t.Helper()
	asked = &[]string{}
	f = setupWith(t, func(s *Server) {
		dir := filepath.Dir(s.Policy)
		s.Switches = dir
		os.WriteFile(filepath.Join(dir, "mothership.json"), []byte("{}"), 0o600)
		os.WriteFile(filepath.Join(dir, "mothership-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("ca")}), 0o600)
		if err := mpolicy.Restart.Save(dir, on); err != nil {
			t.Fatal(err)
		}
		if err := mpolicy.Save(s.Policy, mpolicy.Policy{Admin: admin}); err != nil {
			t.Fatal(err)
		}
		s.Restart = func(user string, about func()) error {
			*asked = append(*asked, user)
			if about != nil {
				about()
			}
			return answer
		}
	})
	return f, asked
}

func TestRestartNeedsBoth(t *testing.T) {
	for _, c := range []struct {
		name   string
		on     bool
		admin  string
		level  string
		damage string // a file to damage
		want   string
	}{
		{"both", true, "on", "manage", "", ""},
		{"the switch alone", true, "off", "manage", "", noAdmin},
		{"admin not set", true, "", "manage", "", noAdmin},
		{"admin alone", false, "on", "manage", "", noRestart},
		{"neither", false, "off", "manage", "", noRestart},
		{"an operator", true, "on", "use", "", restartByOnly},
		{"a viewer", true, "on", "watch", "", restartByOnly},
		{"the switch damaged", true, "on", "manage", mpolicy.Restart.File, noRestart},
		{"the policy damaged", true, "on", "manage", mpolicy.File, noAdmin},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, asked := restartRig(t, c.on, c.admin, nil)
			if c.damage != "" {
				os.WriteFile(filepath.Join(filepath.Dir(f.policy), c.damage), []byte("{"), 0o600)
			}
			r := f.do(t, map[string]any{"op": "restart", "user": "mary", "level": c.level})
			if r.OK != (c.want == "") || r.Error != c.want || len(*asked) != map[bool]int{true: 1}[c.want == ""] {
				t.Errorf("%+v, asked %v", r, *asked)
			}
			got, _ := audit.Tail(f.auditPath, 5, "")
			line := "mary via mothership - mary via mothership: refused: restart of the unit: " + c.want
			if c.want == "" {
				line = "mary via mothership - mary via mothership: restart of the unit asked"
			}
			if !strings.Contains(got, line) {
				t.Errorf("no %q in\n%s", line, got)
			}
			// con-uplink is told of the switch alone.
			p := f.do(t, map[string]any{"op": "policy"})
			if p.Restart != (c.on && c.damage != mpolicy.Restart.File) {
				t.Errorf("policy: restart %v", p.Restart)
			}
		})
	}
}

// A request says no more than that: nothing in it can become a shutdown.
func TestRestartHasNoOtherFields(t *testing.T) {
	f, asked := restartRig(t, true, "on", nil)
	for _, more := range []map[string]any{{"action": "shutdown"}, {"kind": "shutdown"}, {"text": "shutdown"}, {"port": 1}, {"seen": 1}, {"systems": true}, {"settings": "x"}} {
		req := map[string]any{"op": "restart", "user": "mary", "level": "manage"}
		for k, v := range more {
			req[k] = v
		}
		if r := f.do(t, req); r.OK || len(*asked) != 0 {
			t.Errorf("%v: %+v", more, r)
		}
	}
	for _, op := range []string{"shutdown", "reboot", "poweroff"} {
		if r := f.do(t, map[string]any{"op": op, "user": "mary", "level": "manage"}); r.OK || len(*asked) != 0 {
			t.Errorf("%s: %+v", op, r)
		}
	}
	b, err := os.ReadFile("msock.go")
	if err != nil || strings.Contains(strings.ToLower(string(b)), "shutdown") {
		t.Errorf("a shutdown in msock.go: %v", err)
	}
}

func TestRestartRefusedByTheUnit(t *testing.T) {
	f, _ := restartRig(t, true, "on", errors.New("the unit started less than 10 minutes ago"))
	r := f.do(t, map[string]any{"op": "restart", "user": "mary", "level": "manage"})
	if r.OK || r.Error != "the unit started less than 10 minutes ago" {
		t.Errorf("%+v", r)
	}
	// Turned off, it holds for the next request.
	if err := mpolicy.Restart.Save(filepath.Dir(f.policy), false); err != nil {
		t.Fatal(err)
	}
	if r := f.do(t, map[string]any{"op": "restart", "user": "mary", "level": "manage"}); r.OK || r.Error != noRestart {
		t.Errorf("off: %+v", r)
	}
}
