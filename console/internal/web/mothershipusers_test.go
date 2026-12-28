// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/masterkey/masterkeytest"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/pushkeep"
)

// The switch for people from mothership on the Mothership tab.
func TestMothershipUsersAPI(t *testing.T) {
	masterkeytest.New(t, 0, "clear")
	f := setup(t)
	f.login(t)
	const path = "/api/mothership/users"
	if resp, body := f.send(t, "PUT", path, `{"level":"ordinary"}`); resp.StatusCode != http.StatusConflict {
		t.Errorf("a unit without it: %d %s", resp.StatusCode, body)
	}
	if _, body := f.get(t, "/api/mothership/policy"); strings.Contains(body, `"users"`) {
		t.Errorf("%s", body)
	}
	helper := filepath.Join(t.TempDir(), "helper")
	os.WriteFile(helper, []byte("#!/bin/sh\nexec /usr/bin/head -c 1632 /dev/urandom\n"), 0o700)
	k := &pushkeep.Keeper{Dir: f.srv.NetDir, Run: filepath.Join(t.TempDir(), "users.json"), Helper: helper, Users: f.srv.Users}
	k.Start()
	f.srv.MothershipUsers = k
	put := func(body string, status int, want string) {
		t.Helper()
		if resp, got := f.send(t, "PUT", path, body); resp.StatusCode != status || !strings.Contains(got, want) {
			t.Errorf("%s: %d %s", body, resp.StatusCode, got)
		}
	}
	put(`{"level":"ordinary"}`, http.StatusConflict, "has not joined")
	ca := []byte("the CA")
	os.WriteFile(filepath.Join(f.srv.NetDir, "mothership.json"), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(f.srv.NetDir, "mothership-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca}), 0o600)
	fp := mpolicy.CAFingerprint(ca)
	if _, body := f.get(t, "/api/mothership/policy"); !strings.Contains(body, `"ca":"`+fp+`"`) || !strings.Contains(body, `"level":"off"`) {
		t.Errorf("%s", body)
	}
	put(`{"level":"ordinary"}`, http.StatusConflict, "fingerprint")
	put(`{"level":"ordinary","fingerprint":"`+mpolicy.CAFingerprint([]byte("another"))+`"}`, http.StatusConflict, "fingerprint")
	put(`{"level":"everybody","fingerprint":"`+fp+`"}`, http.StatusConflict, "say off")
	put(`{"level":"ordinary","fingerprint":"`+fp+`"}`, http.StatusOK, `"level":"ordinary"`)
	u, err := mpolicy.LoadUsers(f.srv.NetDir)
	if err != nil || u == nil || string(u.CA) != "the CA" {
		t.Fatalf("%+v %v", u, err)
	}
	seed, _ := u.Seed()
	_, body := f.get(t, "/api/mothership/policy")
	if !strings.Contains(body, u.ShortKey()) || strings.Contains(body, "seed") || len(seed) != 64 {
		t.Errorf("%s", body)
	}
	put(`{"level":"administrators"}`, http.StatusOK, `"level":"administrators"`)
	if got, _ := audit.Tail(f.srv.AuditPath, 20, ""); !strings.Contains(got, "people from mothership may log in: administrators") {
		t.Errorf("the record:\n%s", got)
	}
	// Somebody ordinary, and an administrator from mothership: who may change it is any administrator.
	f.srv.Users.Create("cal", "cal's password", auth.RoleUser, nil, nil, false)
	f.loginAs(t, "cal", "cal's password")
	put(`{"level":"off"}`, http.StatusForbidden, "")
	f.login(t)
	put(`{"level":"off"}`, http.StatusOK, `"level":"off"`)
	if u, _ := mpolicy.LoadUsers(f.srv.NetDir); u != nil {
		t.Error("still on")
	}
}
