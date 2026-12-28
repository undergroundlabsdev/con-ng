// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/mpolicy"
)

// A unit whose mothership socket does not offer its systems (the msock.Server without
// Systems: its offers lack mship-systems) has no setting to set: the route answers 409 and
// writes nothing; the page is told so by its offers (I3). With the offer, as built.
func TestMothershipSystemsNotOffered(t *testing.T) {
	f := setup(t)
	f.srv.Offers = NotOffered(AllOffers, "mship-systems")
	f.login(t)
	path := filepath.Join(f.srv.NetDir, mpolicy.SystemsFile)
	resp, body := f.send(t, "PUT", "/api/mothership/systems", `{"systems":"use"}`)
	if resp.StatusCode != http.StatusConflict || errorOf(body) != "this unit does not offer its systems to a mothership" {
		t.Errorf("PUT: %d %s", resp.StatusCode, body)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the setting's file was written: %v", err)
	}
	if _, page := f.get(t, "/"); strings.Contains(page, "mship-systems ") || !strings.Contains(page, ` systems `) {
		t.Errorf("the page's offers: %.300s", page[strings.Index(page, "data-offers"):])
	}
	f.srv.Offers = AllOffers
	if resp, body := f.send(t, "PUT", "/api/mothership/systems", `{"systems":"use"}`); resp.StatusCode != http.StatusOK {
		t.Errorf("offered: %d %s", resp.StatusCode, body)
	}
}

// The setting systems for mothership (in its own file): administrators read it with the
// policy and set it on its own route; a value that cannot be is refused and nothing is
// written; a change is in the activity record; it needs the page's own Origin.
func TestMothershipSystemsSetting(t *testing.T) {
	f := setup(t)
	f.login(t)
	path := filepath.Join(f.srv.NetDir, mpolicy.SystemsFile)
	type answer struct {
		Systems          string `json:"systems"`
		SystemsEffective string `json:"systems_effective"`
		SystemsError     string `json:"systems_error"`
	}
	read := func(body string) answer {
		t.Helper()
		var a answer
		if err := json.Unmarshal([]byte(body), &a); err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		return a
	}
	_, body := f.get(t, "/api/mothership/policy")
	if a := read(body); a.Systems != "" || a.SystemsEffective != "none" || a.SystemsError != "" {
		t.Errorf("not set: %s", body)
	}
	for _, v := range []string{"watch", "use", "manage", "none"} {
		resp, body := f.send(t, "PUT", "/api/mothership/systems", `{"systems":"`+v+`"}`)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", v, resp.StatusCode, body)
		}
		if a := read(body); a.Systems != v || a.SystemsEffective != v {
			t.Errorf("%s: the answer %s", v, body)
		}
		if got, err := mpolicy.LoadSystems(path); err != nil || got != v {
			t.Errorf("%s: the file %q %v", v, got, err)
		}
		rec, _ := audit.Tail(f.srv.AuditPath, 20, "")
		if !strings.Contains(rec, "mothership policy: systems "+v) {
			t.Errorf("%s: the record\n%s", v, rec)
		}
	}
	// back to the default
	if resp, body := f.send(t, "PUT", "/api/mothership/systems", `{"systems":""}`); resp.StatusCode != http.StatusOK ||
		read(body).SystemsEffective != "none" {
		t.Errorf("default: %d %s", resp.StatusCode, body)
	}
	if rec, _ := audit.Tail(f.srv.AuditPath, 5, ""); !strings.Contains(rec, "mothership policy: systems (default: none)") {
		t.Errorf("the record\n%s", rec)
	}
	mpolicy.SaveSystems(path, "use")
	for _, b := range []string{`{"systems":"all"}`, `{"systems":"Use"}`, `{"systems":"use","ports":"use"}`, `{}x`, `not json`} {
		if resp, body := f.send(t, "PUT", "/api/mothership/systems", b); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d %s, want 400", b, resp.StatusCode, body)
		}
	}
	if got, _ := mpolicy.LoadSystems(path); got != "use" {
		t.Errorf("after refused requests: %q", got)
	}
	// Not from the page itself: refused.
	req, _ := http.NewRequest("PUT", f.ts.URL+"/api/mothership/systems", strings.NewReader(`{"systems":"manage"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://elsewhere.example")
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("another Origin: %d", resp.StatusCode)
	}
	// A damaged file: said, none in force.
	os.WriteFile(path, []byte("{"), 0o600)
	_, body = f.get(t, "/api/mothership/policy")
	if a := read(body); a.SystemsError == "" || a.SystemsEffective != "none" {
		t.Errorf("damaged: %s", body)
	}
	// Ordinary users: refused.
	f.srv.Users.Create("cal", "cal's password", auth.RoleUser, nil, nil, false)
	f.loginAs(t, "cal", "cal's password")
	if resp, _ := f.send(t, "PUT", "/api/mothership/systems", `{"systems":"manage"}`); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an ordinary user's PUT: %d", resp.StatusCode)
	}
}
