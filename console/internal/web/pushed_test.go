// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"con-ng/console/internal/auth"
)

func pushedList(t *testing.T) *auth.Pushed {
	t.Helper()
	h, err := auth.HashPassword("central password")
	if err != nil {
		t.Fatal(err)
	}
	return &auth.Pushed{From: "central", Users: []auth.PushedUser{
		{ID: strings.Repeat("a", 32), Number: 1, Name: "carol", Level: auth.LevelOperator, Hash: h},
		{ID: strings.Repeat("b", 32), Number: 2, Name: "dave", Level: auth.LevelOperator}},
		Most: func() (auth.Level, auth.Level) { return auth.Use, auth.None }}
}

// A user that mothership gave logs in, uses what the settings allow, and cannot change the password
// here. The login ends with the person, not only with the name.
func TestPushedLogin(t *testing.T) {
	f := setup(t)
	p := pushedList(t)
	f.srv.Users.SetPushed(p)
	f.loginAs(t, "carol", "central password")
	if resp, body := f.get(t, "/api/ports"); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"access":"use"`) {
		t.Errorf("ports: %d %.200s", resp.StatusCode, body)
	}
	resp, body := f.get(t, "/api/me")
	if resp.StatusCode != http.StatusOK || strings.Contains(body, "aaaaaaaa") || strings.Contains(body, "central") {
		t.Errorf("me: %d %s", resp.StatusCode, body)
	}
	if resp, _ := f.get(t, "/api/users"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("users: %d", resp.StatusCode)
	}
	const text = "Your password is set on mothership central: change it there."
	if resp, body := f.get(t, "/password"); resp.StatusCode != http.StatusOK || !strings.Contains(body, text) {
		t.Errorf("password page: %d", resp.StatusCode)
	}
	form := url.Values{"current": {"central password"}, "new": {"another password 1"}, "again": {"another password 1"}}
	if resp, body := f.post(t, "/password", form, f.ts.URL); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, text) || in(resp) {
		t.Errorf("password change: %d", resp.StatusCode)
	}
	if _, ok := f.srv.Users.Stored("carol"); ok {
		t.Error("the change made a user of the unit's own")
	}
	// another person of that name, number and password
	other := pushedList(t)
	other.Users[0].ID, other.Users[0].Hash = strings.Repeat("c", 32), p.Users[0].Hash
	f.srv.Users.SetPushed(other)
	if resp, _ := f.get(t, "/api/ports"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("another person's session: %d", resp.StatusCode)
	}
	// nobody without a password
	for _, pw := range []string{"", "x", "*"} {
		if resp, _ := f.post(t, "/login", url.Values{"name": {"dave"}, "password": {pw}}, f.ts.URL); in(resp) {
			t.Errorf("dave, who has no password, is in with %q", pw)
		}
	}
}

// The Users page has the unit's own only. One that mothership has too can be made, and is said to
// come after when the unit's own is about to be removed.
func TestPushedOnUsersPage(t *testing.T) {
	f := setup(t)
	f.srv.Users.SetPushed(pushedList(t))
	f.login(t)
	users := func() map[string]map[string]any {
		t.Helper()
		_, body := f.get(t, "/api/users")
		var l []map[string]any
		if err := json.Unmarshal([]byte(body), &l); err != nil {
			t.Fatal(err)
		}
		out := map[string]map[string]any{}
		for _, u := range l {
			out[u["name"].(string)] = u
		}
		return out
	}
	if l := users(); l["carol"] != nil || l["dave"] != nil || l["admin"]["also_pushed"] != nil {
		t.Errorf("%v", l)
	}
	for _, m := range []string{"PUT", "DELETE"} {
		if resp, _ := f.send(t, m, "/api/users/carol", `{"role":"admin"}`); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s of one of mothership's: %d", m, resp.StatusCode)
		}
	}
	if resp, body := f.send(t, "POST", "/api/users", `{"name":"carol","password":"local password 1","role":"user","ports":[1],"keys":[]}`); resp.StatusCode != http.StatusCreated {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if got := users()["carol"]["also_pushed"]; got != "mothership central also has a user carol with a right on this unit; it will count from then on" {
		t.Errorf("%v", got)
	}
	if resp, _ := f.send(t, "DELETE", "/api/users/carol", ""); resp.StatusCode != http.StatusNoContent {
		t.Errorf("%d", resp.StatusCode)
	}
	if u, ok := f.srv.Users.Lookup("carol"); !ok || u.From != "central" {
		t.Errorf("%v %+v", ok, u)
	}
}
