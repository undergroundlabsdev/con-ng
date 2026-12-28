// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/auth"
)

func TestPolicyAPI(t *testing.T) {
	f := setup(t)
	if resp, _ := f.get(t, "/api/password-policy"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("without a login: %d", resp.StatusCode)
	}
	f.login(t)
	if _, body := f.get(t, "/api/password-policy"); strings.TrimSpace(body) != `{"classes":1,"history":0,"max_age_days":0,"min_length":8,"set":false}` {
		t.Errorf("the default: %s", body)
	}
	const good = `{"min_length":10,"classes":2,"max_age_days":90,"history":2}`
	if resp, _ := f.put(t, "/api/password-policy", good, ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("without our Origin: %d", resp.StatusCode)
	}
	for _, bad := range []string{`{}`, `{"min_length":10,"classes":2,"max_age_days":90}`, `{"min_length":7,"classes":2,"max_age_days":90,"history":2}`,
		`{"min_length":10,"classes":2,"max_age_days":90,"history":2,"expiry_since":1}`} {
		if resp, body := f.put(t, "/api/password-policy", bad, f.ts.URL); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d %s", bad, resp.StatusCode, body)
		}
	}
	resp, body := f.put(t, "/api/password-policy", good, f.ts.URL)
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(body) != `{"classes":2,"history":2,"max_age_days":90,"min_length":10,"set":true}` {
		t.Fatalf("set: %d %s", resp.StatusCode, body)
	}
	if _, log := f.get(t, "/api/audit?q=policy"); !strings.Contains(log, "admin 127.0.0.1 password policy: at least 10 characters, 2 of 4 kinds, expires after 90 days, not one of the last 2") {
		t.Errorf("the activity record: %s", log)
	}

	// A new user, and a reset: refused in the policy's words, with nothing else changed.
	do := func(method, path, body string, want int, text string) {
		t.Helper()
		req, _ := http.NewRequest(method, f.ts.URL+path, strings.NewReader(body))
		req.Header.Set("Origin", f.ts.URL)
		resp, err := f.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		if got, _ := out["error"].(string); resp.StatusCode != want || got != text {
			t.Errorf("%s %s %s: %d %q, want %d %q", method, path, body, resp.StatusCode, got, want, text)
		}
	}
	const kinds = "the password needs 2 of these kinds of characters: lower-case letters, upper-case letters, digits, others"
	do("POST", "/api/users", `{"name":"bob","password":"short 1","role":"user","ports":null}`, 400, "the password is too short (at least 10 characters)")
	do("POST", "/api/users", `{"name":"bob","password":"onlyletters","role":"user","ports":null}`, 400, kinds)
	do("POST", "/api/users", `{"name":"bob","password":"bob's first","role":"user","ports":null}`, 201, "")
	do("PUT", "/api/users/bob", `{"password":"onlyletters"}`, 400, kinds)
	do("PUT", "/api/users/bob", `{"password":"bob's first","role":"admin"}`, 400, "the password was used before: it may not be one of the last 2")
	if u, _ := f.srv.Users.Lookup("bob"); u.Role != "user" {
		t.Error("a refused reset changed the role")
	}
	f.srv.busy(hashSlots)
	do("PUT", "/api/users/bob", `{"password":"bob's second"}`, 429, "the unit is busy: try again in a moment")
	f.srv.busy(-hashSlots)
	lookingBack.Lock() // someone else's password is being compared with the former ones
	do("PUT", "/api/users/bob", `{"password":"bob's second"}`, 429, "the unit is busy: try again in a moment")
	if resp, page := f.post(t, "/password", url.Values{"current": {"the right password"}, "new": {"another one 2"}, "again": {"another one 2"}}, f.ts.URL); resp.StatusCode != http.StatusTooManyRequests ||
		!strings.Contains(page, "The unit is busy. Try again in a moment.") {
		t.Errorf("one's own meanwhile: %d %s", resp.StatusCode, page)
	}
	lookingBack.Unlock()
	do("PUT", "/api/users/bob", `{"password":"bob's second"}`, 200, "")

	// One's own.
	if _, page := f.get(t, "/password"); !strings.Contains(page, "at least 10 characters") ||
		!strings.Contains(page, "It needs 2 of these kinds of characters") || !strings.Contains(page, "It may not be one of the last 2 passwords. It lasts 90 days.") {
		t.Errorf("the password page does not say the rules: %s", page)
	}
	for new, want := range map[string]string{"short 1": "The new password is too short.", "onlyletters": "The new password needs 2 of these kinds"} {
		resp, page := f.post(t, "/password", url.Values{"current": {"the right password"}, "new": {new}, "again": {new}}, f.ts.URL)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(page, want) {
			t.Errorf("%q: %d %s", new, resp.StatusCode, page)
		}
	}
	change := func(from, to string) (*http.Response, string) {
		return f.post(t, "/password", url.Values{"current": {from}, "new": {to}, "again": {to}}, f.ts.URL)
	}
	if resp, _ := change("the right password", "another one 2"); !in(resp) {
		t.Fatalf("a good change: %d", resp.StatusCode)
	}
	if resp, page := change("another one 2", "the right password"); resp.StatusCode != http.StatusBadRequest ||
		!strings.Contains(page, "The new password was used before: it may not be one of the last 2.") {
		t.Errorf("a former password: %d %s", resp.StatusCode, page)
	}
}

// expire makes every password of the store 100 days old, and lets them last 30.
func expire(t *testing.T, f *fixture) {
	t.Helper()
	path := f.srv.Users.Path()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file map[string]any
	json.Unmarshal(data, &file)
	ago := time.Now().AddDate(0, 0, -100).Unix()
	file["policy"] = map[string]any{"min_length": 8, "classes": 1, "max_age_days": 30, "history": 0, "expiry_since": ago}
	for _, u := range file["users"].([]any) {
		u.(map[string]any)["password_set"] = ago
	}
	data, _ = json.Marshal(file)
	if err := os.WriteFile(path+".new", data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
}

// An expired password, the last administrator's, logs in and is held on the password page
// until it is changed.
func TestExpiredPasswordIsChangedFirst(t *testing.T) {
	f := setup(t)
	expire(t, f)
	resp, page := f.post(t, "/login", url.Values{"name": {"admin"}, "password": {"the right password"}}, f.ts.URL)
	if next(resp, page) != "/password" {
		t.Fatalf("login: %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp, _ := f.get(t, "/api/ports"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("the API: %d", resp.StatusCode)
	}
	if _, page := f.get(t, "/password"); !strings.Contains(page, "Your password has expired. Choose a new one to go on.") {
		t.Errorf("the page: %s", page)
	}
	if resp, page := f.post(t, "/password", url.Values{"current": {"the right password"}, "new": {"another one"}, "again": {"another one"}}, f.ts.URL); !in(resp) {
		t.Fatalf("the change: %d %s", resp.StatusCode, page)
	}
	resp, body := f.get(t, "/api/me")
	var me struct {
		Expires int64 `json:"password_expires"`
	}
	json.Unmarshal([]byte(body), &me)
	if days := time.Until(time.Unix(me.Expires, 0)).Hours() / 24; resp.StatusCode != http.StatusOK || days < 29 || days > 30.1 {
		t.Errorf("after the change: %d %s", resp.StatusCode, body)
	}
}

// A session a TACACS+ or RADIUS server let in is not held by the unit's own password's age.
func TestExpiryIsNotForOutsideLogins(t *testing.T) {
	f := setup(t)
	expire(t, f)
	f.post(t, "/login", url.Values{"name": {"admin"}, "password": {"the right password"}}, f.ts.URL)
	for _, c := range f.client.Jar.Cookies(mustURL(f.ts.URL)) {
		f.srv.Sessions.SetOutside(c.Value)
	}
	if resp, body := f.get(t, "/api/me"); resp.StatusCode != http.StatusOK || strings.Contains(body, "password_expires") {
		t.Errorf("an outside login: %d %s", resp.StatusCode, body)
	}
	if _, body := f.get(t, "/api/users"); !strings.Contains(body, `"password_expired":true`) {
		t.Errorf("the users' list does not say it has expired: %s", body)
	}
}

// The answer to a user's change says when the password expires, as the list does.
func TestChangedUserHasItsExpiry(t *testing.T) {
	f := setup(t)
	f.login(t)
	if err := f.srv.Users.SetPassword("eve", "eve's password", auth.RoleUser); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Users.SetPolicy(auth.Policy{MinLength: 8, Classes: 1, MaxAgeDays: 10}); err != nil {
		t.Fatal(err)
	}
	if resp, body := f.send(t, "PUT", "/api/users/eve", `{"watch":[4]}`); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"password_expires":`) {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
}

// A user's own changes of the password have a limit: each costs a slow hash and a line of the
// record. A reset by an administrator does not count.
func TestOwnPasswordChangesLimited(t *testing.T) {
	f := setup(t)
	if err := f.srv.Users.Create("bob", "bob's password 0", auth.RoleUser, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	f.loginAs(t, "bob", "bob's password 0")
	change := func(from, to string) int {
		resp, _ := f.post(t, "/password", url.Values{"current": {from}, "new": {to}, "again": {to}}, f.ts.URL)
		return resp.StatusCode
	}
	for range 3 { // the current one wrong: not a change
		if got := change("wrong", "x y z x y z"); got != http.StatusUnauthorized {
			t.Fatalf("a wrong current password: %d", got)
		}
	}
	pw := func(i int) string { return fmt.Sprintf("bob's password %d", i) }
	for i := range 5 {
		if got := change(pw(i), pw(i+1)); got != http.StatusOK {
			t.Fatalf("change %d: %d", i+1, got)
		}
	}
	for range 3 {
		if got := change(pw(5), pw(6)); got != http.StatusTooManyRequests {
			t.Fatalf("a sixth change: %d", got)
		}
	}
	if err := f.srv.Users.SetPassword("bob", "reset by admin", auth.RoleUser); err != nil {
		t.Fatal(err)
	}
	f.loginAs(t, "bob", "reset by admin") // the refusals above are no failed logins
	b, _ := os.ReadFile(f.srv.AuditPath)
	if n := strings.Count(string(b), "bob 127.0.0.1 changed their password"); n != 5 {
		t.Errorf("%d changes recorded", n)
	}
}
