// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/mpolicy"
)

func TestMothershipStatusAPI(t *testing.T) {
	f := setup(t)
	f.srv.UplinkStatus = filepath.Join(t.TempDir(), "uplink.json")
	f.login(t)

	// No status file: not enrolled.
	resp, body := f.get(t, "/api/mothership")
	if resp.StatusCode != http.StatusOK || strings.Join(strings.Fields(body), "") != `{"configured":false}` {
		t.Errorf("no status file: %d %q", resp.StatusCode, body)
	}

	// The file is passed through as it is, while the unit is enrolled.
	if err := os.WriteFile(filepath.Join(f.srv.NetDir, "mothership.json"), []byte(`{"address":"m:7022","name":"rack-3"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Enrolled, but con-uplink has not written its status yet (just after a join), or its
	// status is still that of no enrolment: enrolled, not configured, so that the tab
	// offers Leave rather than the join form.
	resp, body = f.get(t, "/api/mothership")
	if resp.StatusCode != http.StatusOK || strings.Join(strings.Fields(body), "") != `{"configured":false,"enrolled":true}` {
		t.Errorf("enrolled, no status file: %d %q", resp.StatusCode, body)
	}
	os.WriteFile(f.srv.UplinkStatus, []byte(`{"configured":false,"links":null}`), 0o644)
	resp, body = f.get(t, "/api/mothership")
	if resp.StatusCode != http.StatusOK || strings.Join(strings.Fields(body), "") != `{"configured":false,"enrolled":true}` {
		t.Errorf("enrolled, the status of no enrolment: %d %q", resp.StatusCode, body)
	}

	const status = `{"configured":true,"name":"rack-3","internet":true,"ca_fingerprint":"ab:cd","links":[{"mothership":"m","address":"192.0.2.10:7022","connected":true}]}`
	if err := os.WriteFile(f.srv.UplinkStatus, []byte(status), 0o644); err != nil {
		t.Fatal(err)
	}
	resp, body = f.get(t, "/api/mothership")
	if resp.StatusCode != http.StatusOK || body != status {
		t.Errorf("status file: %d %q", resp.StatusCode, body)
	}
	// the "over the Internet" setting and each link's address, for the tab
	var got struct {
		Internet bool `json:"internet"`
		Links    []struct {
			Address string `json:"address"`
		} `json:"links"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil || !got.Internet || len(got.Links) != 1 || got.Links[0].Address != "192.0.2.10:7022" {
		t.Errorf("the tab's fields: %+v (%v)", got, err)
	}

	// The unit has left (mothership.json is gone) but the status file is still the
	// enrolment's: not enrolled.
	if err := os.Remove(filepath.Join(f.srv.NetDir, "mothership.json")); err != nil {
		t.Fatal(err)
	}
	resp, body = f.get(t, "/api/mothership")
	if resp.StatusCode != http.StatusOK || strings.Join(strings.Fields(body), "") != `{"configured":false}` {
		t.Errorf("a stale status file after leaving: %d %q", resp.StatusCode, body)
	}
	if err := os.WriteFile(filepath.Join(f.srv.NetDir, "mothership.json"), []byte(`{"address":"m:7022","name":"rack-3"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// A file that is not JSON is not passed on.
	os.WriteFile(f.srv.UplinkStatus, []byte("not json"), 0o644)
	if resp, _ := f.get(t, "/api/mothership"); resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("a broken status file: %d", resp.StatusCode)
	}

	// Ordinary users may not read it.
	f.srv.Users.Create("cal", "cal's password", auth.RoleUser, nil, nil, false)
	f.loginAs(t, "cal", "cal's password")
	if resp, _ := f.get(t, "/api/mothership"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an ordinary user's GET /api/mothership: %d", resp.StatusCode)
	}
}

// fakeUplink is a stand-in for con-uplink: it keeps its arguments and its standard input
// in dir (args, stdin) and says what it was told to; it fails (exit 1, the message on its
// standard error, as con-uplink does) while dir/fail exists.
func fakeUplink(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "con-uplink")
	script := `#!/bin/sh
printf '%s\n' "$@" > "` + dir + `/args"
cat > "` + dir + `/stdin"
if [ -f "` + dir + `/loud" ]; then head -c 10000 /dev/zero | tr '\0' x >&2; exit 1; fi
if [ -f "` + dir + `/fail" ]; then echo "con-uplink: mothership at 192.0.2.10:7022: connection refused" >&2; exit 1; fi
echo "done: $*"
`
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Joining from the web UI: con-uplink is run with "-" where the code goes and the code on
// its standard input, never on its command line nor in the activity record; its message is
// shown; leave and "over the Internet" likewise. Administrators only, from our own pages.
func TestMothershipJoinLeave(t *testing.T) {
	f := setup(t)
	dir := t.TempDir()
	f.srv.Uplink = fakeUplink(t, dir)
	f.login(t)
	const code = "Zq7c-secret-join-code"

	resp, body := f.send(t, "POST", "/api/mothership/join",
		`{"address":"192.0.2.10","name":"rack-3","code":"`+code+`","fingerprint":"ab:cd","internet":true}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("join: %d %s", resp.StatusCode, body)
	}
	args := strings.Split(strings.TrimSpace(readFile(t, filepath.Join(dir, "args"))), "\n")
	want := []string{"-state", f.srv.NetDir, "join", "192.0.2.10", "rack-3", "-", "ab:cd", "--internet"}
	if strings.Join(args, " ") != strings.Join(want, " ") {
		t.Errorf("join ran con-uplink with %q, want %q", args, want)
	}
	if got := readFile(t, filepath.Join(dir, "stdin")); got != code+"\n" {
		t.Errorf("join gave con-uplink %q on its standard input", got)
	}
	var msg struct {
		Message string `json:"message"`
	}
	if json.Unmarshal([]byte(body), &msg) != nil || !strings.Contains(msg.Message, "done: -state") {
		t.Errorf("join's answer: %s", body)
	}
	// without --internet when the box is not ticked
	if resp, body := f.send(t, "POST", "/api/mothership/join",
		`{"address":"192.0.2.10","name":"rack-3","code":"`+code+`","fingerprint":"ab:cd"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("join: %d %s", resp.StatusCode, body)
	}
	if args := readFile(t, filepath.Join(dir, "args")); strings.Contains(args, "--internet") || strings.Contains(args, code) {
		t.Errorf("join without the box: %q", args)
	}

	// con-uplink refuses: its message, 400.
	os.WriteFile(filepath.Join(dir, "fail"), nil, 0o644)
	resp, body = f.send(t, "POST", "/api/mothership/join",
		`{"address":"192.0.2.10","name":"rack-3","code":"`+code+`","fingerprint":"ab:cd"}`)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "connection refused") || strings.Contains(body, "con-uplink:") {
		t.Errorf("a refused join: %d %s", resp.StatusCode, body)
	}
	os.Remove(filepath.Join(dir, "fail"))

	// a long message is cut short
	os.WriteFile(filepath.Join(dir, "loud"), nil, 0o644)
	resp, body = f.send(t, "POST", "/api/mothership/join",
		`{"address":"192.0.2.10","name":"rack-3","code":"`+code+`","fingerprint":"ab:cd"}`)
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal([]byte(body), &e) != nil || resp.StatusCode != http.StatusBadRequest ||
		len(e.Error) > 4096+len("…") || !strings.HasSuffix(e.Error, "…") {
		t.Errorf("a long message: %d, %d bytes, ends %q", resp.StatusCode, len(e.Error), e.Error[max(0, len(e.Error)-8):])
	}
	os.Remove(filepath.Join(dir, "loud"))

	// the code and the fingerprint may be typed with spaces: taken out
	if resp, body := f.send(t, "POST", "/api/mothership/join",
		`{"address":"192.0.2.10","name":"rack-3","code":" Zq7c secret\tcode ","fingerprint":"ab: cd ef"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("join with spaces in the code and the fingerprint: %d %s", resp.StatusCode, body)
	}
	if got := readFile(t, filepath.Join(dir, "stdin")); got != "Zq7csecretcode\n" {
		t.Errorf("the code with its spaces taken out: %q", got)
	}
	if args := strings.Split(strings.TrimSpace(readFile(t, filepath.Join(dir, "args"))), "\n"); args[len(args)-1] != "ab:cdef" {
		t.Errorf("the fingerprint with its spaces taken out: %q", args)
	}

	// what is missing is refused before con-uplink is run
	os.Remove(filepath.Join(dir, "args"))
	for _, b := range []string{
		`{"address":"","name":"rack-3","code":"x","fingerprint":"ab:cd"}`,
		`{"address":"192.0.2.10","name":"rack-3","code":"","fingerprint":"ab:cd"}`,
		`{"address":"192.0.2.10","name":"rack-3","code":"a\nb","fingerprint":"ab:cd"}`,
		`{"address":"192.0.2.10","name":"rack-3","code":"x","fingerprint":"ab:cd","other":1}`,
		`{"address":"192.0.2.10","name":"rack 3","code":"x","fingerprint":"ab:cd"}`,
		`{"address":"192.0.2.10","name":"rack-3","code":"   ","fingerprint":"ab:cd"}`,
	} {
		if resp, _ := f.send(t, "POST", "/api/mothership/join", b); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", b, resp.StatusCode)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "args")); err == nil {
		t.Error("a refused request ran con-uplink")
	}

	// over the Internet, and leave
	if resp, body := f.send(t, "POST", "/api/mothership/internet", `{"on":false}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("internet off: %d %s", resp.StatusCode, body)
	}
	if got := strings.Fields(readFile(t, filepath.Join(dir, "args"))); strings.Join(got, " ") != "-state "+f.srv.NetDir+" internet off" {
		t.Errorf("internet off ran %q", got)
	}
	if resp, body := f.send(t, "POST", "/api/mothership/leave", ``); resp.StatusCode != http.StatusOK {
		t.Fatalf("leave: %d %s", resp.StatusCode, body)
	}
	if got := strings.Fields(readFile(t, filepath.Join(dir, "args"))); strings.Join(got, " ") != "-state "+f.srv.NetDir+" leave" {
		t.Errorf("leave ran %q", got)
	}

	// the activity record: what was done, never the code
	got, _ := audit.Tail(f.srv.AuditPath, 20, "")
	for _, w := range []string{"joined mothership 192.0.2.10 as rack-3", "over the Internet: off", "left mothership"} {
		if !strings.Contains(got, w) {
			t.Errorf("the record has no %q:\n%s", w, got)
		}
	}
	if strings.Contains(got, code) {
		t.Errorf("the record has the join code:\n%s", got)
	}

	// not from our own pages: refused
	req, _ := http.NewRequest("POST", f.ts.URL+"/api/mothership/leave", nil)
	req.Header.Set("Origin", "https://elsewhere.example")
	if resp, err := f.client.Do(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("a cross-origin leave: %v %v", err, resp)
	}
	// ordinary users: refused, con-uplink not run
	os.Remove(filepath.Join(dir, "args"))
	f.srv.Users.Create("cal", "cal's password", auth.RoleUser, nil, nil, false)
	f.loginAs(t, "cal", "cal's password")
	for _, c := range []struct{ path, body string }{
		{"/api/mothership/join", `{"address":"192.0.2.10","name":"rack-3","code":"x","fingerprint":"ab:cd"}`},
		{"/api/mothership/leave", ``}, {"/api/mothership/internet", `{"on":true}`}} {
		if resp, _ := f.send(t, "POST", c.path, c.body); resp.StatusCode != http.StatusForbidden {
			t.Errorf("an ordinary user's POST %s: %d", c.path, resp.StatusCode)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "args")); err == nil {
		t.Error("an ordinary user's request ran con-uplink")
	}
}

// The service runs con-uplink at its place on the unit unless told otherwise.
func TestUplinkProgramPath(t *testing.T) {
	if DefaultUplink != "/usr/bin/con-uplink" {
		t.Errorf("DefaultUplink is %s", DefaultUplink)
	}
}

// The unit's policy for mothership (design 5.1): administrators read and set it here; each
// value is set or left to the default; a value that cannot be is refused and nothing is
// written; a change is in the activity record.
func TestMothershipPolicyAPI(t *testing.T) {
	f := setup(t)
	f.login(t)
	path := filepath.Join(f.srv.NetDir, mpolicy.File)
	type answer struct {
		Set               mpolicy.Policy `json:"set"`
		Effective         mpolicy.Policy `json:"effective"`
		EffectiveInternet mpolicy.Policy `json:"effective_internet"`
		Error             string         `json:"error"`
	}
	read := func(body string) answer {
		t.Helper()
		var a answer
		if err := json.Unmarshal([]byte(body), &a); err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		return a
	}

	// nothing set: the defaults, the shell off while over the Internet
	resp, body := f.get(t, "/api/mothership/policy")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get: %d %s", resp.StatusCode, body)
	}
	a := read(body)
	if a.Set != (mpolicy.Policy{}) || a.Effective != (mpolicy.Policy{}).Effective(false) ||
		a.EffectiveInternet != (mpolicy.Policy{}).Effective(true) || a.Error != "" {
		t.Errorf("nothing set: %+v", a)
	}

	// a good value: saved, in force, recorded
	resp, body = f.send(t, "PUT", "/api/mothership/policy", `{"ports":"watch","shell":"on","updates":"","restore":"","admin":""}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("put: %d %s", resp.StatusCode, body)
	}
	want := mpolicy.Policy{Ports: "watch", Shell: "on"}
	if a := read(body); a.Set != want || a.EffectiveInternet.Shell != "on" || a.Effective.Admin != "off" {
		t.Errorf("the answer: %+v", a)
	}
	if p, err := mpolicy.Load(path); err != nil || p != want {
		t.Errorf("the file: %+v (%v)", p, err)
	}
	got, _ := audit.Tail(f.srv.AuditPath, 20, "")
	if !strings.Contains(got, "mothership policy: ports watch, shell on, updates (default), restore (default), admin (default)") {
		t.Errorf("the record:\n%s", got)
	}

	// bad values and unknown keys: 400, the file as it was
	for _, b := range []string{`{"ports":"all"}`, `{"shell":"yes"}`, `{"admin":"manage"}`, `{"reboot":"on"}`, `not json`} {
		if resp, body := f.send(t, "PUT", "/api/mothership/policy", b); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d %s, want 400", b, resp.StatusCode, body)
		}
	}
	if p, _ := mpolicy.Load(path); p != want {
		t.Errorf("after refused requests: %+v", p)
	}

	// a damaged file: said so, with the closed policy in force; saving replaces it
	os.WriteFile(path, []byte("{damaged"), 0o600)
	if a := read(func() string { _, b := f.get(t, "/api/mothership/policy"); return b }()); a.Error == "" ||
		a.Set != mpolicy.Closed() || a.Effective != mpolicy.Closed() {
		t.Errorf("a damaged file: %+v", a)
	}
	if resp, body := f.send(t, "PUT", "/api/mothership/policy", `{"ports":"use"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("saving over a damaged file: %d %s", resp.StatusCode, body)
	}
	if p, err := mpolicy.Load(path); err != nil || p != (mpolicy.Policy{Ports: "use"}) {
		t.Errorf("after saving over a damaged file: %+v (%v)", p, err)
	}

	// ordinary users: refused, nothing written
	f.srv.Users.Create("cal", "cal's password", auth.RoleUser, nil, nil, false)
	f.loginAs(t, "cal", "cal's password")
	if resp, _ := f.get(t, "/api/mothership/policy"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an ordinary user's GET: %d", resp.StatusCode)
	}
	if resp, _ := f.send(t, "PUT", "/api/mothership/policy", `{"ports":"manage"}`); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an ordinary user's PUT: %d", resp.StatusCode)
	}
	if p, _ := mpolicy.Load(path); p != (mpolicy.Policy{Ports: "use"}) {
		t.Errorf("an ordinary user changed the policy: %+v", p)
	}
}
