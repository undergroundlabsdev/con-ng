// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
		`{"address":"192.0.2.10","name":"rack-3","code":"`+code+`","fingerprint":"ab:cd","internet":true,"usb":false}`)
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
		`{"address":"192.0.2.10","name":"rack-3","code":"`+code+`","fingerprint":"ab:cd","usb":false}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("join: %d %s", resp.StatusCode, body)
	}
	if args := readFile(t, filepath.Join(dir, "args")); strings.Contains(args, "--internet") || strings.Contains(args, code) {
		t.Errorf("join without the box: %q", args)
	}

	// con-uplink refuses: its message, 400.
	os.WriteFile(filepath.Join(dir, "fail"), nil, 0o644)
	resp, body = f.send(t, "POST", "/api/mothership/join",
		`{"address":"192.0.2.10","name":"rack-3","code":"`+code+`","fingerprint":"ab:cd","usb":false}`)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "connection refused") || strings.Contains(body, "con-uplink:") {
		t.Errorf("a refused join: %d %s", resp.StatusCode, body)
	}
	os.Remove(filepath.Join(dir, "fail"))

	// a long message is cut short
	os.WriteFile(filepath.Join(dir, "loud"), nil, 0o644)
	resp, body = f.send(t, "POST", "/api/mothership/join",
		`{"address":"192.0.2.10","name":"rack-3","code":"`+code+`","fingerprint":"ab:cd","usb":false}`)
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
		`{"address":"192.0.2.10","name":"rack-3","code":" Zq7c secret\tcode ","fingerprint":"ab: cd ef","usb":false}`); resp.StatusCode != http.StatusOK {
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
		`{"address":"","name":"rack-3","code":"x","fingerprint":"ab:cd","usb":false}`,
		`{"address":"192.0.2.10","name":"rack-3","code":"","fingerprint":"ab:cd","usb":false}`,
		`{"address":"192.0.2.10","name":"rack-3","code":"a\nb","fingerprint":"ab:cd","usb":false}`,
		`{"address":"192.0.2.10","name":"rack-3","code":"x","fingerprint":"ab:cd","other":1,"usb":false}`,
		`{"address":"192.0.2.10","name":"rack 3","code":"x","fingerprint":"ab:cd","usb":false}`,
		`{"address":"192.0.2.10","name":"rack-3","code":"   ","fingerprint":"ab:cd","usb":false}`,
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
		{"/api/mothership/join", `{"address":"192.0.2.10","name":"rack-3","code":"x","fingerprint":"ab:cd","usb":false}`},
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

// con-uplink with an account of its own: the service runs its commands through Run, keeps
// its own record that the unit has joined, and has root do a leave.
func TestMothershipOwnAccount(t *testing.T) {
	f := setup(t)
	d := t.TempDir()
	up := filepath.Join(d, "uplink")
	os.Mkdir(up, 0o700)
	record := filepath.Join(f.srv.NetDir, "mothership.json")
	var ran []string
	var stdin, said string
	var runErr, keepErr error
	a := &UplinkAccount{UID: uint32(os.Geteuid()), Dir: up,
		Leaving: filepath.Join(d, "leaving"), RootLeaving: filepath.Join(d, "uplink.leaving"),
		Failed: filepath.Join(d, "uplink.failed"), Held: filepath.Join(d, "uplink.held"),
		LeaveWait: 2 * time.Second,
		Run: func(_ context.Context, in io.Reader, out io.Writer, args ...string) error {
			b, _ := io.ReadAll(in)
			ran, stdin = args, string(b)
			io.WriteString(out, said)
			return runErr
		},
		Keep: func(join bool) error {
			if keepErr != nil {
				return keepErr
			}
			if !join {
				t.Error("kept as no join")
			}
			return os.WriteFile(record, []byte("{}"), 0o600)
		},
		Forget: func() error { return os.Remove(record) }}
	f.srv.UplinkAccount = a
	f.srv.UplinkStatus = filepath.Join(d, "uplink.json")
	f.login(t)
	const join = `{"address":"192.0.2.10","name":"rack-3","code":"c","fingerprint":"ab","usb":false}`
	is := func(what, method, path, body string, code int, want string) {
		t.Helper()
		var resp *http.Response
		var got string
		if method == "GET" {
			resp, got = f.get(t, path)
		} else {
			resp, got = f.send(t, method, path, body)
		}
		if resp.StatusCode != code || !strings.Contains(got, want) {
			t.Errorf("%s: %d %s, want %d %s", what, resp.StatusCode, got, code, want)
		}
	}
	is("leave, not joined", "POST", "/api/mothership/leave", "", 400, "this unit has not joined a mothership")
	is("internet, not joined", "POST", "/api/mothership/internet", `{"on":true}`, 400, "this unit has not joined a mothership")
	// what con-uplink's account says of itself does not make the unit an enrolled one
	os.WriteFile(filepath.Join(up, "mothership.json"), []byte("{}"), 0o600)
	os.WriteFile(f.srv.UplinkStatus, []byte(`{"configured":true}`), 0o644)
	is("not joined", "GET", "/api/mothership", "", 200, `{"configured":false}`)

	said, runErr = "con-uplink: no\n", errors.New("exit status 1")
	is("join refused", "POST", "/api/mothership/join", join, 400, `"no"`)
	said, runErr, keepErr = "joined\n", nil, errors.New("no space left")
	is("join not kept", "POST", "/api/mothership/join", join, 400, "could not be kept here (no space left)")
	keepErr = nil
	is("join", "POST", "/api/mothership/join", join, 200, "joined")
	if got := strings.Join(ran, " "); got != "/usr/bin/con-uplink -state "+up+" join 192.0.2.10 rack-3 - ab" || stdin != "c\n" {
		t.Errorf("ran %q with %q", got, stdin)
	}
	is("joined", "GET", "/api/mothership", "", 200, `{"configured":true}`)
	os.WriteFile(a.Held, []byte("con-uplink's directory: too much\n"), 0o644)
	is("held", "GET", "/api/mothership", "", 200, `"held":"con-uplink's directory: too much"`)
	os.Remove(a.Held)

	// root's half of a leave
	root := func(failed string) {
		go func() {
			for {
				if _, err := os.Stat(a.Leaving); err == nil {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if failed != "" {
				os.WriteFile(a.Failed, []byte(failed), 0o644)
			}
			os.Remove(a.Leaving)
		}()
	}
	ran = nil
	root("")
	is("leave", "POST", "/api/mothership/leave", "", 200, "left mothership: its address")
	if ran != nil {
		t.Errorf("a leave ran %q as con-uplink's account", ran)
	}
	is("left", "GET", "/api/mothership", "", 200, `{"configured":false}`)
	is("join again", "POST", "/api/mothership/join", join, 200, "joined")
	root("a file stays")
	is("leave, not whole", "POST", "/api/mothership/leave", "", 400, "not all was removed here (a file stays)")
	os.Remove(a.Failed)
	is("join again", "POST", "/api/mothership/join", join, 200, "joined")
	a.LeaveWait = 300 * time.Millisecond
	is("leave without root", "POST", "/api/mothership/leave", "", 400, "console-sync) did not answer")
	is("join while leaving", "POST", "/api/mothership/join", join, 409, "still leaving")
}

// Joining asks for the USB consoles on a unit that has them, and begins as the answer says;
// one without asks nothing.
func TestJoinAsksForUSB(t *testing.T) {
	f := setup(t)
	d := t.TempDir()
	dir := f.srv.NetDir
	f.srv.UplinkAccount = &UplinkAccount{UID: uint32(os.Geteuid()), Dir: filepath.Join(d, "uplink"),
		Leaving: filepath.Join(d, "leaving"), RootLeaving: filepath.Join(d, "uplink.leaving"),
		Failed: filepath.Join(d, "uplink.failed"), Held: filepath.Join(d, "uplink.held"),
		Run: func(_ context.Context, _ io.Reader, out io.Writer, _ ...string) error {
			io.WriteString(out, "joined\n")
			return nil
		},
		Keep: func(bool) error { // as enrolment.Keep: the switches begin off
			mpolicy.ForgetMothership(dir)
			os.WriteFile(filepath.Join(dir, "mothership-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("ca")}), 0o600)
			return os.WriteFile(filepath.Join(dir, "mothership.json"), []byte("{}"), 0o600)
		}}
	f.login(t)
	join := func(usb string, code int) string {
		t.Helper()
		resp, body := f.send(t, "POST", "/api/mothership/join", `{"address":"192.0.2.10","name":"rack-3","code":"c","fingerprint":"ab"`+usb+`}`)
		if resp.StatusCode != code {
			t.Fatalf("join%s: %d %s", usb, resp.StatusCode, body)
		}
		return body
	}
	on := func() bool { v, _ := mpolicy.USB.Load(dir); return v }
	asks := func() bool { _, b := f.get(t, "/api/mothership/policy"); return strings.Contains(b, `"usb_ask":true`) }
	if body := join("", 400); !strings.Contains(body, "USB consoles") {
		t.Errorf("no answer: %s", body)
	}
	join(`,"usb":null`, 400)
	if asks() {
		t.Error("not joined, and asked")
	}
	join(`,"usb":true`, 200)
	if !on() || asks() {
		t.Errorf("yes: on %v, asked again %v", on(), asks())
	}
	join(`,"usb":false`, 200)
	if on() || asks() {
		t.Errorf("no: on %v, asked again %v", on(), asks())
	}
	if text, _ := audit.Tail(f.srv.AuditPath, 10, ""); !strings.Contains(text, "its USB consoles shown there") || !strings.Contains(text, "its USB consoles not shown there") {
		t.Errorf("not recorded: %s", text)
	}
	// It had joined before there was a switch: off, and the page asks.
	os.Remove(filepath.Join(dir, mpolicy.USB.File))
	if on() || !asks() {
		t.Errorf("joined before: on %v, asked %v", on(), asks())
	}
	f.srv.Offers = NotOffered(AllOffers, "usb-consoles")
	if asks() {
		t.Error("a unit without USB asks")
	}
	join("", 200)
	join(`,"usb":true`, 400)
	if resp, body := f.send(t, "PUT", "/api/mothership/usb", `{"on":true}`); resp.StatusCode != http.StatusConflict || on() {
		t.Errorf("a unit without USB: %d %s", resp.StatusCode, body)
	}
	if _, body := f.get(t, "/api/mothership/policy"); strings.Contains(body, `"usb"`) {
		t.Errorf("a unit without USB has the switch: %s", body)
	}
}
