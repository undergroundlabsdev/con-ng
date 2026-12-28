// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"con-ng/console/internal/sysupdate"
)

type fakeUpdater struct {
	st        sysupdate.State
	got       string
	err       error
	restarted bool
	apart     bool // the other bank's system runs one network socket alone
	hold      chan bool
	why       string // the other bank cannot start
	back      bool
}

func (f *fakeUpdater) Startable(context.Context) error {
	if f.why != "" {
		return errors.New(f.why)
	}
	return nil
}
func (f *fakeUpdater) Back(ctx context.Context, oneSocket bool) (sysupdate.Reply, error) {
	if f.why != "" {
		return sysupdate.Reply{Bank: 1}, errors.New("REFUSED: " + f.why)
	}
	rep, err := f.Restart(ctx, oneSocket)
	f.back = f.restarted
	return rep, err
}

func (f *fakeUpdater) State() sysupdate.State { return f.st }
func (f *fakeUpdater) Write(_ context.Context, kind, sum, with string, size int64, r io.Reader, progress func(int64)) (sysupdate.Reply, error) {
	if f.hold != nil {
		f.hold <- true
		<-f.hold
	}
	b, _ := io.ReadAll(io.LimitReader(r, size))
	f.got = kind + " " + sum[:4] + " " + string(b)
	progress(int64(len(b)))
	return sysupdate.Reply{Bank: 1, Text: "written"}, f.err
}
func (f *fakeUpdater) Restart(_ context.Context, oneSocket bool) (sysupdate.Reply, error) {
	if f.apart && !oneSocket {
		return sysupdate.Reply{Bank: 1, OneSocket: true}, errors.New("it runs eth0 alone")
	}
	f.restarted = true
	return sysupdate.Reply{Bank: 1, Text: "the next start runs bank 1"}, nil
}

func TestUpdateAPI(t *testing.T) {
	f := setup(t)
	if resp, _ := f.get(t, "/api/update"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("without a login: %d", resp.StatusCode)
	}
	f.login(t)
	if resp, _ := f.get(t, "/api/update"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a unit without it: %d", resp.StatusCode)
	}
	up := &fakeUpdater{st: sysupdate.State{Running: 2, Target: 1, Next: 2, Version: "v"}}
	f.srv.Update = up
	sum, with := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	for _, c := range []struct {
		path, body, origin string
		want               int
	}{
		{"/api/update/kernel?with=" + with + "&sha256=" + sum, "x", "", http.StatusForbidden},
		{"/api/update/kernel1?with=" + with + "&sha256=" + sum, "x", f.ts.URL, http.StatusNotFound},
		{"/api/update/kernel", "x", f.ts.URL, http.StatusBadRequest},
		{"/api/update/kernel?sha256=" + sum, "x", f.ts.URL, http.StatusBadRequest}, // of which update?
		{"/api/update/kernel?with=" + with + "&sha256=" + strings.ToUpper(sum), "x", f.ts.URL, http.StatusBadRequest},
		{"/api/update/kernel?with=" + with + "&sha256=" + sum, "", f.ts.URL, http.StatusLengthRequired},
	} {
		if resp, body := f.put(t, c.path, c.body, c.origin); resp.StatusCode != c.want {
			t.Errorf("%s: %d %s, want %d", c.path, resp.StatusCode, body, c.want)
		}
	}
	if up.got != "" {
		t.Errorf("a refused request was written: %q", up.got)
	}
	if resp, body := f.put(t, "/api/update/kernel?with="+with+"&sha256="+sum, "the image", f.ts.URL); resp.StatusCode != http.StatusOK || up.got != "kernel abab the image" ||
		!strings.Contains(body, `"last":{"busy":false,"kind":"kernel","size":9,"sent":9,"text":"written","error":""}`) || !strings.Contains(body, `"running":2,"target":1`) {
		t.Errorf("a good one: %d %s, %q", resp.StatusCode, body, up.got)
	}
	if resp, body := f.send(t, "POST", "/api/update/restart", ""); resp.StatusCode != http.StatusConflict || up.restarted {
		t.Errorf("a restart with one of the two: %d %s", resp.StatusCode, body)
	}
	up.st.Refuse, up.got = "this start is not confirmed yet", ""
	if resp, body := f.put(t, "/api/update/kernel?with="+with+"&sha256="+sum, "the image", f.ts.URL); resp.StatusCode != http.StatusConflict || !strings.Contains(body, "not confirmed yet") || up.got != "" {
		t.Errorf("with no way back: %d %s, %q", resp.StatusCode, body, up.got)
	}
	up.st.Refuse = ""
	up.err = errors.New("REFUSED: no")
	if resp, body := f.put(t, "/api/update/rootfs?with="+with+"&sha256="+sum, "bad", f.ts.URL); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "REFUSED: no") {
		t.Errorf("a refused one: %d %s", resp.StatusCode, body)
	}
	// one at a time
	up.err, up.hold = nil, make(chan bool)
	done := make(chan bool)
	go func() { f.put(t, "/api/update/rootfs?with="+with+"&sha256="+sum, "slow", f.ts.URL); done <- true }()
	<-up.hold
	if resp, _ := f.put(t, "/api/update/kernel?with="+with+"&sha256="+sum, "x", f.ts.URL); resp.StatusCode != http.StatusConflict {
		t.Errorf("a second one meanwhile: %d", resp.StatusCode)
	}
	up.hold <- true
	<-done
	up.st.Ready = true
	up.apart = true
	if resp, body := f.send(t, "POST", "/api/update/restart", ""); resp.StatusCode != http.StatusConflict || up.restarted || !strings.Contains(body, `"one_socket":true`) || !strings.Contains(body, "eth0 alone") {
		t.Errorf("a system that runs one socket alone: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.send(t, "POST", "/api/update/restart?one_socket=1", ""); resp.StatusCode != http.StatusOK || !up.restarted || !strings.Contains(body, "runs bank 1") {
		t.Errorf("the restart: %d %s", resp.StatusCode, body)
	}
	_, log := f.get(t, "/api/audit?q=update")
	for _, want := range []string{"writing the kernel of bank 1, SHA-256 " + sum, "the kernel of bank 1 is written and verified", "the rootfs of bank 1 was not written: REFUSED: no", "update: restart into bank 1"} {
		if !strings.Contains(log, want) {
			t.Errorf("the activity record lacks %q: %s", want, log)
		}
	}
}

// The way back: only into a bank that nothing was written to, and that con-update would start.
func TestUpdateBack(t *testing.T) {
	f := setup(t)
	up := &fakeUpdater{st: sysupdate.State{Running: 2, Target: 1, Next: 2}, why: "bank 1 has no system"}
	f.srv.Update = up
	if resp, _ := f.get(t, "/api/update/back"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("without a login: %d", resp.StatusCode)
	}
	f.login(t)
	ask := func(want string) {
		t.Helper()
		if resp, body := f.get(t, "/api/update/back"); resp.StatusCode != http.StatusOK || strings.TrimSpace(body) != want {
			t.Errorf("%d %s, want %s", resp.StatusCode, body, want)
		}
	}
	ask(`{"bank":1,"why":"bank 1 has no system"}`)
	if resp, body := f.send(t, "POST", "/api/update/restart?back=1", ""); resp.StatusCode != http.StatusBadRequest || up.restarted || !strings.Contains(body, "has no system") {
		t.Errorf("a bank that cannot start: %d %s", resp.StatusCode, body)
	}
	up.why = ""
	ask(`{"bank":1,"why":""}`)
	up.st.Kernel = &sysupdate.Written{Bank: 1}
	ask(`{"bank":1,"why":"bank 1 has been written since the unit started: it does not hold the former system any more"}`)
	if resp, _ := f.send(t, "POST", "/api/update/restart?back=1", ""); resp.StatusCode != http.StatusConflict || up.restarted {
		t.Errorf("a bank half written: %d", resp.StatusCode)
	}
	up.st.Kernel, up.apart = nil, true
	if resp, body := f.send(t, "POST", "/api/update/restart?back=1", ""); resp.StatusCode != http.StatusConflict || up.restarted || !strings.Contains(body, `"one_socket":true`) {
		t.Errorf("one socket alone: %d %s", resp.StatusCode, body)
	}
	if resp, _ := f.send(t, "POST", "/api/update/restart", ""); resp.StatusCode != http.StatusConflict || up.restarted {
		t.Errorf("the update's restart with nothing written: %d", resp.StatusCode)
	}
	if resp, body := f.send(t, "POST", "/api/update/restart?back=1&one_socket=1", ""); resp.StatusCode != http.StatusOK || !up.back {
		t.Errorf("back: %d %s", resp.StatusCode, body)
	}
	if _, log := f.get(t, "/api/audit?q=update"); !strings.Contains(log, "update: back: restart into bank 1") {
		t.Errorf("the activity record: %s", log)
	}
}
