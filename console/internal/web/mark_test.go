// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/sysport"
)

// marks keeps each tapped record line's mark, by its text.
type marks struct {
	mu sync.Mutex
	m  map[string]audit.Mark
}

func (k *marks) get() map[string]audit.Mark {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := map[string]audit.Mark{}
	for t, m := range k.m {
		out[t] = m
	}
	return out
}

func tapMarks(f *fixture) *marks {
	k := &marks{m: map[string]audit.Mark{}}
	f.srv.Audit.TapMarked = func(who, from, what string, m audit.Mark) {
		k.mu.Lock()
		k.m[what] = m
		k.mu.Unlock()
	}
	return k
}

// Each line the web routes write about a system is marked with its number, with a safe text
// where it holds what only an administrator sees (the SSH client's words, a key's name); a
// user's line that names systems has a plain text without them.
func TestWebRecordsMarked(t *testing.T) {
	f := setup(t)
	sc := f.withSystems(t)
	// as the service has it: the store's lines with their marks
	f.srv.Systems.AuditMarked = func(by, text string, m audit.Mark) { f.srv.Audit.RecordMarked(audit.AdminChange, by, "", text, m) }
	k := tapMarks(f)
	f.addSystem(t, 101)
	f.login(t)
	if resp, body := f.send(t, "POST", "/api/systems", coreSw); resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %s", resp.StatusCode, body)
	}
	f.send(t, "PUT", "/api/systems/101/secret", `{"password":"pw"}`)
	f.send(t, "POST", "/api/systems/101/hostkey/fetch", "")
	f.send(t, "POST", "/api/systems/101/hostkey/accept", `{"fingerprint":"`+fp(t, scanEd25519)+`"}`)
	_ = sc
	f.srv.TestLogin = func(ctx context.Context, n int) sysport.LoginResult {
		return sysport.LoginResult{Reason: "netops@sw.example: no route"}
	}
	f.send(t, "POST", "/api/systems/101/test", "")
	f.srv.TestLogin = func(ctx context.Context, n int) sysport.LoginResult {
		return sysport.LoginResult{OK: true, How: "key", Key: "lab"}
	}
	f.send(t, "POST", "/api/systems/101/test", "")
	f.send(t, "POST", "/api/users", `{"name":"mo","password":"mo's long password","role":"user","systems":{"101":"use"}}`)
	f.send(t, "PUT", "/api/users/mo", `{"role":"user","systems":{"101":"watch"}}`)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h := http.Header{}
	h.Set("Origin", f.ts.URL)
	c, _, err := websocket.Dial(ctx, strings.Replace(f.ts.URL, "https://", "wss://", 1)+"/ws/port/101",
		&websocket.DialOptions{HTTPClient: f.client, HTTPHeader: h})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	wsUntil(t, ctx, c, "sys> ")
	hub, _ := f.srv.Hubs.Get(101)
	id := hub.Info().Attached[0].ID
	f.send(t, "POST", fmt.Sprintf("/api/ports/101/sessions/%d/disconnect", id), "")

	fpr := fp(t, scanEd25519)
	want := map[string]audit.Mark{
		"system NET-A defined: core-sw, sw.example, netops": {System: 101, Safe: "system NET-A defined: core-sw"},
		"system NET-A credentials changed: password set":    {System: 101},
		"system NET-A host key accepted: " + fpr:            {System: 101},
		"system NET-A login test by admin: failed: netops@sw.example: no route": {System: 101,
			Safe: "system NET-A login test by admin: failed"},
		"system NET-A login test by admin: ok (the unit offered the key lab; the system did not ask for the password)": {System: 101,
			Safe: "system NET-A login test by admin: ok (a key was offered)"},
		"user mo created: user, ports all, watch [], manage [], 0 keys, systems NET-A use": {
			Plain: "user mo created: user, ports all, watch [], manage [], 0 keys"},
		"user mo changed: role user, systems NET-A watch": {Plain: "user mo changed: role user"},
		"terminal on NET-A": {System: 101, Safe: "terminal on NET-A"},
	}
	var got map[string]audit.Mark
	for i := 0; ; i++ {
		got = k.get()
		done := true
		for text := range want {
			if _, ok := got[text]; !ok {
				done = false
			}
		}
		if done {
			break
		}
		if i > 300 {
			t.Fatalf("lines missing; have %q", keysOf(got))
		}
		time.Sleep(10 * time.Millisecond)
	}
	for text, w := range want {
		if got[text] != w {
			t.Errorf("%q: %+v, want %+v", text, got[text], w)
		}
	}
	var disc bool
	for text, m := range got {
		if strings.HasPrefix(text, "disconnected ") {
			disc = true
			if m != (audit.Mark{System: 101, Safe: text}) {
				t.Errorf("%q: %+v", text, m)
			}
		}
	}
	if !disc {
		t.Errorf("no disconnect line in %q", keysOf(got))
	}
}

func keysOf(m map[string]audit.Mark) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
