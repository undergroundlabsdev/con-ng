// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"con-ng/console/internal/mship/store"

	"con-ng/console/internal/notice"
)

func (f *fixture) notice() string {
	var n string
	f.db.View(func(v *store.View) { n = v.Meta().Notice })
	return n
}

// The login notice: none until Root's administrators set one; then it is on the login
// page, before the name and the password, as plain text.
func TestLoginNotice(t *testing.T) {
	f := newFixture(t)
	anon := f.browser("192.0.2.16")
	wantNotIn(t, anon.get("/login").Body.String(), `class="notice"`)

	root, _ := f.admin("root1")
	wantIn(t, root.get("/tags").Body.String(), `href="/notice"`)
	w := root.get("/notice")
	wantStatus(t, w, http.StatusOK)
	wantIn(t, w.Body.String(), `<textarea class="notice" name="notice"`, "There is no login notice.")

	text := "NOTICE: authorized users only. \r\n<b>Activity</b> is recorded & kept.\r\n\r\n"
	wantRedirect(t, root.post("/notice", url.Values{"notice": {text}}), "/notice")
	kept := "NOTICE: authorized users only.\n<b>Activity</b> is recorded & kept.\n"
	if got := f.notice(); got != kept {
		t.Fatalf("kept %q, want %q", got, kept)
	}
	page := anon.get("/login").Body.String()
	wantIn(t, page, `<pre class="notice">NOTICE: authorized users only.`, "&lt;b&gt;Activity&lt;/b&gt; is recorded &amp; kept.")
	wantNotIn(t, page, "<b>Activity</b>")
	if strings.Index(page, `class="notice"`) > strings.Index(page, `name="password"`) {
		t.Fatal("the notice comes after the password")
	}
	wantIn(t, root.get("/notice").Body.String(), "NOTICE: authorized users only.")

	// refused, with the reason, and the notice as it was
	for _, c := range []struct{ text, want string }{
		{"café", "plain letters"},
		{strings.Repeat("x", 2049), "at most 2048"},
		{strings.Repeat("line\n", 21), "at most 20"},
	} {
		w := root.post("/notice", url.Values{"notice": {c.text}})
		wantStatus(t, w, http.StatusBadRequest)
		wantIn(t, w.Body.String(), c.want)
		if got := f.notice(); got != kept {
			t.Fatalf("a refused notice was kept: %q", got)
		}
	}

	// the longest, and the same again as the page then shows it (it ends in a newline)
	for n := notice.MaxLen - 1; n <= notice.MaxLen; n++ {
		long := strings.Repeat("x", n)
		for _, text := range []string{long, long + "\r\n"} {
			wantRedirect(t, root.post("/notice", url.Values{"notice": {text}}), "/notice")
			if got := f.notice(); got != long+"\n" {
				t.Fatalf("%d bytes: kept %d", n, len(got))
			}
			wantIn(t, anon.get("/login").Body.String(), long)
		}
		wantStatus(t, root.post("/notice", url.Values{"notice": {strings.Repeat("x", n%2) + strings.Repeat("é", n/2)}}), http.StatusBadRequest)
	}

	// blank: no notice again
	wantRedirect(t, root.post("/notice", url.Values{"notice": {"  \n"}}), "/notice")
	if got := f.notice(); got != "" {
		t.Fatalf("a blank notice kept %q", got)
	}
	wantNotIn(t, anon.get("/login").Body.String(), `class="notice"`)
}

func TestLoginNoticeRootAdminsOnly(t *testing.T) {
	f := newFixture(t)
	labAdmins := f.group("lab admins")
	f.branch("Lab", f.root, []string{labAdmins}, nil, nil)
	lab := f.person("larry", labAdmins)
	wantNotIn(t, lab.get("/").Body.String(), `href="/notice"`)
	wantStatus(t, lab.get("/notice"), http.StatusForbidden)
	wantStatus(t, lab.post("/notice", url.Values{"notice": {"mine"}}), http.StatusForbidden)
	anon := f.browser("192.0.2.17")
	if w := anon.post("/notice", url.Values{"notice": {"mine"}}); w.Code == http.StatusSeeOther && w.Header().Get("Location") == "/notice" {
		t.Fatal("someone not logged in set the notice")
	}
	if got := f.notice(); got != "" {
		t.Fatalf("the notice was set: %q", got)
	}
}
