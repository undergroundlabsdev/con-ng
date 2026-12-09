// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/tags"
)

// tagByName is the tag of that name, ignoring case.
func (f *fixture) tagByName(name string) (store.Tag, bool) {
	var t store.Tag
	var ok bool
	f.db.View(func(v *store.View) {
		for _, x := range v.Tags() {
			if strings.EqualFold(x.Name, name) {
				t, ok = x, true
			}
		}
	})
	return t, ok
}

// tag makes a tag straight through the tags package, as a Root admin would.
func (f *fixture) tag(by, name, color string) uint16 {
	f.t.Helper()
	id, err := tags.Create(f.db, by, name, color, "")
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

func tagCount(f *fixture) int {
	n := 0
	f.db.View(func(v *store.View) { n = len(v.Tags()) })
	return n
}

func TestTagsPageRootAdminsOnly(t *testing.T) {
	f := newFixture(t)
	labAdmins := f.group("lab admins")
	f.branch("Lab", f.root, []string{labAdmins}, nil, nil)
	root, rootID := f.admin("root1")
	id := f.tag(rootID, "firewall", "#c0392b")

	// An admin of a branch below Root: no Tags link, no Tags page, nothing changed.
	lab := f.person("larry", labAdmins)
	wantNotIn(t, lab.get("/").Body.String(), `href="/tags"`)
	wantStatus(t, lab.get("/tags"), http.StatusForbidden)
	wantStatus(t, lab.post("/tags", url.Values{"name": {"web"}, "color": {"#112233"}}), http.StatusForbidden)
	path := "/tags/" + strconv.Itoa(int(id))
	wantStatus(t, lab.post(path+"/edit", url.Values{"name": {"renamed"}, "color": {"#112233"}}), http.StatusForbidden)
	wantStatus(t, lab.post(path+"/delete", url.Values{"confirm": {"yes"}}), http.StatusForbidden)
	if tg, ok := f.tagByName("firewall"); !ok || tg.Color != "#c0392b" || tagCount(f) != 1 {
		t.Fatalf("a branch admin changed the tags: %+v", tg)
	}

	// Root's admins: the link in the header, on every page, and the page.
	wantIn(t, root.get("/").Body.String(), `href="/tags"`)
	wantIn(t, root.get("/users").Body.String(), `href="/tags"`)
	w := root.get("/tags")
	wantStatus(t, w, http.StatusOK)
	wantIn(t, w.Body.String(), "firewall", `style="background:#c0392b;color:#ffffff"`, "1 of 1024 tags")
}

func TestTagCreateEditDelete(t *testing.T) {
	f := newFixture(t)
	b, me := f.admin("root1")

	wantRedirect(t, b.post("/tags", url.Values{"name": {" firewall "}, "color": {"#C0392B"}, "comment": {"edge firewalls"}}), "/tags")
	fw, ok := f.tagByName("firewall")
	if !ok || fw.Name != "firewall" || fw.Color != "#c0392b" || fw.Comment != "edge firewalls" {
		t.Fatalf("created %+v", fw)
	}
	wantRedirect(t, b.post("/tags", url.Values{"name": {"web"}, "color": {"#ffee00"}}), "/tags")
	web, _ := f.tagByName("web")
	page := b.get("/tags").Body.String()
	// Readable chips: white on a dark colour, black on a light one.
	wantIn(t, page, `style="background:#c0392b;color:#ffffff"`, `style="background:#ffee00;color:#000000"`, "edge firewalls")

	// Each refusal, with its message, and nothing made.
	for _, c := range []struct {
		form   url.Values
		status int
		msg    string
	}{
		{url.Values{"name": {"FIREWALL"}, "color": {"#000000"}}, http.StatusConflict, "already exists."},
		{url.Values{"name": {strings.Repeat("n", 65)}, "color": {"#000000"}}, http.StatusBadRequest, "name is at most 64 characters (it is 65)."},
		{url.Values{"name": {strings.Repeat("👍🏽", 64)}, "color": {"#000000"}}, http.StatusBadRequest, "name is at most 256 bytes (it is 512)."},
		{url.Values{"name": {""}, "color": {"#000000"}}, http.StatusBadRequest, "A tag needs a name."},
		{url.Values{"name": {"bad\x07"}, "color": {"#000000"}}, http.StatusBadRequest, "no control, separator or invisible formatting characters"},
		{url.Values{"name": {"red"}, "color": {"red"}}, http.StatusBadRequest, "The colour must be #rrggbb."},
		{url.Values{"name": {"red"}, "color": {"#ff000"}}, http.StatusBadRequest, "The colour must be #rrggbb."},
		{url.Values{"name": {"red"}, "color": {"#ff0000"}, "comment": {strings.Repeat("c", 129)}}, http.StatusBadRequest, "comment is at most 128 characters (it is 129)."},
	} {
		w := b.post("/tags", c.form)
		wantStatus(t, w, c.status)
		wantIn(t, w.Body.String(), c.msg)
	}
	// The form keeps what was typed after a refusal.
	wantIn(t, b.post("/tags", url.Values{"name": {"red"}, "color": {"#ff000"}, "comment": {"kept note"}}).Body.String(),
		`value="red"`, `value="kept note"`)
	if n := tagCount(f); n != 2 {
		t.Fatalf("%d tags after the refusals, want 2", n)
	}

	// Edit: renamed, recoloured, re-commented; refusals as for a new tag.
	fwPath := "/tags/" + strconv.Itoa(int(fw.ID))
	w := b.post(fwPath+"/edit", url.Values{"name": {"Web"}, "color": {"#000000"}})
	wantStatus(t, w, http.StatusConflict)
	wantIn(t, w.Body.String(), "already exists.")
	w = b.post(fwPath+"/edit", url.Values{"name": {"fw"}, "color": {"blue"}})
	wantStatus(t, w, http.StatusBadRequest)
	wantIn(t, w.Body.String(), "The colour must be #rrggbb.")
	wantStatus(t, b.post("/tags/9999/edit", url.Values{"name": {"x"}, "color": {"#000000"}}), http.StatusNotFound)
	wantStatus(t, b.post("/tags/nope/edit", url.Values{"name": {"x"}, "color": {"#000000"}}), http.StatusNotFound)
	wantRedirect(t, b.post(fwPath+"/edit", url.Values{"name": {"edge"}, "color": {"#112233"}, "comment": {"renamed"}}), "/tags")
	if e, _ := f.tagByName("edge"); e.ID != fw.ID || e.Color != "#112233" || e.Comment != "renamed" {
		t.Fatalf("edited %+v", e)
	}

	// Delete: the confirm box says what uses the tag; unticked, refused.
	dev := f.device("sim1", f.root)
	other := f.device("sim2", f.root)
	for _, p := range []struct {
		d string
		n int
	}{{dev, 1}, {dev, 2}, {other, 5}} {
		if err := tags.SetPortTags(f.db, me, p.d, p.n, []uint16{fw.ID, web.ID}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tags.CreateConstellation(f.db, me, store.Constellation{Name: "Edges", Color: "#000000",
		Match: "any", Tags: []uint16{fw.ID}}); err != nil {
		t.Fatal(err)
	}
	wantIn(t, b.get("/tags").Body.String(), "Delete edge: it is on 3 ports and in 1 constellation.")
	w = b.post(fwPath+"/delete", url.Values{})
	wantStatus(t, w, http.StatusBadRequest)
	wantIn(t, w.Body.String(), "Tick the box to confirm the deletion.")
	if _, ok := f.tagByName("edge"); !ok {
		t.Fatal("deleted without the box ticked")
	}
	wantRedirect(t, b.post(fwPath+"/delete", url.Values{"confirm": {"yes"}}), "/tags")
	if _, ok := f.tagByName("edge"); ok {
		t.Fatal("not deleted")
	}
	if d, _ := f.getDevice(dev); len(d.PortTags[1]) != 1 || d.PortTags[1][0] != web.ID {
		t.Fatalf("the deleted tag stays on the port: %v", d.PortTags)
	}
	wantStatus(t, b.post(fwPath+"/delete", url.Values{"confirm": {"yes"}}), http.StatusNotFound)
	wantIn(t, b.get("/tags").Body.String(), "Delete web: it is on 3 ports and in 0 constellations.")
}

func TestTagsTooMany(t *testing.T) {
	f := newFixture(t)
	b, _ := f.admin("root1")
	err := f.db.Update("test", func(tx *store.Tx) error {
		for i := 1; i <= tags.MaxTags; i++ {
			if err := tx.Put(store.Tag{ID: uint16(i), Name: "t" + strconv.Itoa(i), Color: "#000000"}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	wantIn(t, b.get("/tags").Body.String(), "1024 of 1024 tags")
	w := b.post("/tags", url.Values{"name": {"one more"}, "color": {"#000000"}})
	wantStatus(t, w, http.StatusConflict)
	wantIn(t, w.Body.String(), "There are already 1024 tags, the most there can be.")
	if n := tagCount(f); n != tags.MaxTags {
		t.Fatalf("%d tags", n)
	}
}

func TestTagsEscaped(t *testing.T) {
	f := newFixture(t)
	b, id := f.admin("root1")
	f.tag(id, `<b>x</b>"`, "#000000")
	body := b.get("/tags").Body.String()
	wantNotIn(t, body, "<b>x</b>")
	wantIn(t, body, "&lt;b&gt;x&lt;/b&gt;&#34;")
}

func TestChipInk(t *testing.T) {
	for _, c := range []struct{ color, ink string }{
		{"#000000", "#ffffff"}, {"#ffffff", "#000000"}, {"#c0392b", "#ffffff"}, {"#ffee00", "#000000"},
		{"#00ff00", "#000000"}, {"#0000ff", "#ffffff"}, {"#808080", "#000000"}, {"#4a5262", "#ffffff"},
	} {
		if got := chipOf(store.Tag{Color: c.color}).Ink; got != c.ink {
			t.Errorf("%s: ink %s, want %s", c.color, got, c.ink)
		}
	}
	// A colour that is not #rrggbb never reaches a style attribute.
	if ch := chipOf(store.Tag{Color: "red;background:url(x)"}); ch.Color != defaultColor {
		t.Errorf("a bad colour shown as %q", ch.Color)
	}
}

// tagState is what the tags' and constellations' POSTs may change, in one string.
func tagState(f *fixture) string {
	var b strings.Builder
	f.db.View(func(v *store.View) {
		fmt.Fprintf(&b, "%+v\n%+v\n", v.Tags(), v.Constellations())
		for _, d := range v.Devices() {
			fmt.Fprintf(&b, "%s %v\n", d.ID, d.PortTags)
		}
	})
	return b.String()
}

// Every POST of the tags, the ports' tags and the constellations needs mothership's own
// Origin: from another, a form that would be taken is refused and changes nothing.
func TestTagsAndConstellationsNeedOrigin(t *testing.T) {
	f := newFixture(t)
	l := newLab(f)
	c := f.constellation(l.rootID, store.Constellation{Name: "Webs", Tags: []uint16{l.web}})
	fw, web := strconv.Itoa(int(l.fw)), strconv.Itoa(int(l.web))
	constForm := url.Values{"name": {"Other"}, "color": {"#000000"}, "match": {"all"}, "tag": {fw}}
	for _, r := range []struct {
		path string
		form url.Values
	}{
		{"/tags", url.Values{"name": {"new"}, "color": {"#000000"}}},
		{"/tags/" + fw + "/edit", url.Values{"name": {"renamed"}, "color": {"#000000"}}},
		{"/d/" + l.dPrimary + "/tags", url.Values{"port": {"7"}, "tag": {web}}},
		{"/c/new", constForm},
		{"/c/" + c + "/edit", constForm},
		{"/c/" + c + "/delete", url.Values{"confirm": {"yes"}}},
		{"/tags/" + web + "/delete", url.Values{"confirm": {"yes"}}}, // last: it changes the others
	} {
		before := tagState(f)
		for _, origin := range []string{"https://evil.test", "http://" + host, "null", ""} {
			wantStatus(t, l.root.do("POST", r.path, origin, r.form), http.StatusForbidden)
		}
		if tagState(f) != before {
			t.Fatalf("POST %s from another Origin changed something", r.path)
		}
		// The same form from our own page is taken: the Origin was the refusal's only cause.
		if w := l.root.post(r.path, r.form); w.Code != http.StatusSeeOther {
			t.Fatalf("POST %s from our page: %d %s", r.path, w.Code, w.Body)
		}
		if tagState(f) == before {
			t.Fatalf("POST %s from our page changed nothing", r.path)
		}
	}
}
