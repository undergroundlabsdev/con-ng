// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/flashimage"
	"con-ng/console/internal/guard"
	"con-ng/console/internal/mship/images"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/updates"
)

// noUnits is a link on which nothing arrives: these tests are of the pages, not of the steps.
type noUnits struct{}

func (noUnits) Control(string, link.Msg) (link.Msg, error) { return link.Msg{}, errors.New("no") }
func (noUnits) SendImage(string, string, string, io.Reader, int64, func(int64)) error {
	return errors.New("no")
}

// takesUpdates has the fixture keep images and updates, and the unit say that it takes them.
func (f *fixture) takesUpdates(id string) {
	f.t.Helper()
	if f.srv.Images == nil {
		im, err := images.Open(filepath.Join(f.t.TempDir(), "images"))
		if err != nil {
			f.t.Fatal(err)
		}
		im.Free = func(string) (int64, error) { return 1 << 40, nil }
		f.srv.Images = im
		f.jobs(f.t.TempDir())
	}
	live := f.reg.Live(id)
	h := *live.Hello
	h.Takes = "slc"
	h.Can = append(h.Can, link.CanUpdate)
	f.reg.SetOnline(id, 1, live.Addr, h, f.clk.Now())
}

// jobs begins the updates anew, from the files in dir.
func (f *fixture) jobs(dir string) {
	f.t.Helper()
	f.srv.Updates = &updates.Runner{Dir: dir, Link: noUnits{}, Images: f.srv.Images, Now: f.clk.Now, Logf: logTo(f.t),
		Device: func(id string) (updates.Known, bool) {
			var d store.Device
			var ok bool
			f.db.View(func(v *store.View) { d, ok = v.Device(id) })
			return updates.Known{Name: d.Name, Joined: d.Joined, Live: f.reg.Live(id)}, ok
		},
		May: func(user, device string) (ok bool) {
			f.db.View(func(v *store.View) { ok = rights.DeviceLevel(v, user, device) == rights.Admin })
			return ok
		}}
	f.srv.Images.InUse = f.srv.Updates.Uses
	if err := f.srv.Updates.Load(); err != nil {
		f.t.Fatal(err)
	}
}

func testKernel() []byte {
	b := bytes.Repeat([]byte{7}, 3000)
	copy(b, []byte{0x27, 0x05, 0x19, 0x56})
	binary.BigEndian.PutUint32(b[12:], 2936)
	return b
}

func testRootfs() []byte { return append([]byte("hsqs"), make([]byte, 4996)...) }

// image puts one there, without the pages.
func (f *fixture) image(label string, knows bool) string {
	f.t.Helper()
	id, err := f.srv.Images.Begin("test", images.SLC, label, knows, map[string]int64{"kernel": 3000, "rootfs": 5000})
	if err == nil {
		_, _, err = f.srv.Images.Put(id, "kernel", bytes.NewReader(testKernel()), nil)
	}
	if err == nil {
		_, _, err = f.srv.Images.Put(id, "rootfs", bytes.NewReader(testRootfs()), nil)
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

// put sends one part as the page does.
func (b *browser) put(path string, body io.Reader, n int, origin string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "https://"+host+path, body)
	r.ContentLength = int64(n)
	r.RemoteAddr = b.addr + ":40000"
	r.Header.Set("Origin", origin)
	r.AddCookie(&http.Cookie{Name: cookieName, Value: b.cookie})
	r.Header.Set(guard.KeyHeader, b.f.srv.guard.Key(b.cookie))
	w := httptest.NewRecorder()
	b.f.h.ServeHTTP(w, r)
	return w
}

func (l *changeLab) order(unit string) url.Values {
	from := l.clk.Now().UTC()
	return url.Values{"image": {l.image("2.0", true)}, "unit": {unit}, "first": {unit}, "from": {from.Format(windowForm)},
		"until": {from.Add(time.Hour).Format(windowForm)}, "idle": {"yes"}, "settle": {"30"}, "at_once": {"1"}, "confirm": {"yes"}, "password": {alicesPassword}}
}

// job starts an update of the lab's unit without the pages; stopped: it has stopped.
func (l *changeLab) job(stopped bool) string {
	l.t.Helper()
	now := l.clk.Now()
	for _, j := range l.srv.Updates.Jobs() {
		l.srv.Updates.End(j.ID, "test")
	}
	id, err := l.srv.Updates.Start(updates.Order{Image: l.image("2.0", true), Units: []string{l.device}, By: l.id, ByName: "alice",
		From: now, Until: now.Add(time.Hour), Settle: 30 * time.Minute, AtOnce: 1})
	if err != nil {
		l.t.Fatal(err)
	}
	if stopped {
		path := filepath.Join(l.srv.Updates.Dir, id+".json")
		b, err := os.ReadFile(path)
		if err != nil {
			l.t.Fatal(err)
		}
		var j map[string]any
		json.Unmarshal(b, &j)
		j["stop"] = "unit-7: <b>it</b> burns"
		b, _ = json.Marshal(j)
		os.WriteFile(path, b, 0o600)
		l.jobs(l.srv.Updates.Dir)
	}
	return id
}

func TestPutImage(t *testing.T) {
	l := newChangeLab(t)
	words := url.Values{"family": {"slc"}, "label": {"<i>2.0</i>"}, "knows": {"yes"}, "kernel": {"3000"}, "rootfs": {"5000"}, "password": {alicesPassword}}
	begin := func(b *browser) (*httptest.ResponseRecorder, string) {
		w := b.post("/images", words)
		var a struct{ ID string }
		json.Unmarshal(w.Body.Bytes(), &a)
		return w, a.ID
	}
	// An administrator of a branch, and a wrong password: nothing is written.
	branchAdmin := l.fixture.group("some")
	l.branch2(branchAdmin)
	eve := l.person("eve", branchAdmin)
	wantStatus(t, eve.get("/images"), http.StatusForbidden)
	w, _ := begin(eve)
	wantStatus(t, w, http.StatusForbidden)
	words.Set("password", "wrong")
	w, _ = begin(l.alice)
	wantStatus(t, w, http.StatusBadRequest)
	words.Set("password", alicesPassword)

	good := "https://" + host
	w, id := begin(l.alice)
	wantStatus(t, w, http.StatusOK)
	wantStatus(t, eve.put("/images/"+id+"/kernel", bytes.NewReader(testKernel()), 3000, good), http.StatusForbidden)
	wantStatus(t, l.alice.put("/images/"+id+"/kernel", bytes.NewReader(testKernel()), 3000, "https://elsewhere.example"), http.StatusForbidden)
	wantStatus(t, l.browser("192.0.2.9").put("/images/"+id+"/kernel", bytes.NewReader(testKernel()), 3000, good), http.StatusUnauthorized)
	wantStatus(t, l.alice.put("/images/"+id+"/kernel", bytes.NewReader(testKernel()), 3000, good), http.StatusOK)
	wantStatus(t, l.alice.put("/images/"+id+"/rootfs", bytes.NewReader(testRootfs()), 5000, good), http.StatusOK)
	body := l.alice.get("/images").Body.String()
	wantIn(t, body, "&lt;i&gt;2.0&lt;/i&gt;", l.srv.Images.List()[0].Parts[0].SHA256)
	if len(l.srv.Images.List()) != 1 || strings.Contains(body, "<i>2.0") {
		t.Error("the image")
	}

	// Wrong ones leave nothing; the maker's right ends while the last part comes.
	left := func(why string) {
		t.Helper()
		if n := len(l.srv.Images.List()); n != 1 {
			t.Errorf("%s: %d images", why, n)
		}
		if _, _, err := l.srv.Images.Next(id); !errors.Is(err, images.ErrGone) {
			t.Errorf("%s: the upload is there still", why)
		}
	}
	_, id = begin(l.alice)
	wantStatus(t, l.alice.put("/images/"+id+"/kernel", bytes.NewReader(testRootfs()), 5000, good), http.StatusBadRequest)
	left("another size")
	_, id = begin(l.alice)
	wantStatus(t, l.alice.put("/images/"+id+"/kernel", bytes.NewReader(testRootfs()[:3000]), 3000, good), http.StatusBadRequest)
	left("another head")
	_, id = begin(l.alice)
	wantStatus(t, l.alice.put("/images/"+id+"/kernel", bytes.NewReader(testKernel()), 3000, good), http.StatusOK)
	demote := &turning{func() { l.alter(func(u *store.User) { u.Groups = nil }) }, bytes.NewReader(testRootfs())}
	wantStatus(t, l.alice.put("/images/"+id+"/rootfs", demote, 5000, good), http.StatusForbidden)
	left("a right that has gone")
}

// branch2 is a branch that a group administers, beside the lab's own.
func (l *changeLab) branch2(admins string) string {
	return l.fixture.branch("Second", l.root, []string{admins}, nil, nil)
}

func TestSlowUpload(t *testing.T) {
	every := paceEvery
	paceEvery = 20 * time.Millisecond
	t.Cleanup(func() { paceEvery = every })
	p := &paced{r: slowly{}, ctl: http.NewResponseController(httptest.NewRecorder())}
	if n, err := io.Copy(io.Discard, p); !errors.Is(err, errSlow) || n > 100 {
		t.Errorf("%d bytes, %v", n, err)
	}
}

type slowly struct{}

func (slowly) Read(p []byte) (int, error) { time.Sleep(5 * time.Millisecond); return 1, nil }

func TestStartUpdatePage(t *testing.T) {
	l := newChangeLab(t)
	order := l.order(l.device)
	im := order.Get("image")
	other := l.device2("unit-2")
	b := l.alice.get("/updates/new?image=" + im).Body.String()
	wantIn(t, b, `value="`+l.device+`"`, "unit-2", "not offered: it has not been linked", "in clear", "goes back to it by itself", "does not reach mothership keeps the new version")
	if strings.Contains(b, `value="`+other+`"`) || strings.Contains(b, "power cut") || strings.Contains(b, "does not know updates") {
		t.Error("the page")
	}
	wantIn(t, l.alice.get("/updates/new?image="+l.image("0.9", false)).Body.String(), "This version does not know updates from mothership")

	for name, f := range map[string]func(v url.Values){
		"no tick":        func(v url.Values) { v.Del("confirm") },
		"wrong password": func(v url.Values) { v.Set("password", "x") },
		"no unit":        func(v url.Values) { v.Del("unit"); v.Del("first") },
		"other first":    func(v url.Values) { v.Set("first", other) },
		"not offered":    func(v url.Values) { v.Set("unit", other); v.Set("first", other) },
		"no window":      func(v url.Values) { v.Set("until", "soon") },
		"too soon":       func(v url.Values) { v.Set("settle", "5") },
	} {
		v := url.Values{}
		for k, x := range order {
			v[k] = x
		}
		f(v)
		if w := l.alice.post("/updates", v); w.Code < 400 || len(l.srv.Updates.Jobs()) != 0 {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	w := l.alice.post("/updates", order)
	j := l.srv.Updates.Jobs()[0]
	wantRedirect(t, w, "/updates/"+j.ID)
	if j.By != l.id || !j.Idle || j.Units[0].Device != l.device || !l.srv.Updates.Uses(im) {
		t.Errorf("%+v", j)
	}
	wantIn(t, l.alice.get("/images").Body.String(), "in use by an update")
	wantStatus(t, l.alice.post("/images/"+im+"/remove", url.Values{"password": {alicesPassword}}), http.StatusConflict)
	wantStatus(t, l.alice.post("/updates", order), http.StatusConflict)
	wantIn(t, l.alice.get("/updates").Body.String(), "An update is under way")
}

func (l *changeLab) device2(name string) string { return l.fixture.device(name, l.root) }

func TestIM4248Warnings(t *testing.T) {
	l := newChangeLab(t)
	b := append([]byte{0x45, 0x3d, 0xcd, 0x28}, make([]byte, 3996)...)
	id, err := l.srv.Images.Begin("test", images.IM42xx, "2", true, map[string]int64{"image": 4000})
	if err != nil {
		t.Fatal(err)
	}
	l.srv.Images.Put(id, "image", bytes.NewReader(b), nil)
	wantIn(t, l.alice.get("/updates/new?image="+id).Body.String(), "A power cut while the flash is written can leave a unit that does not start", "the new one is confirmed",
		"first script", "in clear", "not offered: the image is for another kind of unit")
}

func TestACM7000Update(t *testing.T) {
	l := newChangeLab(t)
	b := flashimage.Sample("1.2.3", 9000)
	id, err := l.srv.Images.Begin("test", images.ACM7000, "2", false, map[string]int64{"image": int64(len(b))})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.srv.Images.Put(id, "image", bytes.NewReader(b), nil); err != nil {
		t.Fatal(err)
	}
	page := l.alice.get("/updates/new?image=" + id).Body.String()
	wantIn(t, page, "stays in the other volume of its flash", "after three starts", "until that volume gets", "not offered: the image is for another kind of unit")
	wantNotIn(t, page, "bank", "power cut while the flash")
	page = l.alice.get("/images").Body.String()
	wantIn(t, page, "ACM7004-2", "acm7000-flash.img")
}

func TestSteerUpdate(t *testing.T) {
	l := newChangeLab(t)
	group := l.fixture.group("lab people")
	l.setBranchAdmins(l.device, group)
	eve := l.person("eve", group)
	nobody := l.person("nora", l.fixture.group("x"))
	id := l.job(true)
	path := "/updates/" + id
	b := l.alice.get(path).Body.String()
	wantIn(t, b, "stopped: unit-7: &lt;b&gt;it&lt;/b&gt; burns", path+"/resume", path+"/end")

	// Eve administers the unit's branch: she sees the update, and does not steer it.
	b = eve.get(path).Body.String()
	wantIn(t, b, "unit-1")
	if strings.Contains(b, path+"/end") {
		t.Error("eve can end it")
	}
	wantStatus(t, eve.post(path+"/end", url.Values{"x": {"y"}}), http.StatusForbidden)
	wantStatus(t, eve.get("/api"+path), http.StatusOK)
	for _, p := range []string{path, "/api" + path} {
		wantStatus(t, nobody.get(p), http.StatusNotFound)
	}
	wantStatus(t, nobody.get("/updates"), http.StatusForbidden)
	if strings.Contains(nobody.get("/").Body.String(), `href="/updates"`) || !strings.Contains(eve.get("/").Body.String(), `href="/updates"`) {
		t.Error("the link in the header")
	}

	pass := url.Values{"password": {alicesPassword}}
	wrong := url.Values{"password": {"wrong"}, "from": {"2026-12-06T10:00"}, "until": {"2026-12-06T12:00"}}
	wantStatus(t, l.alice.post(path+"/resume", url.Values{"x": {"y"}}), http.StatusBadRequest)
	wantStatus(t, l.alice.post(path+"/window", wrong), http.StatusBadRequest)
	if j, _ := l.srv.Updates.Job(id); j.Stop == "" {
		t.Error("it goes on")
	}
	wantRedirect(t, l.alice.post(path+"/resume", pass), path)
	if j, _ := l.srv.Updates.Job(id); j.Stop != "" {
		t.Error("it does not go on")
	}
	// Too many wrong ones hold the name, as at the login.
	for range userLimit {
		wantStatus(t, l.alice.post(path+"/window", wrong), http.StatusBadRequest)
	}
	wrong.Set("password", alicesPassword)
	wantStatus(t, l.alice.post(path+"/window", wrong), http.StatusTooManyRequests)
	// Ending needs no password.
	wantRedirect(t, l.alice.post(path+"/end", url.Values{"x": {"y"}}), path)
	var a struct {
		State string
		Ended bool
		Units []jobUnit
	}
	json.Unmarshal(l.alice.get("/api"+path).Body.Bytes(), &a)
	if !a.Ended || a.State != "ended by alice" || len(a.Units) != 1 || a.Units[0].State != "not done" {
		t.Errorf("%+v", a)
	}
}

// setBranchAdmins gives a group a device's branch.
func (l *changeLab) setBranchAdmins(device, group string) {
	l.t.Helper()
	err := l.db.Update("test", func(tx *store.Tx) error {
		d, _ := tx.Device(device)
		b, _ := tx.Branch(d.Branch)
		b.Admins = append(b.Admins, group)
		return tx.Put(b)
	})
	if err != nil {
		l.t.Fatal(err)
	}
}

func TestRedUnit(t *testing.T) {
	s := &Server{}
	j := updates.Job{}
	u := s.jobUnit(&j, updates.Unit{Phase: updates.Failed, Red: true, Text: "the flash holds no whole image"})
	if !u.Red || !strings.HasPrefix(u.Text, "DO NOT RESTART OR SWITCH OFF THIS UNIT") {
		t.Errorf("%+v", u)
	}
}

// Who started an update and has lost every right since is shown neither its units nor the update.
func TestStarterWithoutRights(t *testing.T) {
	l := newChangeLab(t)
	group := l.fixture.group("lab people")
	l.setBranchAdmins(l.device, group)
	eve := l.person("eve", group)
	var id string
	l.db.View(func(v *store.View) {
		for _, u := range v.Users() {
			if u.Name == "eve" {
				id = u.ID
			}
		}
	})
	now := l.clk.Now()
	job, err := l.srv.Updates.Start(updates.Order{Image: l.image("2.0", true), Units: []string{l.device}, By: id, ByName: "eve",
		From: now, Until: now.Add(time.Hour), Settle: 30 * time.Minute, AtOnce: 1})
	if err != nil {
		t.Fatal(err)
	}
	if r := eve.get("/updates/" + job); r.Code != http.StatusOK {
		t.Errorf("with the right: %d", r.Code)
	}
	l.db.Update("test", func(tx *store.Tx) error {
		d, _ := tx.Device(l.device)
		b, _ := tx.Branch(d.Branch)
		b.Admins = nil
		return tx.Put(b)
	})
	for _, p := range []string{"/updates/" + job, "/api/updates/" + job} {
		if r := eve.get(p); r.Code != http.StatusNotFound || strings.Contains(r.Body.String(), "unit-1") {
			t.Errorf("%s: %d", p, r.Code)
		}
	}
}
