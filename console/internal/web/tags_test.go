// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"con-ng/console/internal/auth"
)

// storeDB stores db (the unit database's JSON, as mothership signs it: without HTML
// escapes) as con-uplink stores it: {"db": BASE64, "sig": BASE64}. The signature is not
// the web UI's to check.
func (f *fixture) storeDB(t *testing.T, db any) {
	t.Helper()
	f.storeSigned(t, "mothership-db.json", db)
}

// storeTags stores the tag database tags as con-uplink stores it, as storeDB does.
func (f *fixture) storeTags(t *testing.T, tags any) {
	t.Helper()
	f.storeSigned(t, "mothership-tags.json", tags)
}

// storeBoth stores tagDB() and tagsDoc().
func (f *fixture) storeBoth(t *testing.T) {
	t.Helper()
	f.storeDB(t, tagDB())
	f.storeTags(t, tagsDoc())
}

func (f *fixture) storeSigned(t *testing.T, file string, db any) {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(db); err != nil {
		t.Fatal(err)
	}
	b := bytes.TrimSpace(buf.Bytes())
	s, err := json.Marshal(map[string][]byte{"db": b, "sig": []byte("a signature")})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.srv.NetDir, file), s, 0o600); err != nil {
		t.Fatal(err)
	}
}

// enrol makes the unit enrolled, as con-uplink's join leaves it.
func (f *fixture) enrol(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.srv.NetDir, "mothership.json"), []byte(`{"address":"ms:7022","name":"unit-1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

// tagDB is a unit database with three tags of tagsDoc on port 5 (and an id not in it), and
// tags on ports the unit does not have.
func tagDB() map[string]any {
	return map[string]any{
		"version": 8, "generation": 1, "device": "dev-1", "motherships": []any{}, "tags": []any{}, "ports": map[string]any{},
		"port_tags": map[string]any{"5": []int{7, 9, 11, 404}, "17": []int{7}, "49": []int{7}, "x": []int{7}},
	}
}

// tagsDoc is a tag database of three tags, one with a name that is markup, one with a
// colour that is not one.
func tagsDoc() map[string]any {
	return map[string]any{
		"version": 3, "generation": 1,
		"tag_list": []map[string]any{
			{"id": 7, "name": "firewall", "color": "#c0392b", "comment": "the edge"},
			{"id": 9, "name": "dmz", "color": "#F1C40F", "comment": ""},
			{"id": 11, "name": "<b>bold</b>", "color": "red;background:url(x)", "comment": ""},
		},
	}
}

type tagOnPort struct {
	ID      uint16 `json:"id"`
	Name    string `json:"name"`
	Color   string `json:"color"`
	Ink     string `json:"ink"`
	Comment string `json:"comment"`
}

type portWithTags struct {
	N    int       `json:"n"`
	Tags *[]uint16 `json:"tags"`
}

// tagTable is GET /api/tags.
type tagTable struct {
	Version string      `json:"version"`
	Tags    []tagOnPort `json:"tags"`
}

func (f *fixture) portsWithTags(t *testing.T) (map[int]portWithTags, string) {
	t.Helper()
	ps, body, _ := f.portsAndVersion(t)
	return ps, body
}

// portsAndVersion is /api/ports by port, its body, and the version of the tag table it
// names (TagsVersionHeader; "" when it has none).
func (f *fixture) portsAndVersion(t *testing.T) (map[int]portWithTags, string, string) {
	t.Helper()
	resp, err := f.client.Get(f.ts.URL + "/api/ports")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	body := string(b)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/api/ports: %d %s", resp.StatusCode, body)
	}
	var ps []portWithTags
	if err := json.Unmarshal([]byte(body), &ps); err != nil {
		t.Fatal(err)
	}
	out := map[int]portWithTags{}
	for _, p := range ps {
		out[p.N] = p
	}
	return out, body, resp.Header.Get(TagsVersionHeader)
}

// On a unit not enrolled nothing about tags shows anywhere, a database left on file or not.
func TestTagsNothingWhileNotEnrolled(t *testing.T) {
	f := setup(t)
	f.storeBoth(t)
	f.login(t)
	if _, body, v := f.portsAndVersion(t); strings.Contains(body, `"tags"`) || v != "" {
		t.Fatalf("/api/ports has tags: %s (version %q)", body, v)
	}
	if _, body := f.get(t, "/port/5"); strings.Contains(body, "tagchip") || strings.Contains(body, "firewall") {
		t.Fatalf("the port's page has tags: %s", body)
	}
	if _, body := f.get(t, "/"); strings.Contains(body, `data-tab="tags"`) || strings.Contains(body, "panel-tags") {
		t.Fatalf("the settings panel has tags: %s", body)
	}
	if resp, _ := f.get(t, "/api/tags"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /api/tags: %d", resp.StatusCode)
	}
	if resp, _ := f.send(t, "POST", "/api/ports/5/tags", `{"tags":[7]}`); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("POST /api/ports/5/tags: %d", resp.StatusCode)
	}
}

// While enrolled, each port shows its tags from the stored databases: its tags' ids from
// the unit's database, their names and colours (#rrggbb only, with the ink that reads on
// them) from the tag database; ids not in the list and ports the unit does not have are
// left out. The table's version is the tag database's.
func TestTagsShownWhileEnrolled(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	f.login(t)
	// no database yet: every port has no tags
	ps, _, v := f.portsAndVersion(t)
	if p := ps[5]; p.Tags == nil || len(*p.Tags) != 0 || v != "0" {
		t.Fatalf("port 5 before any database: %+v (version %q)", p.Tags, v)
	}
	f.storeBoth(t)
	ps, body, v := f.portsAndVersion(t)
	want := []tagOnPort{
		{ID: 11, Name: "<b>bold</b>", Color: "#4a5262", Ink: "#ffffff"},
		{ID: 9, Name: "dmz", Color: "#f1c40f", Ink: "#000000"},
		{ID: 7, Name: "firewall", Color: "#c0392b", Ink: "#ffffff", Comment: "the edge"},
	}
	// the ids, by the tags' names; the table they refer to by its version (the tag database's)
	if p := ps[5]; p.Tags == nil || !reflect.DeepEqual(*p.Tags, []uint16{11, 9, 7}) || v != "1.3" {
		t.Fatalf("port 5: %s (version %q)", body, v)
	}
	if p := ps[1]; p.Tags == nil || len(*p.Tags) != 0 {
		t.Fatalf("port 1: %s", body)
	}
	if len(ps) != 16 {
		t.Fatalf("%d ports: %s", len(ps), body)
	}
	_, page := f.get(t, "/port/5")
	for _, s := range []string{`class="tagchip" style="background:#c0392b;color:#ffffff" title="the edge">firewall</span>`,
		`>&lt;b&gt;bold&lt;/b&gt;</span>`, `background:#f1c40f;color:#000000`} {
		if !strings.Contains(page, s) {
			t.Errorf("the port's page lacks %s:\n%s", s, page)
		}
	}
	if _, page := f.get(t, "/port/1"); strings.Contains(page, "tagchip") {
		t.Error("port 1's page shows tags")
	}
	if _, page := f.get(t, "/"); !strings.Contains(page, `data-tab="tags"`) {
		t.Error("the settings panel has no Tags tab")
	}
	resp, body := f.get(t, "/api/tags")
	var all tagTable
	if resp.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &all) != nil || !reflect.DeepEqual(all, tagTable{"1.3", want}) {
		t.Fatalf("GET /api/tags: %d %s", resp.StatusCode, body)
	}
	// The display follows the databases stored (each a new version), and the enrolment.
	db := tagDB()
	db["port_tags"] = map[string]any{"5": []int{9}}
	db["version"] = 9
	f.storeDB(t, db)
	if ps, body, v := f.portsAndVersion(t); ps[5].Tags == nil || !reflect.DeepEqual(*ps[5].Tags, []uint16{9}) || v != "1.3" {
		t.Fatalf("after a new database: %s (version %q)", body, v)
	}
	tg := tagsDoc()
	tg["version"] = 4
	tg["tag_list"] = []map[string]any{{"id": 9, "name": "dmz-2", "color": "#f1c40f", "comment": ""}}
	f.storeTags(t, tg)
	if ps, body, v := f.portsAndVersion(t); ps[5].Tags == nil || !reflect.DeepEqual(*ps[5].Tags, []uint16{9}) || v != "1.4" {
		t.Fatalf("after a new tag database: %s (version %q)", body, v)
	}
	resp, body = f.get(t, "/api/tags")
	if json.Unmarshal([]byte(body), &all) != nil || !reflect.DeepEqual(all, tagTable{"1.4", []tagOnPort{{ID: 9, Name: "dmz-2", Color: "#f1c40f", Ink: "#000000"}}}) {
		t.Fatalf("GET /api/tags after a new tag database: %d %s", resp.StatusCode, body)
	}
	// the unit's database without the tag database: its ids name no tag yet
	os.Remove(filepath.Join(f.srv.NetDir, "mothership-tags.json"))
	if ps, body, v := f.portsAndVersion(t); ps[5].Tags == nil || len(*ps[5].Tags) != 0 || v != "0" {
		t.Fatalf("without the tag database: %s (version %q)", body, v)
	}
	os.Remove(filepath.Join(f.srv.NetDir, "mothership.json"))
	if _, body := f.portsWithTags(t); strings.Contains(body, `"tags"`) {
		t.Fatalf("after leaving: %s", body)
	}
}

// A database that is not one (too long, unreadable), either of the two, shows no tags, and
// breaks nothing.
func TestTagsDatabaseDamaged(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	f.login(t)
	for _, file := range []string{"mothership-db.json", "mothership-tags.json"} {
		f.storeBoth(t)
		path := filepath.Join(f.srv.NetDir, file)
		for _, b := range [][]byte{[]byte("not json"), []byte(`{"db":"bm90IGpzb24=","sig":""}`), bytes.Repeat([]byte(" "), MaxDBFile+1)} {
			if err := os.WriteFile(path, b, 0o600); err != nil {
				t.Fatal(err)
			}
			if ps, body, _ := f.portsAndVersion(t); ps[5].Tags == nil || len(*ps[5].Tags) != 0 {
				t.Fatalf("%s %.20q: %s", file, b, body)
			}
		}
	}
}

// uplinkSocket is con-uplink's socket as a test wants it: it records each request line and
// answers it with answer.
type uplinkSocket struct {
	mu     sync.Mutex
	lines  []string
	answer string
	before func() // run before each answer (nil: none)
}

func (f *fixture) fakeSocket(t *testing.T, answer string) *uplinkSocket {
	t.Helper()
	path := filepath.Join(t.TempDir(), "uplink.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	u := &uplinkSocket{answer: answer}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('\n')
			u.mu.Lock()
			u.lines = append(u.lines, strings.TrimSpace(line))
			a, before := u.answer, u.before
			u.mu.Unlock()
			if before != nil {
				before()
			}
			c.Write([]byte(a + "\n"))
			c.Close()
		}
	}()
	f.srv.UplinkSocket = path
	return u
}

func (u *uplinkSocket) answerWith(a string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.answer = a
}

func (u *uplinkSocket) got() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.lines...)
}

func (f *fixture) audit(t *testing.T) string {
	t.Helper()
	b, _ := os.ReadFile(f.srv.AuditPath)
	return string(b)
}

// A manager's change goes to the primary through con-uplink's socket, and is in the unit's
// activity record; nothing is written on the unit (the next database brings it).
func TestSetPortTagsThroughTheUplink(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	f.storeBoth(t)
	stored, _ := os.ReadFile(filepath.Join(f.srv.NetDir, "mothership-db.json"))
	up := f.fakeSocket(t, `{"ok":true}`)
	f.login(t)
	resp, body := f.send(t, "POST", "/api/ports/5/tags", `{"tags":[9,7]}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST: %d %s", resp.StatusCode, body)
	}
	if got := up.got(); len(got) != 1 || got[0] != `{"op":"set-port-tags","port":5,"tags":[9,7],"user":"admin"}` {
		t.Fatalf("the uplink was asked %q", got)
	}
	if a := f.audit(t); !strings.Contains(a, "port 5 tags set through mothership: dmz, firewall") {
		t.Fatalf("the activity record: %s", a)
	}
	if now, _ := os.ReadFile(filepath.Join(f.srv.NetDir, "mothership-db.json")); !bytes.Equal(now, stored) {
		t.Fatal("the stored database was changed")
	}
	if ps, _ := f.portsWithTags(t); len(*ps[5].Tags) != 3 {
		t.Fatal("the tags shown changed before the database")
	}
	// No tags at all.
	if resp, body := f.send(t, "POST", "/api/ports/5/tags", `{"tags":[]}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("POST none: %d %s", resp.StatusCode, body)
	}
	if got := up.got(); len(got) != 2 || got[1] != `{"op":"set-port-tags","port":5,"tags":[],"user":"admin"}` {
		t.Fatalf("the uplink was asked %q", got)
	}
	if a := f.audit(t); !strings.Contains(a, "port 5 tags set through mothership: none") {
		t.Fatalf("the activity record: %s", a)
	}
	// mothership's refusal, with its reason.
	up.answerWith(`{"ok":false,"error":"A port carries at most 8 tags (9 were given)."}`)
	resp, body = f.send(t, "POST", "/api/ports/5/tags", `{"tags":[1,2,3,4,5,6,7,8,9]}`)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "A port carries at most 8 tags (9 were given).") {
		t.Fatalf("refused: %d %s", resp.StatusCode, body)
	}
	// Unreachable, as con-uplink says.
	up.answerWith(`{"ok":false,"error":"mothership cannot be reached"}`)
	resp, body = f.send(t, "POST", "/api/ports/5/tags", `{"tags":[7]}`)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "mothership cannot be reached") {
		t.Fatalf("unreachable: %d %s", resp.StatusCode, body)
	}
	if a := f.audit(t); strings.Count(a, "tags set through mothership") != 2 {
		t.Fatalf("a refusal was recorded as a change: %s", a)
	}
}

// Without con-uplink (not running, or its socket gone) the change is refused at once as
// unreachable, nothing kept.
// A tag named again and again: once to mothership, once in the record.
func TestSetPortTagsRepeatsLeftOut(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	f.storeBoth(t)
	up := f.fakeSocket(t, `{"ok":true}`)
	f.login(t)
	if resp, body := f.send(t, "POST", "/api/ports/5/tags", `{"tags":[9`+strings.Repeat(",7,9", 240)+`]}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("POST: %d %s", resp.StatusCode, body)
	}
	if got := up.got(); len(got) != 1 || got[0] != `{"op":"set-port-tags","port":5,"tags":[9,7],"user":"admin"}` {
		t.Fatalf("the uplink was asked %q", got)
	}
	if a := f.audit(t); !strings.Contains(a, "port 5 tags set through mothership: dmz, firewall\n") {
		t.Fatalf("the activity record: %s", a)
	}
}

func TestSetPortTagsNoUplink(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	f.srv.UplinkSocket = filepath.Join(t.TempDir(), "uplink.sock")
	f.login(t)
	resp, body := f.send(t, "POST", "/api/ports/5/tags", `{"tags":[7]}`)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, `"mothership cannot be reached"`) {
		t.Fatalf("POST: %d %s", resp.StatusCode, body)
	}
	if _, err := os.Stat(filepath.Join(f.srv.NetDir, "mothership-db.json")); err == nil {
		t.Fatal("something was stored")
	}
}

// Only those who manage the port set its tags: a user who may only use or watch it gets
// 403, from our own pages only; the tag list is for those who manage a port.
func TestSetPortTagsRights(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	f.storeBoth(t)
	up := f.fakeSocket(t, `{"ok":true}`)
	if err := f.srv.Users.Create("ursula", "ursula's password", auth.RoleUser, []int{5}, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Users.SetAccess("ursula", []int{6}, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Users.Create("mo", "mo's long password", auth.RoleUser, []int{}, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Users.SetAccess("mo", nil, []int{5}); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Users.Create("nell", "nell's password", auth.RoleUser, []int{}, nil, false); err != nil {
		t.Fatal(err)
	}
	f.loginAs(t, "nell", "nell's password")
	if resp, _ := f.get(t, "/api/tags"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("GET /api/tags by a user given no port: %d", resp.StatusCode)
	}
	f.loginAs(t, "ursula", "ursula's password")
	if ps, body := f.portsWithTags(t); ps[5].Tags == nil || len(*ps[5].Tags) != 3 {
		t.Fatalf("a user of the port sees its tags: %s", body)
	}
	// The table the ids refer to is for anyone who may see a port.
	if resp, body := f.get(t, "/api/tags"); resp.StatusCode != http.StatusOK || !strings.Contains(body, "firewall") {
		t.Errorf("GET /api/tags by a user of a port: %d %s", resp.StatusCode, body)
	}
	for _, n := range []string{"5", "6"} {
		if resp, _ := f.send(t, "POST", "/api/ports/"+n+"/tags", `{"tags":[7]}`); resp.StatusCode != http.StatusForbidden {
			t.Errorf("a user who may use or watch port %s set its tags: %d", n, resp.StatusCode)
		}
	}
	f.loginAs(t, "mo", "mo's long password")
	if resp, body := f.send(t, "POST", "/api/ports/5/tags", `{"tags":[7]}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("the port's manager: %d %s", resp.StatusCode, body)
	}
	if resp, _ := f.send(t, "POST", "/api/ports/6/tags", `{"tags":[7]}`); resp.StatusCode != http.StatusForbidden {
		t.Errorf("another port: %d", resp.StatusCode)
	}
	if resp, _ := f.get(t, "/api/tags"); resp.StatusCode != http.StatusOK {
		t.Errorf("GET /api/tags by a manager: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("POST", f.ts.URL+"/api/ports/5/tags", strings.NewReader(`{"tags":[7]}`))
	req.Header.Set("Origin", "https://elsewhere.example")
	if resp, err := f.client.Do(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("from another site: %v %v", resp, err)
	}
	for _, c := range []struct {
		path, body string
		want       int
	}{
		{"/api/ports/17/tags", `{"tags":[7]}`, http.StatusNotFound},
		{"/api/ports/05/tags", `{"tags":[7]}`, http.StatusNotFound},
		{"/api/ports/5/tags", `{"tags":[70000]}`, http.StatusBadRequest},
		{"/api/ports/5/tags", `{"tags":[7],"more":1}`, http.StatusBadRequest},
		{"/api/ports/5/tags", `[7]`, http.StatusBadRequest},
		{"/api/ports/5/tags", `{"tags":[` + strings.Repeat("7,", 1100) + `7]}`, http.StatusRequestEntityTooLarge},
	} {
		if resp, body := f.send(t, "POST", c.path, c.body); resp.StatusCode != c.want {
			t.Errorf("POST %s %.30s: %d %s, want %d", c.path, c.body, resp.StatusCode, body, c.want)
		}
	}
	if got := up.got(); len(got) != 1 || !strings.Contains(got[0], `"user":"mo"`) {
		t.Fatalf("the uplink was asked %q", got)
	}
}

// While a tag change is on its way, another is refused as busy at once, never queued.
func TestSetPortTagsBusy(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	up := f.fakeSocket(t, `{"ok":true}`)
	f.login(t)
	f.srv.tagAskMu.Lock() // a change on its way
	resp, body := f.send(t, "POST", "/api/ports/5/tags", `{"tags":[7]}`)
	f.srv.tagAskMu.Unlock()
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "busy") {
		t.Fatalf("POST meanwhile: %d %s", resp.StatusCode, body)
	}
	if got := up.got(); len(got) != 0 {
		t.Fatalf("the uplink was asked %q", got)
	}
	if resp, body := f.send(t, "POST", "/api/ports/5/tags", `{"tags":[7]}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("POST after: %d %s", resp.StatusCode, body)
	}
}

// The unit leaving while mothership takes the change: the change was made, and is said so
// and recorded, by ids (the names went with the database).
func TestSetPortTagsUnitLeavesMeanwhile(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	f.storeBoth(t)
	up := f.fakeSocket(t, `{"ok":true}`)
	up.mu.Lock()
	up.before = func() { os.Remove(filepath.Join(f.srv.NetDir, "mothership.json")) }
	up.mu.Unlock()
	f.login(t)
	resp, body := f.send(t, "POST", "/api/ports/5/tags", `{"tags":[9,7]}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "mothership took the change") {
		t.Fatalf("POST: %d %s", resp.StatusCode, body)
	}
	if a := f.audit(t); !strings.Contains(a, "port 5 tags set through mothership: #9, #7") {
		t.Fatalf("the activity record: %s", a)
	}
}

// At the limits (1024 tags of the longest names and comments, in characters that the
// web UI's JSON escapes to 6 bytes each, 8 on every port of a 48-port database), /api/ports, read every 2 s, stays
// small: it carries ids, and the table is read once per version.
func TestTagsAtTheLimitsSmallPorts(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	list := make([]map[string]any, 0, 1024)
	for i := 1; i <= 1024; i++ {
		list = append(list, map[string]any{"id": i, "name": fmt.Sprintf("%04d", i) + strings.Repeat("<", 60),
			"color": "#c0392b", "comment": strings.Repeat("&", 128)})
	}
	pt := map[string]any{}
	for n := 1; n <= 48; n++ {
		ids := []int{}
		for k := 0; k < 8; k++ {
			ids = append(ids, 1009+k)
		}
		pt[fmt.Sprint(n)] = ids
	}
	db, tg := tagDB(), tagsDoc()
	db["port_tags"], tg["tag_list"] = pt, list
	f.storeDB(t, db)
	f.storeTags(t, tg)
	f.login(t)
	ps, body, v := f.portsAndVersion(t)
	if len(ps) != 16 || len(*ps[16].Tags) != 8 || v != "1.3" {
		t.Fatalf("%d ports, port 16 %v, version %q", len(ps), ps[16].Tags, v)
	}
	if len(body) > 16*1024 {
		t.Fatalf("/api/ports is %d bytes at the limits", len(body))
	}
	t.Logf("/api/ports: %d bytes", len(body))
	resp, table := f.get(t, "/api/tags")
	var tt tagTable
	if resp.StatusCode != http.StatusOK || json.Unmarshal([]byte(table), &tt) != nil || len(tt.Tags) != 1024 {
		t.Fatalf("GET /api/tags: %d, %d tags", resp.StatusCode, len(tt.Tags))
	}
}
