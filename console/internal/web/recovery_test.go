// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/recovery"
	"con-ng/console/internal/recoverycfg"
)

// setupRecovery is setup with the recovery store there, and the administrator logged in.
func setupRecovery(t *testing.T) *fixture {
	t.Helper()
	f := setup(t)
	f.srv.RecoveryFile = filepath.Join(f.srv.NetDir, recoverycfg.File)
	f.srv.RecoveryStore = &recovery.Store{Dir: t.TempDir()}
	f.login(t)
	return f
}

// upload posts one multipart file from our own pages, the filename as given.
func (f *fixture) upload(t *testing.T, filename string, content []byte, origin string) (*http.Response, string) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, err := w.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	part.Write(content)
	w.Close()
	return f.sendRaw(t, "POST", "/api/recovery/files", w.FormDataContentType(), buf.Bytes(), origin)
}

func (f *fixture) sendRaw(t *testing.T, method, path, ctype string, body []byte, origin string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(method, f.ts.URL+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", ctype)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

// inStore is the names of everything in the store, temporary files included.
func (f *fixture) inStore(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(f.srv.RecoveryStore.Dir)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

var recoveryRoutes = []struct{ method, path, body string }{
	{"GET", "/api/recovery", ""},
	{"PUT", "/api/recovery", `{"enabled":true}`},
	{"PUT", "/api/recovery/sftp-password", `{"password":"a long password"}`},
	{"PUT", "/api/recovery/sftp-keys", `{"keys":[]}`},
	{"GET", "/api/recovery/files", ""},
	{"POST", "/api/recovery/files", ""},
	{"GET", "/api/recovery/files/a.bin", ""},
	{"DELETE", "/api/recovery/files/a.bin", ""},
}

func TestRecoveryAdminOnly(t *testing.T) {
	f := setupRecovery(t)
	if err := os.WriteFile(filepath.Join(f.srv.RecoveryStore.Dir, "a.bin"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Users.Create("bob", "bob's password", auth.RoleUser, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	f.loginAs(t, "bob", "bob's password")
	for _, r := range recoveryRoutes {
		resp, body := f.send(t, r.method, r.path, r.body)
		if resp.StatusCode != http.StatusForbidden || strings.Contains(body, "secret") {
			t.Errorf("%s %s as a plain user: %d %s", r.method, r.path, resp.StatusCode, body)
		}
	}
	if _, err := os.Stat(f.srv.RecoveryFile); !os.IsNotExist(err) {
		t.Errorf("a plain user changed the setting: %v", err)
	}
	if got := f.inStore(t); !slices.Equal(got, []string{"a.bin"}) {
		t.Errorf("the store: %v", got)
	}
}

func TestRecoveryOtherOrigin(t *testing.T) {
	f := setupRecovery(t)
	resp, body := f.upload(t, "a.bin", []byte("x"), "https://elsewhere")
	if resp.StatusCode != http.StatusForbidden || len(f.inStore(t)) != 0 {
		t.Errorf("an upload from another origin: %d %s %v", resp.StatusCode, body, f.inStore(t))
	}
}

func TestRecoveryNotThere(t *testing.T) {
	f := setup(t)
	f.login(t)
	for _, r := range recoveryRoutes {
		if resp, body := f.send(t, r.method, r.path, r.body); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s %s with no RecoveryFile: %d %s", r.method, r.path, resp.StatusCode, body)
		}
	}
}

func TestRecoveryGetDefault(t *testing.T) {
	f := setupRecovery(t)
	resp, body := f.get(t, "/api/recovery")
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	for _, want := range []string{`"enabled":false`, `"listen":[]`, `"size_cap_mib":256`, `"slow_clients":true`,
		`"tftp_upload":false`, `"sftp_enabled":false`, `"sftp_password_set":false`, `"sftp_keys":[]`, `"mounted":true`} {
		if !strings.Contains(body, want) {
			t.Errorf("lacks %s: %s", want, body)
		}
	}
	if strings.Contains(body, "sftp_hash") {
		t.Errorf("carries the hash: %s", body)
	}
	var got struct {
		Store struct{ Used, Free, Total int64 }
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil || got.Store.Total <= 0 || got.Store.Free <= 0 {
		t.Errorf("the store's size: %v %s", err, body)
	}
}

func TestRecoveryPutValidates(t *testing.T) {
	f := setupRecovery(t)
	resp, body := f.send(t, "PUT", "/api/recovery", `{"enabled":true,"listen":["eth2"],"size_cap_mib":256}`)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "eth2") {
		t.Errorf("eth2: %d %s", resp.StatusCode, body)
	}
	if _, err := os.Stat(f.srv.RecoveryFile); !os.IsNotExist(err) {
		t.Errorf("an invalid setting was saved: %v", err)
	}
	if resp, body := f.send(t, "PUT", "/api/recovery", `{"sftp_hash":"$6$x$y"}`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a hash in the body: %d %s", resp.StatusCode, body)
	}
	resp, body = f.send(t, "PUT", "/api/recovery",
		`{"enabled":true,"listen":["eth0"],"size_cap_mib":256,"slow_clients":true,"tftp_upload":false,"sftp_enabled":false}`)
	if resp.StatusCode != 200 || !strings.Contains(body, `"enabled":true`) || !strings.Contains(body, `"listen":["eth0"]`) {
		t.Fatalf("a valid setting: %d %s", resp.StatusCode, body)
	}
	c, err := recoverycfg.Load(f.srv.RecoveryFile)
	if err != nil || !c.Enabled || !slices.Equal(c.Listen, []string{"eth0"}) {
		t.Errorf("saved: %v %+v", err, c)
	}
	if want := "recovery TFTP: on, eth0, 256 MiB, slow, upload off, sftp off"; !strings.Contains(f.audit(t), want) {
		t.Errorf("the record lacks %q: %s", want, f.audit(t))
	}
}

// The body carries neither the hash nor the keys: a change of the setting keeps them.
func TestRecoveryPutKeepsCredentials(t *testing.T) {
	f := setupRecovery(t)
	c := recoverycfg.Default()
	c.SFTPHash, c.SFTPKeys = "$6$salt$hash", []string{testKey}
	c.Listen = []string{"eth1"}
	if err := recoverycfg.Save(f.srv.RecoveryFile, c); err != nil {
		t.Fatal(err)
	}
	if resp, body := f.send(t, "PUT", "/api/recovery", `{"sftp_enabled":true,"tftp_upload":true,"slow_clients":false}`); resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	got, err := recoverycfg.Load(f.srv.RecoveryFile)
	if err != nil || got.SFTPHash != c.SFTPHash || !slices.Equal(got.SFTPKeys, c.SFTPKeys) || !got.SFTPEnabled ||
		!got.TFTPUpload || got.SlowClients || !slices.Equal(got.Listen, c.Listen) || got.SizeCapMiB != 256 {
		t.Errorf("%v %+v", err, got)
	}
	if want := "recovery TFTP: off, eth1, 256 MiB, slow off, upload on, sftp on"; !strings.Contains(f.audit(t), want) {
		t.Errorf("the record lacks %q: %s", want, f.audit(t))
	}
}

func TestRecoverySftpPassword(t *testing.T) {
	f := setupRecovery(t)
	for _, pw := range []string{"1234567", strings.Repeat("x", 129)} {
		resp, body := f.send(t, "PUT", "/api/recovery/sftp-password", `{"password":"`+pw+`"}`)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%d characters: %d %s", len(pw), resp.StatusCode, body)
		}
	}
	resp, body := f.send(t, "PUT", "/api/recovery/sftp-password", `{"password":"12345678"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("8 characters: %d %s", resp.StatusCode, body)
	}
	_, body = f.get(t, "/api/recovery")
	if !strings.Contains(body, `"sftp_password_set":true`) || strings.Contains(body, "$6$") || strings.Contains(body, "sftp_hash") {
		t.Errorf("GET: %s", body)
	}
	c, err := recoverycfg.Load(f.srv.RecoveryFile)
	if err != nil || !auth.VerifyPassword(c.SFTPHash, "12345678") {
		t.Errorf("the hash: %v %q", err, c.SFTPHash)
	}
	log := f.audit(t)
	if !strings.Contains(log, "recovery TFTP: the device account's password set") || strings.Contains(log, "12345678") {
		t.Errorf("the record: %s", log)
	}
}

func TestRecoverySftpKeys(t *testing.T) {
	f := setupRecovery(t)
	for _, body := range []string{`{"keys":["ssh-rsa AAAA me"]}`, `{}`} {
		if resp, got := f.send(t, "PUT", "/api/recovery/sftp-keys", body); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d %s", body, resp.StatusCode, got)
		}
	}
	spaced := strings.ReplaceAll(testKey, " ", "   ")
	resp, body := f.send(t, "PUT", "/api/recovery/sftp-keys", `{"keys":["","# a comment","`+spaced+`"]}`)
	if resp.StatusCode != 200 || !strings.Contains(body, `"sftp_keys":["`+testKey+`"]`) {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if want := "recovery TFTP: the device account's SSH keys set (1)"; !strings.Contains(f.audit(t), want) {
		t.Errorf("the record lacks %q: %s", want, f.audit(t))
	}
	if resp, body := f.send(t, "PUT", "/api/recovery/sftp-keys", `{"keys":[]}`); resp.StatusCode != 200 || !strings.Contains(body, `"sftp_keys":[]`) {
		t.Errorf("cleared: %d %s", resp.StatusCode, body)
	}
}

func TestRecoveryUploadListDelete(t *testing.T) {
	f := setupRecovery(t)
	if _, body := f.get(t, "/api/recovery/files"); strings.TrimSpace(body) != "[]" {
		t.Errorf("an empty store: %s", body)
	}
	content := bytes.Repeat([]byte{0, 1, 2, '\r', '\n'}, 100000)
	resp, body := f.upload(t, "a.bin", content, f.ts.URL)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("upload: %d %s", resp.StatusCode, body)
	}
	_, body = f.get(t, "/api/recovery/files")
	var files []struct {
		Name string `json:"name"`
		Size int64  `json:"size"`
		Mod  string `json:"mod"`
	}
	if err := json.Unmarshal([]byte(body), &files); err != nil || len(files) != 1 || files[0].Name != "a.bin" ||
		files[0].Size != int64(len(content)) || files[0].Mod == "" {
		t.Fatalf("list: %v %s", err, body)
	}
	resp, body = f.get(t, "/api/recovery/files/a.bin")
	if resp.StatusCode != 200 || body != string(content) || resp.Header.Get("Content-Disposition") != `attachment; filename="a.bin"` ||
		resp.Header.Get("Content-Type") != "application/octet-stream" {
		t.Errorf("download: %d, %d bytes, %v", resp.StatusCode, len(body), resp.Header)
	}
	if resp, body := f.send(t, "DELETE", "/api/recovery/files/a.bin", ""); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete: %d %s", resp.StatusCode, body)
	}
	if _, body := f.get(t, "/api/recovery/files"); strings.TrimSpace(body) != "[]" {
		t.Errorf("after the delete: %s", body)
	}
	for _, want := range []string{fmt.Sprintf("recovery TFTP: uploaded a.bin (%d bytes)", len(content)), "recovery TFTP: deleted a.bin"} {
		if !strings.Contains(f.audit(t), want) {
			t.Errorf("the record lacks %q: %s", want, f.audit(t))
		}
	}
}

func TestRecoveryDeleteAndDownloadRefused(t *testing.T) {
	f := setupRecovery(t)
	dir := f.srv.RecoveryStore.Dir
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("secret"), 0o600)
	if err := os.Symlink(secret, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	os.Mkdir(filepath.Join(dir, "sub"), 0o755)
	os.WriteFile(filepath.Join(dir, ".tmp-abc"), []byte("half"), 0o644)
	for _, c := range []struct {
		method, name string
		status       int
	}{
		{"DELETE", "none", 404}, {"DELETE", "sub", 404}, {"DELETE", ".tmp-abc", 400}, {"DELETE", "a%2fb", 400},
		{"GET", "none", 404}, {"GET", "sub", 404}, {"GET", "link", 404}, {"GET", ".tmp-abc", 400}, {"GET", "a%2fb", 400},
	} {
		resp, body := f.send(t, c.method, "/api/recovery/files/"+c.name, "")
		if resp.StatusCode != c.status || strings.Contains(body, "secret\n") || body == "secret" {
			t.Errorf("%s %s: %d %s, want %d", c.method, c.name, resp.StatusCode, body, c.status)
		}
	}
	// A name only sftp can make is still removable.
	os.WriteFile(filepath.Join(dir, "my config"), []byte("x"), 0o644)
	if resp, body := f.send(t, "DELETE", "/api/recovery/files/my%20config", ""); resp.StatusCode != http.StatusNoContent {
		t.Errorf("delete of a name with a space: %d %s", resp.StatusCode, body)
	}
}

func TestRecoveryUploadBadName(t *testing.T) {
	f := setupRecovery(t)
	for _, name := range []string{"../x", "a/b", ".hidden", "with space", ""} {
		resp, body := f.upload(t, name, []byte("x"), f.ts.URL)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, `"error"`) {
			t.Errorf("%q: %d %s", name, resp.StatusCode, body)
		}
	}
	if got := f.inStore(t); len(got) != 0 {
		t.Errorf("the store: %v", got)
	}
}

func TestRecoveryUploadBroken(t *testing.T) {
	f := setupRecovery(t)
	// Cut off before the closing boundary.
	body := "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\n\r\nhalf of it"
	resp, got := f.sendRaw(t, "POST", "/api/recovery/files", "multipart/form-data; boundary=b", []byte(body), f.ts.URL)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("cut off: %d %s", resp.StatusCode, got)
	}
	body = "--b\r\nContent-Disposition: form-data; name=\"other\"\r\n\r\nx\r\n--b--\r\n"
	if resp, got := f.sendRaw(t, "POST", "/api/recovery/files", "multipart/form-data; boundary=b", []byte(body), f.ts.URL); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("no file part: %d %s", resp.StatusCode, got)
	}
	if resp, got := f.send(t, "POST", "/api/recovery/files", "{}"); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("not multipart: %d %s", resp.StatusCode, got)
	}
	if got := f.inStore(t); len(got) != 0 {
		t.Errorf("the store: %v", got)
	}
}

func TestRecoveryUploadFull(t *testing.T) {
	f := setupRecovery(t)
	old := recoveryUsage
	t.Cleanup(func() { recoveryUsage = old })
	recoveryUsage = func(recovery.Store) (int64, int64, int64, error) { return 0, 10, 10, nil }
	// Over the free space, within the body's allowance; and over that too.
	for _, size := range []int{100, 200 << 10} {
		resp, body := f.upload(t, "a.bin", make([]byte, size), f.ts.URL)
		if resp.StatusCode != http.StatusInsufficientStorage || !strings.Contains(body, `"error":"the store is full"`) {
			t.Errorf("%d bytes: %d %s", size, resp.StatusCode, body)
		}
	}
	if got := f.inStore(t); len(got) != 0 {
		t.Errorf("the store: %v", got)
	}
	if strings.Contains(f.audit(t), "uploaded") {
		t.Errorf("recorded: %s", f.audit(t))
	}
	// Just what is free fits.
	if resp, body := f.upload(t, "a.bin", make([]byte, 10), f.ts.URL); resp.StatusCode != http.StatusCreated {
		t.Errorf("10 bytes: %d %s", resp.StatusCode, body)
	}
}

func TestRecoveryNoStore(t *testing.T) {
	f := setupRecovery(t)
	f.srv.RecoveryStore.Dir = filepath.Join(f.srv.RecoveryStore.Dir, "gone")
	const want = `{"error":"the store is not mounted (no log card, or the service is off)"}`
	check := func(method, path string, resp *http.Response, body string) {
		t.Helper()
		if resp.StatusCode != http.StatusConflict || strings.TrimSpace(body) != want {
			t.Errorf("%s %s: %d %s", method, path, resp.StatusCode, body)
		}
	}
	for _, r := range [][2]string{{"GET", "/api/recovery/files"}, {"GET", "/api/recovery/files/a"}, {"DELETE", "/api/recovery/files/a"}} {
		resp, body := f.send(t, r[0], r[1], "")
		check(r[0], r[1], resp, body)
	}
	resp, body := f.upload(t, "a.bin", []byte("x"), f.ts.URL)
	check("POST", "/api/recovery/files", resp, body)
	_, body = f.get(t, "/api/recovery")
	if !strings.Contains(body, `"store":{"free":0,"mounted":false,"total":0,"used":0}`) {
		t.Errorf("GET: %s", body)
	}
	// The setting can still be changed: it is what brings the store up.
	if resp, body := f.send(t, "PUT", "/api/recovery", `{"enabled":true}`); resp.StatusCode != 200 {
		t.Errorf("PUT: %d %s", resp.StatusCode, body)
	}
}

func TestAllOffersHasRecovery(t *testing.T) {
	if !slices.Contains(AllOffers, "recovery-tftp") || !slices.IsSorted(AllOffers) {
		t.Errorf("AllOffers = %v", AllOffers)
	}
}
