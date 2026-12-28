// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// An Ed25519 public key as OpenSSH writes it: the wire blob starts with the key type.
func edKey(t *testing.T, seed byte) string {
	t.Helper()
	blob := []byte{0, 0, 0, 11}
	blob = append(blob, "ssh-ed25519"...)
	blob = append(blob, 0, 0, 0, 32)
	for i := 0; i < 32; i++ {
		blob = append(blob, seed+byte(i))
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
}

func TestNewHashRounds(t *testing.T) {
	h, err := HashPassword("x")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$6$rounds=2500$") {
		t.Errorf("new hash %q: want 2500 rounds (about a second on the unit)", h)
	}
}

func TestUIDs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	s, _ := OpenStore(path)
	for _, n := range []string{"alice", "bob", "carol"} {
		if err := s.SetPassword(n, "pw", RoleUser); err != nil {
			t.Fatal(err)
		}
	}
	want := map[string]int{"alice": 2000, "bob": 2001, "carol": 2002}
	for n, uid := range want {
		if u, _ := s.Lookup(n); u.UID != uid {
			t.Errorf("%s has uid %d, want %d", n, u.UID, uid)
		}
	}
	if err := s.Delete("bob"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("bob"); err == nil {
		t.Error("deleting an unknown user is not an error")
	}
	s.SetPassword("dave", "pw", RoleUser)
	if u, _ := s.Lookup("dave"); u.UID != 2003 {
		t.Errorf("dave has uid %d, want 2003 (a deleted user's uid is not given again)", u.UID)
	}
	// A new password keeps the uid, the role and the keys.
	k := edKey(t, 1)
	if err := s.SetKeys("alice", []string{k}); err != nil {
		t.Fatal(err)
	}
	s.SetPassword("alice", "new", "")
	if u, _ := s.Lookup("alice"); u.UID != 2000 || u.Role != RoleUser || len(u.Keys) != 1 || u.Keys[0] != k {
		t.Errorf("after a new password: %+v", u)
	}
}

func TestUIDsGivenOnRead(t *testing.T) {
	// A file from slice 1 has no uids: they are given in file order, the same every time.
	path := filepath.Join(t.TempDir(), "users.json")
	h, _ := HashPassword("pw")
	data := `{"users":[{"name":"zed","hash":"` + h + `","role":"admin"},{"name":"amy","hash":"` + h + `","role":"user"}]}`
	os.WriteFile(path, []byte(data), 0o600)
	for i := 0; i < 2; i++ {
		s, err := OpenStore(path)
		if err != nil {
			t.Fatal(err)
		}
		z, _ := s.Lookup("zed")
		a, _ := s.Lookup("amy")
		if z.UID != 2000 || a.UID != 2001 {
			t.Fatalf("read %d: zed %d, amy %d; want 2000, 2001", i, z.UID, a.UID)
		}
	}
}

func TestSetKeys(t *testing.T) {
	s, _ := OpenStore(filepath.Join(t.TempDir(), "users.json"))
	s.SetPassword("alice", "pw", RoleUser)
	good := edKey(t, 7)
	if err := s.SetKeys("alice", []string{good + " alice@laptop", edKey(t, 9)}); err != nil {
		t.Fatalf("two good keys: %v", err)
	}
	if u, _ := s.Lookup("alice"); len(u.Keys) != 2 || u.Keys[0] != good+" alice@laptop" {
		t.Errorf("keys kept: %q", u.Keys)
	}
	rsaBlob := base64.StdEncoding.EncodeToString(append([]byte{0, 0, 0, 7}, "ssh-rsa"...))
	bad := map[string]string{
		"another type":         "ssh-rsa " + rsaBlob,
		"options":              `command="sh" ` + good,
		"bad base64":           "ssh-ed25519 !!!!",
		"blob of another type": "ssh-ed25519 " + rsaBlob,
		"control character":    good + " a\x1bb",
		"nothing":              "",
		"type only":            "ssh-ed25519",
		"newline inside":       good + "\n" + good,
	}
	for what, line := range bad {
		if err := s.SetKeys("alice", []string{line}); err == nil {
			t.Errorf("%s: accepted %q", what, line)
		}
	}
	if u, _ := s.Lookup("alice"); len(u.Keys) != 2 {
		t.Errorf("a refused change altered the keys: %q", u.Keys)
	}
	if err := s.SetKeys("nobody", []string{good}); err == nil {
		t.Error("keys for an unknown user are accepted")
	}
	if err := s.SetKeys("alice", nil); err != nil {
		t.Errorf("removing all keys: %v", err)
	}
}

func TestSystemNamesRefused(t *testing.T) {
	s, _ := OpenStore(filepath.Join(t.TempDir(), "users.json"))
	for _, n := range []string{"root", "daemon", "bin", "sys", "sync", "mail", "www-data", "operator", "nobody", "sshd", "consoled", "recovery", "con-neigh", "condev", "conproxy", "condial"} {
		if err := s.SetPassword(n, "pw", RoleUser); err == nil {
			t.Errorf("a user named %q is accepted: it is a system account", n)
		}
	}
}

// Those of the services, on whichever make they run.
func TestServiceNamesRefused(t *testing.T) {
	s, _ := OpenStore(filepath.Join(t.TempDir(), "users.json"))
	for _, n := range []string{"uplink", "lighttpd"} {
		if err := s.SetPassword(n, "pw", RoleUser); err == nil {
			t.Errorf("a user named %q is accepted: it is a system account", n)
		}
		if err := s.Create(n, "pw", RoleUser, nil, nil, false); err == nil {
			t.Errorf("a user named %q is made: it is a system account", n)
		}
	}
}

func TestReloadAfterAnotherWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	service, _ := OpenStore(path)
	if _, ok := service.Lookup("alice"); ok {
		t.Fatal("alice before the account exists")
	}
	// The root-run command on the unit writes the file while the service runs.
	cmd, _ := OpenStore(path)
	cmd.SetPassword("alice", "pw", RoleUser)
	if _, ok := service.Lookup("alice"); !ok {
		t.Error("the service does not see a user added by another process")
	}
	if _, ok := service.Check("alice", "pw"); !ok {
		t.Error("the service cannot check the new user's password")
	}
	// A damaged rewrite: the service keeps what it had.
	time.Sleep(10 * time.Millisecond) // a different modification time
	os.WriteFile(path, []byte("{damaged"), 0o600)
	if _, ok := service.Lookup("alice"); !ok {
		t.Error("a damaged file emptied the service's list")
	}
	cmd.Delete("alice") // writes a whole file again
	if _, ok := service.Lookup("alice"); ok {
		t.Error("the service still sees a deleted user")
	}
	if n := len(service.Users()); n != 0 {
		t.Errorf("Users after the delete: %d", n)
	}
}

func TestMakeDefault(t *testing.T) {
	s, err := OpenStore(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	made, err := s.MakeDefault()
	if err != nil || !made {
		t.Fatalf("MakeDefault on an empty store: %v, %v", made, err)
	}
	u, ok := s.Check(DefaultName, DefaultPassword)
	if !ok || u.Role != RoleAdmin || !u.MustChange {
		t.Errorf("default user: %+v, %v; want an administrator who must change the password", u, ok)
	}
	if DefaultName != "admin" || DefaultPassword != "admin" {
		t.Errorf("the default is %s/%s; the documents say admin/admin", DefaultName, DefaultPassword)
	}
	// With a user there already, nothing is made or changed.
	if err := s.SetPassword(DefaultName, "changed", ""); err != nil {
		t.Fatal(err)
	}
	if made, err := s.MakeDefault(); err != nil || made {
		t.Errorf("MakeDefault with a user: %v, %v; want nothing done", made, err)
	}
	if _, ok := s.Check(DefaultName, "changed"); !ok {
		t.Error("MakeDefault changed an existing user's password")
	}
}

func TestSetPasswordClearsMustChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	s, _ := OpenStore(path)
	s.MakeDefault()
	if err := s.SetPassword(DefaultName, "a new one", ""); err != nil {
		t.Fatal(err)
	}
	again, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := again.Lookup(DefaultName); u.MustChange {
		t.Error("still must change the password after a new one was set")
	}
}

func TestLastAdminKept(t *testing.T) {
	s, _ := OpenStore(filepath.Join(t.TempDir(), "users.json"))
	s.SetPassword("alice", "pw", RoleAdmin)
	s.SetPassword("bob", "pw", RoleUser)
	if err := s.Delete("alice"); err == nil {
		t.Error("the last administrator was deleted")
	}
	if err := s.Delete("bob"); err != nil {
		t.Errorf("an ordinary user: %v", err)
	}
	if err := s.Delete("alice"); err == nil {
		t.Error("the last user, an administrator, was deleted")
	}
	s.SetPassword("carol", "pw", RoleAdmin)
	if err := s.Delete("alice"); err != nil {
		t.Errorf("one of two administrators: %v", err)
	}
}

func TestSetRole(t *testing.T) {
	s, _ := OpenStore(filepath.Join(t.TempDir(), "users.json"))
	s.SetPassword("alice", "pw", RoleAdmin)
	s.SetPassword("bob", "pw", RoleUser)
	if err := s.SetRole("bob", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.Lookup("bob"); u.Role != RoleAdmin {
		t.Errorf("bob: %+v", u)
	}
	if err := s.SetRole("bob", "root"); err == nil {
		t.Error("an unknown role was accepted")
	}
	if err := s.SetRole("nobody-here", RoleAdmin); err == nil {
		t.Error("a role for an unknown user was accepted")
	}
	if err := s.SetRole("alice", RoleUser); err != nil {
		t.Errorf("one of two administrators made a user: %v", err)
	}
	if err := s.SetRole("bob", RoleUser); err == nil {
		t.Error("the last administrator was made a user")
	}
}

func TestPortsPerUser(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	s, _ := OpenStore(path)
	s.SetPassword("alice", "pw", RoleAdmin)
	s.SetPassword("bob", "pw", RoleUser)
	bob, _ := s.Lookup("bob")
	if !bob.MayUse(1) || !bob.MayUse(48) {
		t.Error("a user with no ports stored may not use every port")
	}
	if err := s.SetPorts("bob", []int{5, 1, 3}); err != nil {
		t.Fatal(err)
	}
	bob, _ = s.Lookup("bob")
	if !bob.MayUse(1) || !bob.MayUse(3) || bob.MayUse(2) || bob.MayUse(16) {
		t.Errorf("bob with ports %v", bob.Ports)
	}
	if fmt.Sprint(bob.Ports) != "[1 3 5]" {
		t.Errorf("stored %v, want sorted", bob.Ports)
	}
	again, _ := OpenStore(path)
	if b, _ := again.Lookup("bob"); fmt.Sprint(b.Ports) != "[1 3 5]" {
		t.Errorf("after reopening: %v", b.Ports)
	}
	if err := s.SetPorts("bob", []int{}); err != nil {
		t.Fatal(err)
	}
	if b, _ := s.Lookup("bob"); b.MayUse(1) {
		t.Error("a user with no ports at all may use port 1")
	}
	if b, _ := again.Lookup("bob"); b.Ports == nil || b.MayUse(1) {
		t.Errorf("no ports at all became all ports after reopening: %v", b.Ports)
	}
	if err := s.SetPorts("alice", []int{2}); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.Lookup("alice"); !a.MayUse(1) {
		t.Error("an administrator was held to ports")
	}
	for _, bad := range [][]int{{0}, {49}, {1, 1}, {-3}} {
		if err := s.SetPorts("bob", bad); err == nil {
			t.Errorf("ports %v were accepted", bad)
		}
	}
	if err := s.SetPorts("nobody-here", nil); err == nil {
		t.Error("ports for an unknown user were accepted")
	}
	if err := s.SetPorts("bob", nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := again.Lookup("bob"); b.Ports != nil || !b.MayUse(7) {
		t.Errorf("all ports again: %v", b.Ports)
	}
}

func TestResetPasswordMustChange(t *testing.T) {
	s, _ := OpenStore(filepath.Join(t.TempDir(), "users.json"))
	s.SetPassword("bob", "first one", RoleUser)
	if err := s.ResetPassword("bob", "given by admin"); err != nil {
		t.Fatal(err)
	}
	if u, ok := s.Check("bob", "given by admin"); !ok || !u.MustChange {
		t.Errorf("after a reset: %+v, %v", u, ok)
	}
	if err := s.ResetPassword("nobody-here", "x"); err == nil {
		t.Error("a reset for an unknown user was accepted")
	}
}

func TestCreateWhole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	s, _ := OpenStore(path)
	if err := s.Create("carol", "her password", RoleUser, []int{2, 4}, []string{edKey(t, 1)}, true); err != nil {
		t.Fatal(err)
	}
	u, ok := s.Check("carol", "her password")
	if !ok || u.Role != RoleUser || fmt.Sprint(u.Ports) != "[2 4]" || len(u.Keys) != 1 || !u.MustChange || u.UID < FirstUID {
		t.Errorf("carol: %+v", u)
	}
	if err := s.Create("carol", "x", RoleUser, nil, nil, false); err == nil {
		t.Error("a second carol was made")
	}
	if err := s.Create("dave", "pw", RoleUser, nil, []string{"ssh-rsa AAAA"}, false); err == nil {
		t.Error("an RSA key was accepted")
	}
	if err := s.Create("erin", "pw", RoleUser, []int{0}, nil, false); err == nil {
		t.Error("port 0 was accepted")
	}
	if err := s.Create("root", "pw", RoleUser, nil, nil, false); err == nil {
		t.Error("a user named root was made")
	}
	again, _ := OpenStore(path)
	for _, n := range []string{"dave", "erin", "root"} {
		if _, ok := again.Lookup(n); ok {
			t.Errorf("%s was saved after a refusal", n)
		}
	}
}

func TestPortsCheckedOnRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	h, _ := HashPassword("x")
	os.WriteFile(path, []byte(`{"users":[{"name":"bob","hash":"`+h+`","role":"user","uid":2000,"ports":[0]}]}`), 0o600)
	if _, err := OpenStore(path); err == nil {
		t.Error("a users file with port 0 was accepted")
	}
}

func TestOpenStoreRefusesLink(t *testing.T) {
	dir := t.TempDir()
	other := filepath.Join(dir, "other.json")
	os.WriteFile(other, []byte(`{"users":[]}`), 0o600)
	link := filepath.Join(dir, "users.json")
	os.Symlink(other, link)
	if _, err := OpenStore(link); err == nil {
		t.Error("users behind a symbolic link were read")
	}
}

func TestSSHPasswordsSetting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	s, _ := OpenStore(path)
	if !s.SSHPasswords() {
		t.Error("by default SSH to the ports takes passwords")
	}
	s.SetPassword("alice", "pw", RoleAdmin)
	if err := s.SetSSHPasswords(false); err != nil {
		t.Fatal(err)
	}
	again, _ := OpenStore(path)
	if again.SSHPasswords() {
		t.Error("the setting was not kept")
	}
	if u, ok := again.Lookup("alice"); !ok || u.Name != "alice" {
		t.Error("the users were lost with the setting")
	}
	s.SetSSHPasswords(true)
	if again.SSHPasswords() != true {
		t.Error("another reader did not see the change")
	}
}
