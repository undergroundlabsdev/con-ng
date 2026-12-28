// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")

	s, err := OpenStore(path)
	if err != nil {
		t.Fatalf("a missing file is an empty store: %v", err)
	}
	if n := len(s.Users()); n != 0 {
		t.Fatalf("%d users in a new store", n)
	}
	if err := s.SetPassword("admin", "first password", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the file: %v, mode %v; want 0600", err, fi.Mode().Perm())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("%d files in the directory after a save; a temporary file was left", len(entries))
	}

	s2, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	u, ok := s2.Check("admin", "first password")
	if !ok || u.Name != "admin" || u.Role != RoleAdmin {
		t.Errorf("Check after reload: %+v, %v", u, ok)
	}
	if _, ok := s2.Check("admin", "wrong"); ok {
		t.Error("a wrong password is accepted")
	}
	if _, ok := s2.Check("nobody", "first password"); ok {
		t.Error("an unknown user is accepted")
	}
	if _, ok := s2.Lookup("admin"); !ok {
		t.Error("Lookup does not find the user")
	}

	// A new password replaces the old one and keeps the role when none is given.
	if err := s2.SetPassword("admin", "second password", ""); err != nil {
		t.Fatal(err)
	}
	if _, ok := s2.Check("admin", "first password"); ok {
		t.Error("the old password still works")
	}
	if u, ok := s2.Check("admin", "second password"); !ok || u.Role != RoleAdmin {
		t.Errorf("after a change of password: %+v, %v", u, ok)
	}

	for _, bad := range []string{"", "Admin", "a b", "root/x", "-x", "1abc", strings.Repeat("a", 33), "a\n", "ö"} {
		if err := s2.SetPassword(bad, "some password", RoleUser); err == nil {
			t.Errorf("user name %q was accepted", bad)
		}
	}
	if err := s2.SetPassword("ok_name-1", "", RoleUser); err == nil {
		t.Error("an empty password was accepted")
	}
	if err := s2.SetPassword("ok_name-1", "pw pw pw", "wizard"); err == nil {
		t.Error("an unknown role was accepted")
	}
}

func TestStoreDamaged(t *testing.T) {
	for _, content := range []string{"{", `{"users": 5}`, `{"users":[{"name":"Bad Name","hash":"x","role":"admin"}]}`,
		`{"users":[{"name":"a","hash":"$6$x$y","role":"king"}]}`,
		`{"users":[{"name":"a","hash":"h","role":"admin"},{"name":"a","hash":"h","role":"user"}]}`} {
		path := filepath.Join(t.TempDir(), "users.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenStore(path); err == nil {
			t.Errorf("a damaged file was accepted: %s", content)
		}
		if got, _ := os.ReadFile(path); string(got) != content {
			t.Errorf("a damaged file was changed by opening it")
		}
	}
	// A file others can read is refused: it holds password hashes.
	path := filepath.Join(t.TempDir(), "users.json")
	os.WriteFile(path, []byte(`{"users":[]}`), 0o644)
	if _, err := OpenStore(path); err == nil {
		t.Error("a users file readable by others was accepted")
	}
}

func TestSessions(t *testing.T) {
	now := time.Unix(1000, 0)
	ss := NewSessions(time.Hour)
	ss.now = func() time.Time { return now }

	tok, err := ss.New("admin", "")
	if err != nil || len(tok) != 64 {
		t.Fatalf("token %q, %v; want 32 random bytes in hex", tok, err)
	}
	tok2, _ := ss.New("admin", "")
	if tok == tok2 {
		t.Fatal("two sessions got one token")
	}
	if name, ok := ss.User(tok); !ok || name != "admin" {
		t.Errorf("User = %q, %v", name, ok)
	}
	st, _ := ss.New("carol", "the hash at login")
	if name, stamp, ok := ss.Get(st); !ok || name != "carol" || stamp != "the hash at login" {
		t.Errorf("Get = %q, %q, %v", name, stamp, ok)
	}
	for _, bad := range []string{"", "x", strings.Repeat("0", 64), tok + "0"} {
		if _, ok := ss.User(bad); ok {
			t.Errorf("token %q was accepted", bad)
		}
	}
	now = now.Add(59 * time.Minute)
	if _, ok := ss.User(tok); !ok {
		t.Error("a session ended before its time")
	}
	// Use extends it; an hour without use ends it.
	now = now.Add(59 * time.Minute)
	if _, ok := ss.User(tok); !ok {
		t.Error("a session in use ended")
	}
	now = now.Add(61 * time.Minute)
	if _, ok := ss.User(tok); ok {
		t.Error("a session lived past an hour without use")
	}
	ss.End(tok2)
	if _, ok := ss.User(tok2); ok {
		t.Error("a session lived past its logout")
	}
	// Ending every session of a user (a password change does this).
	a, _ := ss.New("alice", "")
	b, _ := ss.New("alice", "")
	c, _ := ss.New("bob", "")
	ss.EndUser("alice")
	if _, ok := ss.User(a); ok {
		t.Error("EndUser left a session")
	}
	if _, ok := ss.User(b); ok {
		t.Error("EndUser left a session")
	}
	if _, ok := ss.User(c); !ok {
		t.Error("EndUser ended another user's session")
	}
}

func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimiter()
	l.now = func() time.Time { return now }

	for i := 0; i < 4; i++ {
		if !l.Allow("admin", "192.0.2.1") {
			t.Fatalf("attempt %d was refused", i+1)
		}
		l.Fail("admin", "192.0.2.1")
	}
	if !l.Allow("admin", "192.0.2.1") {
		t.Fatal("the fifth attempt was refused")
	}
	l.Fail("admin", "192.0.2.1")
	if l.Allow("admin", "192.0.2.1") {
		t.Error("a sixth attempt was allowed after five failures")
	}
	// The name from that address is locked, and the address for any name; the name from
	// elsewhere is not (or anyone could lock the administrator out).
	if !l.Allow("admin", "192.0.2.99") {
		t.Error("the name was locked from every address")
	}
	if l.Allow("other", "192.0.2.1") {
		t.Error("the locked address was allowed for another name")
	}
	if !l.Allow("other", "192.0.2.99") {
		t.Error("an unrelated name and address were refused")
	}
	now = now.Add(31 * time.Second)
	if !l.Allow("admin", "192.0.2.1") {
		t.Error("still locked after 30 s")
	}
	// A success clears the count.
	for i := 0; i < 4; i++ {
		l.Fail("carol", "192.0.2.5")
	}
	l.Success("carol", "192.0.2.5")
	l.Fail("carol", "192.0.2.5")
	if !l.Allow("carol", "192.0.2.5") {
		t.Error("the count was not cleared by a success")
	}
	// Failures older than a minute do not count.
	for i := 0; i < 4; i++ {
		l.Fail("dave", "192.0.2.6")
	}
	now = now.Add(61 * time.Second)
	l.Fail("dave", "192.0.2.6")
	if !l.Allow("dave", "192.0.2.6") {
		t.Error("failures spread over more than a minute locked the name")
	}
	// It does not grow without bound under a flood of made-up names.
	for i := 0; i < 20000; i++ {
		l.Fail(strings.Repeat("x", i%40)+string(rune('a'+i%26)), "198.51.100.7")
	}
	if n := l.size(); n > 5000 {
		t.Errorf("the limiter holds %d entries after a flood", n)
	}
}

// Try counts the attempt before the (slow) password check: many at once from one address
// cannot all get past the limit.
func TestTryCountsFirst(t *testing.T) {
	l := NewLimiter()
	allowed := 0
	for i := 0; i < 20; i++ {
		if l.Try("admin", "192.0.2.1") {
			allowed++
		}
	}
	if allowed != 5 {
		t.Errorf("%d tries allowed before any result, want 5", allowed)
	}
	l2 := NewLimiter()
	l2.Try("bob", "192.0.2.2")
	l2.Success("bob", "192.0.2.2")
	for i := 0; i < 5; i++ {
		if !l2.Try("bob", "192.0.2.2") {
			t.Fatalf("try %d after a success was refused", i+1)
		}
	}
}

// An IPv6 sender has a whole /64: its addresses are one source. IPv4 in IPv6 is IPv4.
func TestLimiterCountsSources(t *testing.T) {
	l := NewLimiter()
	for i := range 5 {
		l.Fail("admin", fmt.Sprintf("2001:db8:1:2::%x", i+1))
	}
	if l.Allow("admin", "2001:db8:1:2:ffff::9") || l.Allow("other", "2001:db8:1:2::77") {
		t.Error("another address of the /64 is not held off")
	}
	if !l.Allow("admin", "2001:db8:1:3::1") {
		t.Error("another /64 is held off")
	}
	l.Success("admin", "2001:db8:1:2::8")
	if !l.Allow("admin", "2001:db8:1:2::1") {
		t.Error("a success from the /64 did not clear it")
	}
	for range 3 {
		l.Fail("bob", "192.0.2.7")
	}
	for range 2 {
		l.Fail("bob", "::ffff:192.0.2.7")
	}
	if l.Allow("bob", "192.0.2.7") || l.Allow("bob", "::ffff:192.0.2.7") || !l.Allow("bob", "::ffff:192.0.2.8") {
		t.Error("IPv4 in IPv6 is not counted as IPv4")
	}
	for i := range 5 {
		l.Fail("eve", fmt.Sprintf("fe80::%x%%eth0", i+1))
	}
	if l.Allow("eve", "fe80::99%eth0") || !l.Allow("eve", "fe80::1%eth1") {
		t.Error("a link's own addresses are not one source for each link")
	}
}

func TestPasswordLength(t *testing.T) {
	if _, err := HashPassword(strings.Repeat("x", 129)); err == nil {
		t.Error("a password of 129 bytes was hashed")
	}
	h, _ := HashPassword("short one")
	if VerifyPassword(h, strings.Repeat("x", 1000)) {
		t.Error("a 1000-byte password verified")
	}
}

// A session ends a day after it began, however often it is used.
func TestSessionLifetime(t *testing.T) {
	now := time.Unix(1000, 0)
	ss := NewSessions(time.Hour)
	ss.now = func() time.Time { return now }
	tok, _ := ss.New("admin", "")
	for i := 0; i < 25; i++ {
		now = now.Add(59 * time.Minute)
		ss.User(tok)
	}
	if _, ok := ss.User(tok); ok {
		t.Error("a session in use lived past a day")
	}
}

// A grant's key that is no system says what the systems are, by number and label.
func TestCheckSystemsRangeText(t *testing.T) {
	err := CheckSystems(map[string]string{"117": "use"})
	if err == nil || err.Error() != `system "117": systems are 101 (NET-A) to 116 (NET-P)` {
		t.Errorf("%v", err)
	}
}

// The recovery store's device account: no new user may take its name.
func TestRecoveryNameReserved(t *testing.T) {
	s, err := OpenStore(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Create("recovery", "a long enough password 1", RoleUser, nil, nil, false); err == nil {
		t.Error("a user named recovery was added")
	}
}
