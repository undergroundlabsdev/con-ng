// SPDX-License-Identifier: GPL-2.0-only

package registry

import (
	"crypto/x509"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/mship/ca"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/store"
)

var t0 = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

type env struct {
	r    *Registry
	db   *store.DB
	dir  string
	root string
}

func setup(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	c, err := ca.Create(t.TempDir(), t0)
	if err != nil {
		t.Fatal(err)
	}
	root := store.NewID()
	err = db.Update("test", func(tx *store.Tx) error {
		if err := tx.Put(store.Branch{ID: root, Name: "Root"}); err != nil {
			return err
		}
		return tx.Put(store.Meta{Generation: 1, RootID: root})
	})
	if err != nil {
		t.Fatal(err)
	}
	return &env{New(db, c), db, dir, root}
}

func csr(t *testing.T, name string) []byte {
	t.Helper()
	k, err := ca.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	d, err := ca.NewCSR(k, name)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (e *env) device(name string) (d store.Device) {
	e.db.View(func(v *store.View) { d, _ = v.DeviceByName(name) })
	return
}

func parse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestEnrolOnce(t *testing.T) {
	e := setup(t)
	code, err := e.r.AddDevice("admin", "unit-1", "", t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != 19 || code[4] != '-' || code[9] != '-' || code[14] != '-' {
		t.Fatalf("code form %q", code)
	}
	if _, err := e.r.AddDevice("admin", "unit-1", "", t0); err == nil {
		t.Fatal("duplicate name accepted")
	}
	d := e.device("unit-1")
	if d.Branch != e.root || d.CodeHash == "" || strings.Contains(d.CodeHash, code) {
		t.Fatalf("device %+v", d)
	}
	der, err := e.r.Enrol(link.EnrolRequest{Code: code, Name: "unit-1", CSR: csr(t, "unit-1")}, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.r.Authorize(parse(t, der))
	if err != nil || id != d.ID {
		t.Fatalf("authorize %q %v", id, err)
	}
	if _, err := e.r.Enrol(link.EnrolRequest{Code: code, Name: "unit-1", CSR: csr(t, "unit-1")}, t0.Add(time.Hour)); err == nil {
		t.Fatal("code used twice")
	}
}

func TestEnrolCodeForms(t *testing.T) {
	if normalise("abcd efgh-JKMN-pqrs") != "ABCDEFGHJKMNPQRS" {
		t.Fatal(normalise("abcd efgh-JKMN-pqrs"))
	}
	e := setup(t)
	code, _ := e.r.AddDevice("a", "u", "", t0)
	messy := strings.ToLower(strings.ReplaceAll(code, "-", " "))
	if _, err := e.r.Enrol(link.EnrolRequest{Code: messy, Name: "u", CSR: csr(t, "u")}, t0); err != nil {
		t.Fatal(err)
	}
}

func TestEnrolExpired(t *testing.T) {
	e := setup(t)
	code, _ := e.r.AddDevice("a", "u", "", t0)
	if _, err := e.r.Enrol(link.EnrolRequest{Code: code, Name: "u", CSR: csr(t, "u")}, t0.Add(24*time.Hour)); err == nil {
		t.Fatal("expired code accepted")
	}
	if _, err := e.r.Enrol(link.EnrolRequest{Code: code, Name: "u", CSR: csr(t, "u")}, t0.Add(24*time.Hour-time.Second)); err != nil {
		t.Fatal(err)
	}
}

func TestEnrolWrongName(t *testing.T) {
	e := setup(t)
	code, _ := e.r.AddDevice("a", "u", "", t0)
	if _, err := e.r.AddDevice("a", "v", "", t0); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"v", "w"} {
		if _, err := e.r.Enrol(link.EnrolRequest{Code: code, Name: n, CSR: csr(t, n)}, t0); err == nil {
			t.Fatalf("enrolled as %q with another's code", n)
		}
	}
	if _, err := e.r.Enrol(link.EnrolRequest{Code: code, Name: "u", CSR: csr(t, "u")}, t0); err != nil {
		t.Fatal(err)
	}
}

func TestEnrolTriesSpent(t *testing.T) {
	e := setup(t)
	code, _ := e.r.AddDevice("a", "u", "", t0)
	for i := 0; i < 5; i++ {
		if _, err := e.r.Enrol(link.EnrolRequest{Code: "0000-0000-0000-0000", Name: "u", CSR: csr(t, "u")}, t0); err == nil {
			t.Fatal("wrong code accepted")
		}
	}
	if d := e.device("u"); d.CodeTries != 5 || d.CodeHash != "" {
		t.Fatalf("not spent: %+v", d)
	}
	if _, err := e.r.Enrol(link.EnrolRequest{Code: code, Name: "u", CSR: csr(t, "u")}, t0); err == nil {
		t.Fatal("right code accepted after being spent")
	}
}

func TestAuthorizeAfterRenew(t *testing.T) {
	e := setup(t)
	code, _ := e.r.AddDevice("a", "u", "", t0)
	old, err := e.r.Enrol(link.EnrolRequest{Code: code, Name: "u", CSR: csr(t, "u")}, t0)
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.r.Authorize(parse(t, old))
	if err != nil {
		t.Fatal(err)
	}
	nw, err := e.r.Renew(id, csr(t, "u"), t0.Add(60*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// the reply may have been lost: the old certificate goes on until the new one is seen
	if got, err := e.r.Authorize(parse(t, old)); err != nil || got != id {
		t.Fatalf("old certificate before the new one was presented: %q %v", got, err)
	}
	if got, err := e.r.Authorize(parse(t, nw)); err != nil || got != id {
		t.Fatalf("new certificate: %q %v", got, err)
	}
	if _, err := e.r.Authorize(parse(t, old)); err == nil {
		t.Fatal("old certificate still accepted after the new one was presented")
	}
	if d := e.device("u"); d.PrevSerial != "" {
		t.Fatalf("previous serial %q kept after the new one was presented", d.PrevSerial)
	}
	if _, err := e.r.Renew("nobody", csr(t, "u"), t0); err == nil {
		t.Fatal("renewed an unknown device")
	}
}

// The renewed certificate presented while the store cannot be written (here: closed, so
// that every Update fails): it is accepted all the same, and the failure is logged.
func TestAuthorizeWhenClearFails(t *testing.T) {
	e := setup(t)
	var logs []string
	e.r.Logf = func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
	code, _ := e.r.AddDevice("a", "u", "", t0)
	old, err := e.r.Enrol(link.EnrolRequest{Code: code, Name: "u", CSR: csr(t, "u")}, t0)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := e.r.Authorize(parse(t, old))
	nw, err := e.r.Renew(id, csr(t, "u"), t0.Add(60*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	e.db.Close()
	if got, err := e.r.Authorize(parse(t, nw)); err != nil || got != id {
		t.Fatalf("new certificate with the store failing: %q %v", got, err)
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "previous certificate") {
		t.Fatalf("logs %q, want the failed clear logged", logs)
	}
}

// A renewal whose certificate never reached the unit, then another: the unit still holds
// the one it last presented, which stays accepted; the unpresented one is dropped.
func TestRenewTwiceUnpresented(t *testing.T) {
	e := setup(t)
	code, _ := e.r.AddDevice("a", "u", "", t0)
	held, err := e.r.Enrol(link.EnrolRequest{Code: code, Name: "u", CSR: csr(t, "u")}, t0)
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.r.Authorize(parse(t, held))
	if err != nil {
		t.Fatal(err)
	}
	lost, err := e.r.Renew(id, csr(t, "u"), t0.Add(60*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.r.Authorize(parse(t, held)); err != nil {
		t.Fatalf("held certificate after the first renewal: %v", err)
	}
	nw, err := e.r.Renew(id, csr(t, "u"), t0.Add(61*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.r.Authorize(parse(t, held)); err != nil {
		t.Fatalf("held certificate after the second renewal: %v", err)
	}
	if _, err := e.r.Authorize(parse(t, lost)); err == nil {
		t.Fatal("the never-presented certificate is still accepted")
	}
	if got, err := e.r.Authorize(parse(t, nw)); err != nil || got != id {
		t.Fatalf("newest certificate: %q %v", got, err)
	}
	if _, err := e.r.Authorize(parse(t, held)); err == nil {
		t.Fatal("held certificate still accepted after the newest was presented")
	}
}

func TestRemoveRefuses(t *testing.T) {
	e := setup(t)
	code, _ := e.r.AddDevice("a", "u", "", t0)
	der, _ := e.r.Enrol(link.EnrolRequest{Code: code, Name: "u", CSR: csr(t, "u")}, t0)
	id, _ := e.r.Authorize(parse(t, der))
	var removed string
	e.r.OnRemove = func(id string) { removed = id }
	e.r.SetOnline(id, 1, "", link.Hello{}, t0)
	if err := e.r.RemoveDevice("admin", id); err != nil {
		t.Fatal(err)
	}
	if removed != id {
		t.Fatalf("OnRemove got %q", removed)
	}
	if _, err := e.r.Authorize(parse(t, der)); err == nil {
		t.Fatal("removed device authorised")
	}
	if _, err := e.r.Renew(id, csr(t, "u"), t0); err == nil {
		t.Fatal("removed device renewed")
	}
	if e.r.Live(id).Online {
		t.Fatal("removed device online")
	}
	if err := e.r.RemoveDevice("admin", id); err == nil {
		t.Fatal("removed twice")
	}
}

func TestOfflineOnlyCurrentConn(t *testing.T) {
	e := setup(t)
	e.r.SetOnline("d", 1, "", link.Hello{Link: 1}, t0)
	e.r.SetOnline("d", 2, "", link.Hello{Link: 2}, t0.Add(time.Second))
	e.r.SetOffline("d", 1, t0.Add(2*time.Second))
	l := e.r.Live("d")
	if !l.Online || l.Hello.Link != 2 || !l.Since.Equal(t0.Add(time.Second)) {
		t.Fatalf("%+v", l)
	}
	e.r.SetHealth("d", 2, link.Health{Uptime: 7}, t0.Add(3*time.Second))
	if l := e.r.Live("d"); l.Health == nil || l.Health.Uptime != 7 || !l.HealthAt.Equal(t0.Add(3*time.Second)) {
		t.Fatalf("%+v", l)
	}
	e.r.SetOffline("d", 2, t0)
	if e.r.Live("d").Online {
		t.Fatal("still online")
	}
}

// A replaced link that calls SetOnline late (after the newer link's) must not take the
// device over: its own end would then mark the device offline under the newer link.
func TestOlderConnCannotOverwrite(t *testing.T) {
	e := setup(t)
	e.r.SetOnline("d", 2, "", link.Hello{Link: 2}, t0)
	e.r.SetOnline("d", 1, "", link.Hello{Link: 1}, t0.Add(time.Second))
	l := e.r.Live("d")
	if !l.Online || l.Hello.Link != 2 || !l.Since.Equal(t0) {
		t.Fatalf("an older link overwrote the newer: %+v", l)
	}
	e.r.SetOffline("d", 1, t0.Add(2*time.Second))
	if !e.r.Live("d").Online {
		t.Fatal("the older link's end took the newer link offline")
	}
	// a newer link still replaces an older one
	e.r.SetOnline("d", 3, "", link.Hello{Link: 3}, t0.Add(3*time.Second))
	if l := e.r.Live("d"); l.Hello.Link != 3 {
		t.Fatalf("a newer link did not replace the older: %+v", l)
	}
}

// A health report buffered on a replaced link must not land on the newer link's state.
func TestHealthOnlyCurrentConn(t *testing.T) {
	e := setup(t)
	e.r.SetOnline("d", 2, "", link.Hello{Link: 2}, t0)
	e.r.SetHealth("d", 2, link.Health{Uptime: 20}, t0.Add(time.Second))
	e.r.SetHealth("d", 1, link.Health{Uptime: 10}, t0.Add(2*time.Second))
	if l := e.r.Live("d"); l.Health == nil || l.Health.Uptime != 20 || !l.HealthAt.Equal(t0.Add(time.Second)) {
		t.Fatalf("a replaced link's health was stored: %+v", l)
	}
	e.r.SetHealth("d", 3, link.Health{Uptime: 30}, t0.Add(3*time.Second))
	if l := e.r.Live("d"); l.Health.Uptime != 20 {
		t.Fatalf("health from a link that is not online was stored: %+v", l)
	}
}

func TestLiveNotStored(t *testing.T) {
	e := setup(t)
	code, _ := e.r.AddDevice("a", "u", "", t0)
	der, _ := e.r.Enrol(link.EnrolRequest{Code: code, Name: "u", CSR: csr(t, "u")}, t0)
	id, _ := e.r.Authorize(parse(t, der))
	e.r.SetOnline(id, 1, "", link.Hello{}, t0)
	e.db.Close()
	db, err := store.Open(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	r := New(db, e.r.ca)
	if r.Live(id).Online {
		t.Fatal("online after reopening")
	}
	if _, err := r.Authorize(parse(t, der)); err != nil {
		t.Fatal(err)
	}
}

// An offline device keeps when it went offline, and what it last told: the web UI shows
// "offline since …" with the unit's last hello and health. Nothing more comes in on the
// closed link, and a new link replaces it all.
func TestOfflineSince(t *testing.T) {
	e := setup(t)
	if _, err := e.r.AddDevice("a", "u", "", t0); err != nil {
		t.Fatal(err)
	}
	var id string
	e.db.View(func(v *store.View) { d, _ := v.DeviceByName("u"); id = d.ID })
	if l := e.r.Live(id); l.Online || !l.Since.IsZero() || l.Hello != nil {
		t.Fatalf("never linked: %+v", l)
	}
	e.r.SetOnline(id, 1, "", link.Hello{Link: 1, Unit: link.Unit{Model: "SLC16"}}, t0)
	e.r.SetHealth(id, 1, link.Health{Uptime: 5}, t0.Add(time.Second))
	e.r.SetOffline(id, 1, t0.Add(2*time.Second))
	l := e.r.Live(id)
	if l.Online || !l.Since.Equal(t0.Add(2*time.Second)) || l.Hello == nil || l.Hello.Unit.Model != "SLC16" ||
		l.Health == nil || l.Health.Uptime != 5 || !l.HealthAt.Equal(t0.Add(time.Second)) {
		t.Fatalf("offline: %+v", l)
	}
	e.r.SetHealth(id, 1, link.Health{Uptime: 9}, t0.Add(3*time.Second))
	e.r.SetOffline(id, 1, t0.Add(4*time.Second))
	if l := e.r.Live(id); l.Health.Uptime != 5 || !l.Since.Equal(t0.Add(2*time.Second)) {
		t.Fatalf("the closed link changed the state: %+v", l)
	}
	e.r.SetOnline(id, 2, "", link.Hello{Link: 2}, t0.Add(5*time.Second))
	if l := e.r.Live(id); !l.Online || l.Health != nil || l.Hello.Link != 2 || !l.Since.Equal(t0.Add(5*time.Second)) {
		t.Fatalf("online again: %+v", l)
	}
}

func TestRefusalsAreSentinels(t *testing.T) {
	e := setup(t)
	if _, err := e.r.AddDevice("a", "Bad Name", "", t0); !errors.Is(err, ErrBadName) {
		t.Fatalf("bad name: %v", err)
	}
	if _, err := e.r.AddDevice("a", "u", store.NewID(), t0); !errors.Is(err, ErrNoBranch) {
		t.Fatalf("no branch: %v", err)
	}
	if _, err := e.r.AddDevice("a", "u", "", t0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.r.AddDevice("a", "u", "", t0); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("name taken: %v", err)
	}
	if err := e.r.RemoveDevice("a", store.NewID()); !errors.Is(err, ErrNoDevice) {
		t.Fatalf("no device: %v", err)
	}
}

// A device removed while its link was being made (after the handshake, before its hello was
// recorded) leaves no live state behind when that link ends.
func TestRemovedWhileLinkingForgotten(t *testing.T) {
	e := setup(t)
	if _, err := e.r.AddDevice("a", "u", "", t0); err != nil {
		t.Fatal(err)
	}
	var id string
	e.db.View(func(v *store.View) { d, _ := v.DeviceByName("u"); id = d.ID })
	if err := e.r.RemoveDevice("a", id); err != nil {
		t.Fatal(err)
	}
	e.r.SetOnline(id, 1, "", link.Hello{Link: 1}, t0) // late
	e.r.SetOffline(id, 1, t0.Add(time.Second))
	if l := e.r.Live(id); l.Hello != nil || !l.Since.IsZero() {
		t.Fatalf("a removed device keeps live state: %+v", l)
	}
	e.r.mu.Lock()
	n := len(e.r.live)
	e.r.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d live entries left", n)
	}
}

func TestNextConnGrows(t *testing.T) {
	e := setup(t)
	a, b := e.r.NextConn(), e.r.NextConn()
	if a == 0 || b <= a {
		t.Fatalf("%d then %d", a, b)
	}
}

// A new join code withdraws the device's certificate at once and drops its link; the
// device keeps its record, and the unit enrolling with the code is the same device.
func TestNewJoinCodeKeepsDevice(t *testing.T) {
	e := setup(t)
	code, _ := e.r.AddDevice("a", "u", "", t0)
	old, err := e.r.Enrol(link.EnrolRequest{Code: code, Name: "u", CSR: csr(t, "u")}, t0)
	if err != nil {
		t.Fatal(err)
	}
	before := e.device("u")
	var removed []string
	e.r.OnRemove = func(id string) { removed = append(removed, id) }
	t1 := t0.Add(100 * 24 * time.Hour)
	code2, err := e.r.NewJoinCode("admin", before.ID, t1)
	if err != nil {
		t.Fatal(err)
	}
	if len(code2) != 19 || code2[4] != '-' || code2 == code {
		t.Fatalf("code %q", code2)
	}
	if len(removed) != 1 || removed[0] != before.ID {
		t.Fatalf("OnRemove calls %q", removed)
	}
	if _, err := e.r.Authorize(parse(t, old)); err == nil {
		t.Fatal("the withdrawn certificate is still accepted")
	}
	d := e.device("u")
	if d.ID != before.ID || d.Name != before.Name || d.Branch != before.Branch {
		t.Fatalf("device changed: %+v, was %+v", d, before)
	}
	if d.Enrolled || d.CertSerial != "" || d.PrevSerial != "" || d.CodeTries != 0 || !d.CodeExpires.Equal(t1.Add(24*time.Hour)) {
		t.Fatalf("device %+v", d)
	}
	der, err := e.r.Enrol(link.EnrolRequest{Code: code2, Name: "u", CSR: csr(t, "u")}, t1.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.r.Authorize(parse(t, der))
	if err != nil || id != before.ID {
		t.Fatalf("authorize %q %v", id, err)
	}
}

// A previous certificate (a renewal not presented yet) is withdrawn too.
func TestNewJoinCodeWithdrawsPrevious(t *testing.T) {
	e := setup(t)
	code, _ := e.r.AddDevice("a", "u", "", t0)
	old, _ := e.r.Enrol(link.EnrolRequest{Code: code, Name: "u", CSR: csr(t, "u")}, t0)
	id, _ := e.r.Authorize(parse(t, old))
	renewed, err := e.r.Renew(id, csr(t, "u"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.r.NewJoinCode("admin", id, t0); err != nil {
		t.Fatal(err)
	}
	for _, der := range [][]byte{old, renewed} {
		if _, err := e.r.Authorize(parse(t, der)); err == nil {
			t.Fatal("a withdrawn certificate is still accepted")
		}
	}
	if _, err := e.r.Renew(id, csr(t, "u"), t0); err == nil {
		t.Fatal("renewed with no certificate")
	}
}

func TestNewJoinCodeNoDevice(t *testing.T) {
	e := setup(t)
	called := false
	e.r.OnRemove = func(string) { called = true }
	if _, err := e.r.NewJoinCode("a", store.NewID(), t0); !errors.Is(err, ErrNoDevice) {
		t.Fatalf("no device: %v", err)
	}
	if called {
		t.Fatal("OnRemove called for no device")
	}
}

// At most one renewal an hour per device: a second within the hour is ErrRenewTooSoon (its
// message is what the unit is told after "renewal refused: "); a refused or failed one
// does not count; at the hour a renewal is taken again.
func TestRenewTooSoon(t *testing.T) {
	e := setup(t)
	code, _ := e.r.AddDevice("a", "u", "", t0)
	held, err := e.r.Enrol(link.EnrolRequest{Code: code, Name: "u", CSR: csr(t, "u")}, t0)
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.r.Authorize(parse(t, held))
	if err != nil {
		t.Fatal(err)
	}
	at := t0.Add(60 * 24 * time.Hour)
	if _, err := e.r.Renew(id, []byte("not a request"), at); err == nil || errors.Is(err, ErrRenewTooSoon) {
		t.Fatalf("a bad request: %v", err)
	}
	if _, err := e.r.Renew(id, csr(t, "u"), at); err != nil {
		t.Fatalf("the first renewal after a failed one: %v", err)
	}
	_, err = e.r.Renew(id, csr(t, "u"), at.Add(59*time.Minute))
	if !errors.Is(err, ErrRenewTooSoon) {
		t.Fatalf("a second renewal within the hour: %v, want ErrRenewTooSoon", err)
	}
	if err.Error() != "too soon" {
		t.Fatalf("the message %q, want %q", err.Error(), "too soon")
	}
	der, err := e.r.Renew(id, csr(t, "u"), at.Add(time.Hour))
	if err != nil || len(der) == 0 {
		t.Fatalf("a renewal an hour later: %v", err)
	}
	parse(t, der)

	// another device is not held back by this one's renewal
	code2, _ := e.r.AddDevice("a", "v", "", t0)
	held2, err := e.r.Enrol(link.EnrolRequest{Code: code2, Name: "v", CSR: csr(t, "v")}, t0)
	if err != nil {
		t.Fatal(err)
	}
	id2, _ := e.r.Authorize(parse(t, held2))
	if _, err := e.r.Renew(id2, csr(t, "v"), at.Add(time.Hour)); err != nil {
		t.Fatalf("another device's renewal: %v", err)
	}
}

// Every refusal of Enrol is ErrEnrolRefused (the linkserver tells the unit why); a failure
// of the storage is not, so the unit is not told it was refused.
func TestEnrolRefusalBySentinel(t *testing.T) {
	e := setup(t)
	code, _ := e.r.AddDevice("a", "u", "", t0)
	req := func(name, code string, csr []byte) link.EnrolRequest {
		return link.EnrolRequest{Name: name, Code: code, CSR: csr}
	}
	refusals := map[string]link.EnrolRequest{
		"unknown device": req("nobody", code, csr(t, "nobody")),
		"wrong code":     req("u", "AAAA-AAAA-AAAA-AAAA", csr(t, "u")),
		"bad request":    req("u", code, []byte("not a request")),
	}
	for what, r := range refusals {
		_, err := e.r.Enrol(r, t0)
		if !errors.Is(err, ErrEnrolRefused) {
			t.Errorf("%s: %v is not ErrEnrolRefused", what, err)
		}
		if err != nil && !strings.HasPrefix(err.Error(), "join refused") {
			t.Errorf("%s: message %q", what, err)
		}
	}
	if _, err := e.r.Enrol(req("u", code, csr(t, "u")), t0.Add(25*time.Hour)); !errors.Is(err, ErrEnrolRefused) {
		t.Errorf("expired: %v", err)
	}
	if _, err := e.r.Enrol(req("u", code, csr(t, "u")), t0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.r.Enrol(req("u", code, csr(t, "u")), t0); !errors.Is(err, ErrEnrolRefused) {
		t.Errorf("spent: %v", err)
	}
	code2, _ := e.r.AddDevice("a", "w", "", t0)
	e.db.Close()
	_, err := e.r.Enrol(req("w", code2, csr(t, "w")), t0)
	if err == nil || errors.Is(err, ErrEnrolRefused) {
		t.Errorf("storage failure: %v", err)
	}
}

// Renew's refusals are sentinels, to be told to the unit without their detail.
func TestRenewRefusalsBySentinel(t *testing.T) {
	e := setup(t)
	if _, err := e.r.Renew(store.NewID(), csr(t, "u"), t0); !errors.Is(err, ErrNoDevice) {
		t.Errorf("no device: %v", err)
	}
	code, _ := e.r.AddDevice("a", "u", "", t0)
	id := e.device("u").ID
	if _, err := e.r.Renew(id, csr(t, "u"), t0); !errors.Is(err, ErrNotEnrolled) {
		t.Errorf("not enrolled: %v", err)
	}
	if _, err := e.r.Enrol(link.EnrolRequest{Code: code, Name: "u", CSR: csr(t, "u")}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.r.Renew(id, []byte("not a request"), t0); !errors.Is(err, ErrBadRequest) {
		t.Errorf("bad request: %v", err)
	}
}

// Renaming a device changes its name only: its id, branch, certificate and live state stay,
// and a later join with a new code goes by the new name.
func TestRenameDeviceKeepsEverything(t *testing.T) {
	e := setup(t)
	code, _ := e.r.AddDevice("a", "slc1", "", t0)
	der, err := e.r.Enrol(link.EnrolRequest{Code: code, Name: "slc1", CSR: csr(t, "slc1")}, t0)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := e.r.Authorize(parse(t, der))
	e.r.SetOnline(id, 1, "", link.Hello{Link: 1, Unit: link.Unit{Model: "SLC16"}}, t0)
	e.r.SetHealth(id, 1, link.Health{Uptime: 5}, t0.Add(time.Second))
	before := e.device("slc1")
	liveBefore := e.r.Live(id)
	var removed []string
	e.r.OnRemove = func(id string) { removed = append(removed, id) }

	if err := e.r.RenameDevice("admin", id, "slc-lab-1"); err != nil {
		t.Fatal(err)
	}
	if got, err := e.r.Authorize(parse(t, der)); err != nil || got != id {
		t.Fatalf("authorize after the rename: %q %v", got, err)
	}
	if l := e.r.Live(id); !l.Online || l.Hello == nil || l.Hello.Unit.Model != "SLC16" || l.Health == nil ||
		l.Health.Uptime != 5 || !l.Since.Equal(liveBefore.Since) {
		t.Fatalf("live state changed: %+v, was %+v", l, liveBefore)
	}
	if len(removed) != 0 {
		t.Fatalf("the link was dropped: %q", removed)
	}
	if e.device("slc1").ID != "" {
		t.Fatal("the old name still finds the device")
	}
	d := e.device("slc-lab-1")
	want := before
	want.Name = "slc-lab-1"
	if !reflect.DeepEqual(d, want) {
		t.Fatalf("device %+v, want %+v", d, want)
	}
	// The same name again is no change, and no refusal.
	if err := e.r.RenameDevice("admin", id, "slc-lab-1"); err != nil {
		t.Fatalf("renamed to its own name: %v", err)
	}

	code2, err := e.r.NewJoinCode("admin", id, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.r.Enrol(link.EnrolRequest{Code: code2, Name: "slc1", CSR: csr(t, "slc1")}, t0.Add(time.Hour)); err == nil {
		t.Fatal("enrolled by the old name")
	}
	der2, err := e.r.Enrol(link.EnrolRequest{Code: code2, Name: "slc-lab-1", CSR: csr(t, "slc-lab-1")}, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := e.r.Authorize(parse(t, der2)); err != nil || got != id {
		t.Fatalf("authorize after joining again: %q %v", got, err)
	}

	if _, err := e.r.AddDevice("a", "slc2", "", t0); err != nil {
		t.Fatal(err)
	}
	if err := e.r.RenameDevice("admin", id, "slc2"); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("renamed to a taken name: %v", err)
	}
	if err := e.r.RenameDevice("admin", id, "Bad Name"); !errors.Is(err, ErrBadName) {
		t.Fatalf("renamed to a bad name: %v", err)
	}
	if err := e.r.RenameDevice("admin", store.NewID(), "slc3"); !errors.Is(err, ErrNoDevice) {
		t.Fatalf("renamed no device: %v", err)
	}
	if d := e.device("slc-lab-1"); d.ID != id {
		t.Fatalf("a refused rename changed the device: %+v", d)
	}
}

// Live.Addr is the link's source address (host:port), the current link's or, offline,
// the last one's.
func TestLiveAddr(t *testing.T) {
	e := setup(t)
	code, _ := e.r.AddDevice("a", "u", "", t0)
	der, _ := e.r.Enrol(link.EnrolRequest{Code: code, Name: "u", CSR: csr(t, "u")}, t0)
	id, _ := e.r.Authorize(parse(t, der))
	if a := e.r.Live(id).Addr; a != "" {
		t.Fatalf("an address before any link: %q", a)
	}
	e.r.SetOnline(id, 1, "192.0.2.7:40001", link.Hello{}, t0)
	if l := e.r.Live(id); !l.Online || l.Addr != "192.0.2.7:40001" {
		t.Fatalf("online: %+v", l)
	}
	e.r.SetOffline(id, 1, t0.Add(time.Minute))
	if l := e.r.Live(id); l.Online || l.Addr != "192.0.2.7:40001" {
		t.Fatalf("offline: %+v", l)
	}
	// an older link's late SetOnline does not change it
	e.r.SetOnline(id, 3, "[2001:db8::7]:40003", link.Hello{}, t0.Add(2*time.Minute))
	e.r.SetOnline(id, 2, "192.0.2.9:40002", link.Hello{}, t0.Add(3*time.Minute))
	if a := e.r.Live(id).Addr; a != "[2001:db8::7]:40003" {
		t.Fatalf("after a late older link: %q", a)
	}
}

// Joined is when the unit joined last: set by a good join alone.
func TestJoined(t *testing.T) {
	e := setup(t)
	is := func(when string, want int64) {
		t.Helper()
		if got := e.device("u").Joined; got != want {
			t.Errorf("%s: %d, not %d", when, got, want)
		}
	}
	enrol := func(code, name string, at time.Time) error {
		_, err := e.r.Enrol(link.EnrolRequest{Code: code, Name: name, CSR: csr(t, "u")}, at)
		return err
	}
	code, err := e.r.AddDevice("a", "u", "", t0)
	if err != nil {
		t.Fatal(err)
	}
	is("added", 0)
	if enrol("AAAA-BBBB-CCCC-DDDD", "u", t0) == nil || enrol(code, "u", t0.Add(25*time.Hour)) == nil {
		t.Fatal("a wrong or a late code was taken")
	}
	if _, err := e.r.Enrol(link.EnrolRequest{Code: code, Name: "u", CSR: []byte("x")}, t0); err == nil {
		t.Fatal("a bad request was taken")
	}
	is("refused", 0)
	first := t0.Add(time.Hour)
	if err := enrol(code, "u", first); err != nil {
		t.Fatal(err)
	}
	is("joined", first.Unix())
	if enrol(code, "u", first.Add(time.Hour)) == nil {
		t.Fatal("a spent code was taken")
	}
	id := e.device("u").ID
	if _, err := e.r.Renew(id, csr(t, "u"), t0.Add(60*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	is("renewed", first.Unix())
	again := t0.Add(90 * 24 * time.Hour)
	if code, err = e.r.NewJoinCode("a", id, again); err != nil {
		t.Fatal(err)
	}
	is("a new code", first.Unix())
	if err := enrol(code, "u", again.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	is("joined again", again.Unix()+60)
}
