// SPDX-License-Identifier: GPL-2.0-only

package mpolicy

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Unset values follow the defaults: ports use, the shell on (off while the unit reaches
// mothership over the Internet), updates, restore and administration off. A value set by
// hand is kept as set, the shell's too.
func TestEffectiveDefaults(t *testing.T) {
	want := Policy{Ports: "use", Shell: "on", Updates: "off", Restore: "off", Admin: "off"}
	if got := (Policy{}).Effective(false); got != want {
		t.Errorf("nothing set: %+v, want %+v", got, want)
	}
	want.Shell = "off"
	if got := (Policy{}).Effective(true); got != want {
		t.Errorf("nothing set, over the Internet: %+v, want %+v", got, want)
	}
	if got := (Policy{Shell: "on"}).Effective(true); got.Shell != "on" {
		t.Errorf("the shell set on by hand, over the Internet: %q, want on", got.Shell)
	}
	set := Policy{Ports: "manage", Shell: "off", Updates: "on", Restore: "on", Admin: "on"}
	for _, internet := range []bool{false, true} {
		if got := set.Effective(internet); got != set {
			t.Errorf("everything set (internet %v): %+v, want it as set", internet, got)
		}
	}
	if got := (Policy{Ports: "watch"}).Effective(false); got.Ports != "watch" || got.Shell != "on" || got.Admin != "off" {
		t.Errorf("ports set alone: %+v", got)
	}
}

func TestValidate(t *testing.T) {
	ok := []Policy{
		{},
		{Ports: "none"}, {Ports: "watch"}, {Ports: "use"}, {Ports: "manage"},
		{Shell: "off"}, {Shell: "on"},
		{Updates: "off"}, {Updates: "on"},
		{Restore: "off"}, {Restore: "on"},
		{Admin: "off"}, {Admin: "on"},
	}
	for _, p := range ok {
		if err := p.Validate(); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
	bad := map[string]Policy{
		"ports":   {Ports: "all"},
		"shell":   {Shell: "yes"},
		"updates": {Updates: "use"},
		"restore": {Restore: "On"},
		"admin":   {Admin: "manage"},
	}
	for key, p := range bad {
		err := p.Validate()
		if err == nil {
			t.Errorf("%+v: accepted", p)
		} else if !strings.Contains(err.Error(), key) {
			t.Errorf("%+v: the error %q does not name %s", p, err, key)
		}
	}
	if err := (Policy{Ports: "use", Shell: "maybe"}).Validate(); err == nil || !strings.Contains(err.Error(), "off, on") {
		t.Errorf("the error does not say what may be set: %v", err)
	}
}

func TestPortLevelOrder(t *testing.T) {
	if !(None < Watch && Watch < Use && Use < Manage) {
		t.Fatal("the levels are not ordered none < watch < use < manage")
	}
	for v, want := range map[string]Level{"none": None, "watch": Watch, "use": Use, "manage": Manage, "": Use} {
		if got := (Policy{Ports: v}).PortLevel(); got != want {
			t.Errorf("ports %q: level %v, want %v", v, got, want)
		}
	}
	// a value no version knows gives nothing
	if got := (Policy{Ports: "all"}).PortLevel(); got != None {
		t.Errorf("an unknown value: %v, want none", got)
	}
}

func TestSaveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), File)
	// no file: nothing set
	p, err := Load(path)
	if err != nil || p != (Policy{}) {
		t.Fatalf("no file: %+v, %v", p, err)
	}
	want := Policy{Ports: "watch", Shell: "off"}
	if err := Save(path, want); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the file: %v %v", fi, err)
	}
	if p, err := Load(path); err != nil || p != want {
		t.Fatalf("loaded %+v (%v), want %+v", p, err, want)
	}
	// a value that cannot be is not saved; the file stays as it was
	if err := Save(path, Policy{Ports: "all"}); err == nil {
		t.Fatal("a bad value was saved")
	}
	if p, _ := Load(path); p != want {
		t.Fatalf("after a refused save: %+v", p)
	}
	// a file with keys left out: those are unset
	os.WriteFile(path, []byte(`{"admin":"on"}`), 0o600)
	if p, err := Load(path); err != nil || p != (Policy{Admin: "on"}) {
		t.Fatalf("a file with one key: %+v (%v)", p, err)
	}
}

// A file that cannot be read as a policy gives an error and the closed policy: nothing is
// allowed until the administrator sets it again.
func TestLoadDamagedIsClosed(t *testing.T) {
	dir := t.TempDir()
	closed := Policy{Ports: "none", Shell: "off", Updates: "off", Restore: "off", Admin: "off"}
	for what, data := range map[string]string{
		"not JSON":      "nope",
		"a bad value":   `{"ports":"all"}`,
		"an odd key":    `{"ports":"use","reboot":"on"}`,
		"not an object": `["use"]`,
	} {
		path := filepath.Join(dir, File)
		os.WriteFile(path, []byte(data), 0o600)
		p, err := Load(path)
		if err == nil {
			t.Errorf("%s: no error", what)
		}
		if p != closed || p.Effective(false) != closed {
			t.Errorf("%s: %+v, want the closed policy", what, p)
		}
	}
	// a link is not followed
	target := filepath.Join(dir, "elsewhere.json")
	os.WriteFile(target, []byte(`{"ports":"manage"}`), 0o600)
	link := filepath.Join(dir, "link.json")
	os.Symlink(target, link)
	if p, err := Load(link); err == nil || p != closed {
		t.Errorf("a link: %+v, %v", p, err)
	}
}

func TestMap(t *testing.T) {
	got := (Policy{}).Effective(false).Map()
	want := map[string]string{"ports": "use", "shell": "on", "updates": "off", "restore": "off", "admin": "off"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

func TestString(t *testing.T) {
	if got := (Policy{Ports: "watch"}).String(); got != "ports watch, shell (default), updates (default), restore (default), admin (default)" {
		t.Errorf("%q", got)
	}
}

// Set takes a key and a value ("" unsets it), checked; a refused one changes nothing.
func TestSet(t *testing.T) {
	var p Policy
	if err := p.Set("shell", "off"); err != nil || p.Shell != "off" {
		t.Fatalf("shell off: %+v %v", p, err)
	}
	if err := p.Set("shell", "maybe"); err == nil || p.Shell != "off" {
		t.Fatalf("a bad value: %+v %v", p, err)
	}
	if err := p.Set("reboot", "on"); err == nil || !strings.Contains(err.Error(), "ports, shell, updates, restore, admin") {
		t.Fatalf("an unknown key: %v", err)
	}
	if err := p.Set("shell", ""); err != nil || p != (Policy{}) {
		t.Fatalf("unset: %+v %v", p, err)
	}
}

// What a unit sends mothership (its hello's policy, a policy message) is the policy in
// force: the five keys, each with one of its values, and nothing else; anything else is
// refused, the closed policy given with the error.
func TestFromMap(t *testing.T) {
	good := map[string]string{"ports": "watch", "shell": "off", "updates": "off", "restore": "off", "admin": "on"}
	p, err := FromMap(good)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Policy{Ports: "watch", Shell: "off", Updates: "off", Restore: "off", Admin: "on"}); p != want {
		t.Fatalf("%+v, want %+v", p, want)
	}
	for _, m := range []map[string]string{
		nil,
		{},
		{"ports": "all", "shell": "off", "updates": "off", "restore": "off", "admin": "on"},
		{"ports": "use", "shell": "off", "updates": "off", "restore": "off"},
		{"ports": "use", "shell": "off", "updates": "off", "restore": "off", "admin": "on", "more": "on"},
		{"ports": "use", "shell": "", "updates": "off", "restore": "off", "admin": "on"},
		{"ports": "use", "shell": "off", "updates": "off", "restore": "off", "Admin": "on"},
	} {
		p, err := FromMap(m)
		if err == nil {
			t.Errorf("%v taken", m)
		}
		if p != Closed() {
			t.Errorf("%v gave %+v, want the closed policy", m, p)
		}
	}
}
