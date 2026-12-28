// SPDX-License-Identifier: GPL-2.0-only

package mpolicy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// policy-default-none: with no file, the setting systems is none: mothership is offered no
// defined system until the unit's administrator sets it.
func TestSystemsDefaultNone(t *testing.T) {
	dir := t.TempDir()
	v, err := LoadSystems(filepath.Join(dir, SystemsFile))
	if err != nil || v != "" {
		t.Fatalf("no file: %q, %v", v, err)
	}
	if got := SystemsLevel(v); got != None {
		t.Errorf("not set: level %v, want none", got)
	}
	if got := EffectiveSystems(v); got != "none" {
		t.Errorf("not set: in force %q, want none", got)
	}
}

func TestSystemsSaveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), SystemsFile)
	for v, want := range map[string]Level{"none": None, "watch": Watch, "use": Use, "manage": Manage} {
		if err := SaveSystems(path, v); err != nil {
			t.Fatalf("%s: %v", v, err)
		}
		got, err := LoadSystems(path)
		if err != nil || got != v {
			t.Fatalf("%s: read back %q, %v", v, got, err)
		}
		if SystemsLevel(got) != want {
			t.Errorf("%s: level %v", v, SystemsLevel(got))
		}
	}
	for _, bad := range []string{"all", "on", "Manage"} {
		if err := SaveSystems(path, bad); err == nil {
			t.Errorf("%q taken", bad)
		}
	}
	if err := SaveSystems(path, ""); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadSystems(path); err != nil || got != "" {
		t.Errorf("unset: %q, %v", got, err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode: %v, %v", fi.Mode(), err)
	}
}

// A damaged file allows nothing: none, with the error.
func TestSystemsDamagedIsNone(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"not json":  "{",
		"bad value": `{"systems":"all"}`,
		"unknown":   `{"systems":"use","more":1}`,
		"two":       `{"systems":"use"}{"systems":"use"}`,
	} {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-"))
		os.WriteFile(path, []byte(content), 0o600)
		v, err := LoadSystems(path)
		if err == nil || v != "none" {
			t.Errorf("%s: %q, %v", name, v, err)
		}
	}
}

// The policy's own file keeps its five keys: the setting systems is never in it, so that
// today's release on the other bank reads the file this one wrote.
func TestSystemsNotInPolicyFile(t *testing.T) {
	dir := t.TempDir()
	if err := SaveSystems(filepath.Join(dir, SystemsFile), "use"); err != nil {
		t.Fatal(err)
	}
	if SystemsFile == File {
		t.Fatal("one file for both")
	}
	b, err := Encode(Policy{Ports: "use"})
	if err != nil || strings.Contains(string(b), "systems") {
		t.Errorf("policy file: %s, %v", b, err)
	}
	if len((Policy{}).Map()) != 5 {
		t.Error("the hello's policy has more than its five keys")
	}
}

func TestSystemsLevelUnknownIsNone(t *testing.T) {
	for _, v := range []string{"", "Manage", "all", "Use"} {
		if SystemsLevel(v) != None {
			t.Errorf("%q gives %v", v, SystemsLevel(v))
		}
	}
}
