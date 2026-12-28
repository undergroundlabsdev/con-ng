// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestLDAPKeyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), LDAPKeysFile)
	if k, err := ReadLDAPKeys(path); err != nil || k.For("ann", LocalID(1000)) != nil {
		t.Errorf("no file: %v", err)
	}
	people := []PersonKeys{
		{"ann", LocalID(1000), []string{keyOf(1), keyOf(2)}}, {"bob", PushedID("b7"), []string{keyOf(3)}},
		{"root", LocalID(1001), []string{keyOf(4)}}, {"recovery", LocalID(1002), []string{keyOf(5)}}, {"sys", LocalID(0), []string{keyOf(6)}},
	}
	if err := WriteLDAPKeys(path, people); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	if st.Mode() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	k, err := ReadLDAPKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(k.For("ann", LocalID(1000)), people[0].Keys) || !slices.Equal(k.For("bob", PushedID("b7")), people[1].Keys) {
		t.Error("keys")
	}
	for _, x := range [][2]string{{"ann", LocalID(1001)}, {"ann", PushedID("1000")}, {"bob", LocalID(1000)}, {"Ann", LocalID(1000)},
		{"root", LocalID(1001)}, {"recovery", LocalID(1002)}, {"sys", LocalID(0)}, {"", ""}} {
		if k.For(x[0], x[1]) != nil {
			t.Errorf("%v has keys", x)
		}
	}

	// the same content is not written again, over a restart either: console-sync runs at each change
	WriteLDAPKeys(path, people)
	if again, _ := os.Stat(path); !os.SameFile(st, again) {
		t.Error("written again")
	}
	WriteLDAPKeys(path, nil)
	if k, err := ReadLDAPKeys(path); err != nil || k.For("ann", LocalID(1000)) != nil {
		t.Errorf("emptied: %v", err)
	}
	if WriteLDAPKeys(filepath.Join(path, "x"), people) == nil {
		t.Error("no error")
	}
}

func TestLDAPKeyFileBad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, LDAPKeysFile)
	WriteLDAPKeys(path, []PersonKeys{{"ann", LocalID(1000), []string{keyOf(1)}}, {"bob", LocalID(1001), []string{keyOf(2)}}})
	b, _ := os.ReadFile(path)
	good := string(b)
	var many []string
	for i := range 17 {
		many = append(many, fmt.Sprintf("%q", keyOf(i+9)))
	}
	one := fmt.Sprintf("%q", keyOf(2))
	for what, s := range map[string]string{
		"empty": "", "cut": good[:len(good)-9], "more behind it": good + "{}", "null": `{"people":[null]}`,
		"options":   strings.Replace(good, one, `"command=\"sh\" `+keyOf(2)+`"`, 1),
		"a comment": strings.Replace(good, one, `"`+keyOf(2)+` bob"`, 1),
		"two lines": strings.Replace(good, one, `"`+keyOf(2)+`\n`+keyOf(3)+`"`, 1),
		"17 keys":   strings.Replace(good, one, strings.Join(many, ","), 1),
		"twice":     strings.Replace(good, LocalID(1001), LocalID(1000), 1),
		"an id":     strings.Replace(good, LocalID(1001), "1001", 1),
		"too large": good + strings.Repeat(" ", 512<<10),
	} {
		if s == good {
			t.Fatal(what)
		}
		os.WriteFile(path, []byte(s), 0o600)
		if k, err := ReadLDAPKeys(path); err == nil || k.For("ann", LocalID(1000)) != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	// no plain file: refused, and nobody waits
	real := filepath.Join(dir, "real")
	os.WriteFile(real, b, 0o600)
	for what, put := range map[string]func() error{
		"a link": func() error { return os.Symlink(real, path) }, "a pipe": func() error { return syscall.Mkfifo(path, 0o600) },
		"a folder": func() error { return os.Mkdir(path, 0o700) },
	} {
		os.Remove(path)
		if err := put(); err != nil {
			t.Fatal(err)
		}
		done := started(func() error { _, err := ReadLDAPKeys(path); return err })
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s was read", what)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: it waits", what)
		}
	}
}

func started(f func() error) chan error {
	c := make(chan error, 1)
	go func() { c <- f() }()
	return c
}
