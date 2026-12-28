// SPDX-License-Identifier: GPL-2.0-only

package enrolment

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/mpolicy"
)

const whole = "mothership-key.pem 3\nKEYmothership-cert.pem 4\nCERTmothership-ca.pem 2\nCAmothership-db.json 2\nDBmothership.json 22\n{\"address\":\"a:1\"}    \nend\n"

func give(t *testing.T, c Copy) string {
	t.Helper()
	var b bytes.Buffer
	if err := c.Give(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func write(t *testing.T, c Copy, name, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(c.Dir, name), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestKeepAndGive(t *testing.T) {
	c := Copy{Dir: t.TempDir()}
	// con-uplink's account cannot make the unit an enrolled one
	if err := c.Keep(strings.NewReader(whole), false); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("kept for a unit not enrolled: %v", err)
	}
	if es, _ := os.ReadDir(c.Dir); len(es) != 1 {
		t.Fatalf("files made: %v", es)
	}
	if err := c.Keep(strings.NewReader(whole), true); err != nil {
		t.Fatal(err)
	}
	if !c.Enrolled() || !c.Ours() {
		t.Fatal("kept, yet not enrolled or not ours")
	}
	if got := give(t, c); got != whole {
		t.Fatalf("given %q", got)
	}
	for _, f := range files {
		if fi, err := os.Stat(filepath.Join(c.Dir, f)); err == nil && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v", f, fi.Mode())
		}
	}
	// what differs alone is written; what is gone goes
	key, _ := os.Stat(filepath.Join(c.Dir, "mothership-key.pem"))
	next := strings.Replace(strings.Replace(whole, "4\nCERT", "4\nNEWC", 1), "mothership-db.json 2\nDB", "mothership-tags.json 1\nT", 1)
	if err := c.Keep(strings.NewReader(next), false); err != nil {
		t.Fatal(err)
	}
	if got := give(t, c); got != next || !c.Ours() {
		t.Fatalf("given %q, ours %v", got, c.Ours())
	}
	if now, _ := os.Stat(filepath.Join(c.Dir, "mothership-key.pem")); !os.SameFile(key, now) {
		t.Error("the key was written again")
	}
}

// What an older version of the system did to the files is seen; Took makes them ours.
func TestChangedByAnother(t *testing.T) {
	for name, change := range map[string]func(c Copy){
		"renewed":    func(c Copy) { write(t, c, "mothership-cert.pem", "RENEWED") },
		"db gone":    func(c Copy) { os.Remove(filepath.Join(c.Dir, "mothership-db.json")) },
		"tags came":  func(c Copy) { write(t, c, "mothership-tags.json", "T") },
		"no record":  func(c Copy) { os.Remove(filepath.Join(c.Dir, recordFile)) },
		"bad record": func(c Copy) { write(t, c, recordFile, "{") },
	} {
		c := Copy{Dir: t.TempDir()}
		if err := c.Keep(strings.NewReader(whole), true); err != nil {
			t.Fatal(err)
		}
		change(c)
		if c.Ours() {
			t.Errorf("%s: not seen", name)
		}
		if err := c.Took(); err != nil || !c.Ours() {
			t.Errorf("%s: took: %v, ours %v", name, err, c.Ours())
		}
	}
}

// A copy cut short between two files is still this version's.
func TestCutShort(t *testing.T) {
	c := Copy{Dir: t.TempDir()}
	if err := c.Keep(strings.NewReader(whole), true); err != nil {
		t.Fatal(err)
	}
	stop := errors.New("cut")
	next := strings.Replace(strings.Replace(whole, "4\nCERT", "4\nNEWC", 1), "2\nDB", "2\nD2", 1)
	for n := 1; n <= 2; n++ { // after the certificate, then after the database
		written = func() error { return stop }
		err := c.Keep(strings.NewReader(next), false)
		written = nil
		if !errors.Is(err, stop) || !c.Ours() {
			t.Fatalf("cut after %d: %v, ours %v", n, err, c.Ours())
		}
	}
	if err := c.Keep(strings.NewReader(next), false); err != nil || give(t, c) != next {
		t.Fatal(err)
	}
}

func TestBadGifts(t *testing.T) {
	c := Copy{Dir: t.TempDir()}
	if err := c.Keep(strings.NewReader(whole), true); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "end\n", whole[:len(whole)-4], whole + "x", "../x 1\nX" + whole,
		strings.Replace(whole, "mothership-ca.pem 2\nCA", "", 1), strings.Replace(whole, "2\nCA", "-2\nCA", 1),
		strings.Replace(whole, "mothership-key.pem 3\nKEY", "mothership-key.pem 99999999\nKEY", 1),
		strings.Replace(whole, `{"address":"a:1"}    `, "no enrolment here ...", 1)} {
		if err := c.Keep(strings.NewReader(bad), false); err == nil {
			t.Errorf("kept: %q", bad)
		}
	}
	if give(t, c) != whole || !c.Ours() {
		t.Error("a bad gift changed the copy")
	}
}

func TestForget(t *testing.T) {
	c := Copy{Dir: t.TempDir()}
	if err := c.Keep(strings.NewReader(whole), true); err != nil {
		t.Fatal(err)
	}
	write(t, c, "users.json", "u")
	if err := c.Forget(); err != nil {
		t.Fatal(err)
	}
	es, _ := os.ReadDir(c.Dir)
	if c.Enrolled() || len(es) != 2 || es[1].Name() != "users.json" {
		t.Fatalf("left: %v", es)
	}
	if err := c.Forget(); err != nil {
		t.Fatal(err)
	}
}

// The unit leaves while the copy is being written: by root's rm, which knows no lock, or with
// the service told of it. Nothing of the enrolment is there afterwards, at whatever file it was.
func TestLeftWhileKept(t *testing.T) {
	defer func() { written = nil }()
	next := "mothership-key.pem 3\nKE2mothership-cert.pem 4\nCER2mothership-ca.pem 2\nC2mothership-db.json 2\nD2mothership.json 22\n{\"address\":\"b:1\"}    \nend\n"
	for at := 1; at <= 5; at++ {
		c := Copy{Dir: t.TempDir()}
		if err := c.Keep(strings.NewReader(whole), true); err != nil {
			t.Fatal(err)
		}
		n := 0
		written = func() error {
			if n++; n == at {
				for _, f := range append([]string{joinedFile, recordFile}, files...) {
					os.Remove(filepath.Join(c.Dir, f))
				}
			}
			return nil
		}
		err := c.Keep(strings.NewReader(next), false)
		written = nil
		if es, _ := os.ReadDir(c.Dir); !errors.Is(err, ErrNotEnrolled) || c.Enrolled() || len(es) != 1 {
			t.Errorf("left after file %d: %v, there: %v", at, err, es)
		}
	}
}

// Forget waits for a Keep under way, and what that wrote goes too.
func TestForgetWaits(t *testing.T) {
	defer func() { written = nil }()
	c := Copy{Dir: t.TempDir()}
	if err := c.Keep(strings.NewReader(whole), true); err != nil {
		t.Fatal(err)
	}
	gone := make(chan error, 1)
	var once sync.Once
	written = func() error {
		once.Do(func() {
			go func() { gone <- c.Forget() }()
			select {
			case <-gone:
				t.Error("not waited for")
				gone <- nil
			case <-time.After(200 * time.Millisecond):
			}
		})
		return nil
	}
	err := c.Keep(strings.NewReader(strings.Replace(whole, "4\nCERT", "4\nNEWC", 1)), false)
	written = nil
	if ferr := <-gone; err != nil || ferr != nil {
		t.Fatal(err, ferr)
	}
	if es, _ := os.ReadDir(c.Dir); len(es) != 1 {
		t.Fatalf("there: %v", es)
	}
}

// The certificate is read again only when its file has changed.
func TestCertificate(t *testing.T) {
	dir := t.TempDir()
	c := &Certificate{Copy: Copy{Dir: dir}}
	pemOf := func(s string) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte(s)}))
	}
	if c.DER() != nil {
		t.Fatal("one without a file")
	}
	write(t, c.Copy, "mothership-cert.pem", pemOf("one"))
	first := c.DER()
	if string(first) != "one" || &c.DER()[0] != &first[0] {
		t.Fatalf("%q, or read twice", first)
	}
	os.Remove(filepath.Join(dir, "mothership-cert.pem"))
	write(t, c.Copy, "mothership-cert.pem", pemOf("two!"))
	if string(c.DER()) != "two!" {
		t.Fatalf("changed: %q", c.DER())
	}
	write(t, c.Copy, "mothership-cert.pem", strings.Repeat("x", maxCert+1))
	if c.DER() != nil {
		t.Fatal("a long one")
	}
	long := strings.Replace(whole, "4\nCERT", fmt.Sprintf("%d\n%s", maxCert+1, strings.Repeat("x", maxCert+1)), 1)
	if err := c.Keep(strings.NewReader(long), true); err == nil {
		t.Fatal("a long one kept")
	}
}

// A read that failed is tried again, though the file has not changed.
func TestCertificateReadFails(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads any file")
	}
	c := &Certificate{Copy: Copy{Dir: t.TempDir()}}
	p := filepath.Join(c.Dir, "mothership-cert.pem")
	write(t, c.Copy, "mothership-cert.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("one")})))
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	if c.DER() != nil {
		t.Fatal("read without the right to")
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if string(c.DER()) != "one" {
		t.Fatalf("%q", c.DER())
	}
}

// The switches for the unit's mothership end with a leave, and with a join, of the same
// mothership again too; a renewal of the copy leaves them.
func TestSwitchesEnd(t *testing.T) {
	there := func(c Copy) bool {
		_, err := os.Lstat(filepath.Join(c.Dir, mpolicy.Restart.File))
		return err == nil
	}
	from, to := Copy{Dir: t.TempDir()}, Copy{Dir: t.TempDir()}
	for _, f := range files {
		write(t, from, f, `{"address":"a"}`)
	}
	set := func() { write(t, to, mpolicy.Restart.File, "x") }
	set()
	if err := to.Keep(strings.NewReader(give(t, from)), true); err != nil || there(to) {
		t.Errorf("a join: %v, there %v", err, there(to))
	}
	set()
	write(t, from, "mothership-cert.pem", "renewed")
	if err := to.Keep(strings.NewReader(give(t, from)), false); err != nil || !there(to) {
		t.Errorf("a renewal: %v, there %v", err, there(to))
	}
	if err := to.Forget(); err != nil || there(to) {
		t.Errorf("a leave: %v, there %v", err, there(to))
	}
}
