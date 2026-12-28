// SPDX-License-Identifier: GPL-2.0-only

package systems

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Keys are made by ssh-keygen (ruling E-29: Go's generators take minutes for RSA on the
// unit's CPU, ssh-keygen with OpenSSL a tenth of that). The tests run a stand-in,
// testdata/fake-ssh-keygen, that writes fixed throwaway keys; one test runs the
// workstation's own ssh-keygen where there is one.

// fakeKeygen has s make its keys with the stand-in, in a run-time folder of its own (0700);
// the folder is given back.
func fakeKeygen(t *testing.T, s *Store) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("testdata", "fake-ssh-keygen"))
	if err != nil {
		t.Fatal(err)
	}
	s.Keygen, s.KeygenDir = p, t.TempDir()
	if err := os.Chmod(s.KeygenDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return s.KeygenDir
}

func madeKey(t *testing.T, tb string) (private, public string) {
	t.Helper()
	priv, err := os.ReadFile(filepath.Join("testdata", "keys", "made", "throwaway-test-key-made-"+tb))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := os.ReadFile(filepath.Join("testdata", "keys", "made", "throwaway-test-key-made-"+tb+".pub"))
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(pub))
	return string(priv), f[0] + " " + f[1]
}

func alive(pid int) bool { return pid > 0 && syscall.Kill(pid, 0) == nil }

func fakePid(t *testing.T, dir string) int {
	t.Helper()
	var pid int
	for start := time.Now(); time.Since(start) < 5*time.Second; time.Sleep(10 * time.Millisecond) {
		b, _ := os.ReadFile(filepath.Join(dir, "fake-pid"))
		if pid, _ = strconv.Atoi(strings.TrimSpace(string(b))); pid > 0 {
			return pid
		}
	}
	t.Fatal("the stand-in did not start")
	return 0
}

// leftovers are the files ssh-keygen was given (keygen-N, keygen-N.pub) still in dir.
func leftovers(dir string) []string {
	files, _ := filepath.Glob(filepath.Join(dir, "keygen-*"))
	return files
}

// Each type is made by the program, with the fixed command line (no shell, PATH alone in its
// environment); what it wrote is what is kept, from the BEGIN line on; both its files are
// gone afterwards.
func TestMakeKeyByKeygen(t *testing.T) {
	s, _, lines := open(t)
	dir := s.KeygenDir
	for _, c := range []struct{ typ, tb, t, b string }{
		{KeyECDSAP384, "ecdsa-384", "ecdsa", "384"}, {KeyECDSAP521, "ecdsa-521", "ecdsa", "521"},
		{KeyRSA4096, "rsa-4096", "rsa", "4096"}, {KeyRSA3072, "rsa-3072", "rsa", "3072"}, {KeyRSA2048, "rsa-2048", "rsa", "2048"},
	} {
		name := "k-" + c.typ
		if _, err := s.MakeKey(name, c.typ, "alice"); err != nil {
			t.Fatal(err)
		}
		s.waitKeyJob()
		if j, _ := s.KeyJob(); !j.Done || j.Error != "" {
			t.Fatalf("%s: %+v", c.typ, j)
		}
		args, _ := os.ReadFile(filepath.Join(dir, "fake-args"))
		got := strings.Split(strings.TrimSuffix(string(args), "\n"), "\n")
		want := []string{"-q", "-t", c.t, "-b", c.b, "-m", "PKCS8", "-N", "", "-C", "", "-f", got[len(got)-1]}
		if strings.Join(got, "|") != strings.Join(want, "|") || !strings.HasPrefix(got[len(got)-1], filepath.Join(dir, "keygen-")) {
			t.Errorf("%s: arguments %q", c.typ, got)
		}
		if env, _ := os.ReadFile(filepath.Join(dir, "fake-env")); !onlyPath(string(env)) {
			t.Errorf("%s: environment %q", c.typ, env)
		}
		private, public := madeKey(t, c.tb)
		k, p, ok := s.usableKey(name)
		if !ok || p.PEM != private || !strings.HasPrefix(k.Public, public+" ") || k.Type != c.typ {
			t.Errorf("%s: kept %+v", c.typ, k)
		}
		if l := leftovers(dir); len(l) != 0 {
			t.Errorf("%s: left %v", c.typ, l)
		}
		if line := fmt.Sprintf("alice: key %s made (%s, %s) by alice", name, c.typ, k.Fingerprint); (*lines)[len(*lines)-1] != line {
			t.Errorf("audit %q", (*lines)[len(*lines)-1])
		}
	}
}

// onlyPath: the environment holds PATH and nothing of the service's (a shell may add its
// own PWD, SHLVL and _).
func onlyPath(env string) bool {
	seen := false
	for _, l := range strings.Split(strings.TrimSpace(env), "\n") {
		k, _, _ := strings.Cut(l, "=")
		switch k {
		case "PATH":
			seen = l == "PATH=/usr/bin:/bin"
		case "PWD", "SHLVL", "_", "OLDPWD":
		default:
			return false
		}
	}
	return seen
}

// What the program does wrong ends the job with a plain text, keeps nothing and leaves no
// file: it fails (its first line said, bounded), writes no public half, writes another key's
// public half, or floods its output (bounded).
func TestMakeKeyKeygenFaults(t *testing.T) {
	for _, c := range []struct{ file, want string }{
		{"fake-fail", "the key was not made: ssh-keygen failed: ssh-keygen: the key could not be saved"},
		{"fake-nopub", "the key was not made: ssh-keygen wrote no public key"},
		{"fake-otherpub", "the key was not made: the public key ssh-keygen wrote is not its private key's"},
	} {
		s, _, _ := open(t)
		os.WriteFile(filepath.Join(s.KeygenDir, c.file), nil, 0o600)
		if _, err := s.MakeKey("k", KeyECDSAP384, "alice"); err != nil {
			t.Fatal(err)
		}
		s.waitKeyJob()
		if j, _ := s.KeyJob(); !j.Done || j.Error != c.want {
			t.Errorf("%s: %+v", c.file, j)
		}
		if len(s.Keys()) != 0 || len(leftovers(s.KeygenDir)) != 0 {
			t.Errorf("%s: kept %d keys, left %v", c.file, len(s.Keys()), leftovers(s.KeygenDir))
		}
	}
	s, _, _ := open(t)
	os.WriteFile(filepath.Join(s.KeygenDir, "fake-flood"), nil, 0o600)
	os.WriteFile(filepath.Join(s.KeygenDir, "fake-fail"), nil, 0o600)
	s.MakeKey("k", KeyECDSAP384, "alice")
	s.waitKeyJob()
	if j, _ := s.KeyJob(); len(j.Error) > 400 || !strings.HasPrefix(j.Error, "the key was not made: ssh-keygen failed: xxx") {
		t.Errorf("a flood: %d bytes: %.80q", len(j.Error), j.Error)
	}
	// Without the program or its folder, nothing is made.
	s2, _, _ := open(t)
	s2.Keygen = ""
	if _, err := s2.MakeKey("k", KeyECDSAP384, "alice"); err == nil || err.Error() != "keys cannot be made on this unit" {
		t.Errorf("no program: %v", err)
	}
	// "job" is the route's word for the key being made: no key takes the name.
	if _, err := s.MakeKey("Job", KeyECDSAP384, "alice"); err == nil || err.Error() != `the name "job" is kept for the key being made` {
		t.Errorf("a key named job: %v", err)
	}
	if _, err := s.ImportKey("job", testKey(t, "ecdsa-p384-pkcs8.pem"), "alice"); err == nil {
		t.Error("a pasted key named job")
	}
}

// A job that runs too long is stopped (the child killed, reaped), and says so; a cancelled
// one too; a stop of the service ends it. Nothing is written, no file left.
func TestMakeKeyStopped(t *testing.T) {
	old := KeygenTimeout
	KeygenTimeout = 300 * time.Millisecond
	t.Cleanup(func() { KeygenTimeout = old })
	s, dir, _ := open(t)
	os.WriteFile(filepath.Join(s.KeygenDir, "fake-hang"), nil, 0o600)
	s.MakeKey("slow", KeyRSA4096, "alice")
	pid := fakePid(t, s.KeygenDir)
	s.waitKeyJob()
	if j, _ := s.KeyJob(); !j.Done || j.Error != "making the key took too long and was stopped" {
		t.Errorf("too long: %+v", j)
	}
	if alive(pid) || len(leftovers(s.KeygenDir)) != 0 || len(s.Keys()) != 0 {
		t.Errorf("too long: alive %v, left %v", alive(pid), leftovers(s.KeygenDir))
	}
	for _, f := range []string{KeysFile, SecretsFile} {
		if _, err := os.Lstat(filepath.Join(dir, f)); err == nil {
			t.Errorf("%s written", f)
		}
	}
	KeygenTimeout = time.Minute
	if err := s.CancelKeyJob("alice"); err == nil || err.Error() != "no key is being made" {
		t.Errorf("cancel with none: %v", err)
	}
	os.Remove(filepath.Join(s.KeygenDir, "fake-pid"))
	s.MakeKey("slow", KeyRSA4096, "alice")
	pid = fakePid(t, s.KeygenDir)
	if err := s.CancelKeyJob("alice"); err != nil {
		t.Fatal(err)
	}
	s.waitKeyJob()
	if j, _ := s.KeyJob(); !j.Done || j.Error != "cancelled" {
		t.Errorf("cancelled: %+v", j)
	}
	if alive(pid) || len(leftovers(s.KeygenDir)) != 0 || len(s.Keys()) != 0 {
		t.Errorf("cancelled: alive %v, left %v", alive(pid), leftovers(s.KeygenDir))
	}
	// The service stops: the child is ended, the job with it.
	os.Remove(filepath.Join(s.KeygenDir, "fake-pid"))
	s.MakeKey("slow", KeyRSA4096, "alice")
	pid = fakePid(t, s.KeygenDir)
	s.StopKeyJob()
	if j, _ := s.KeyJob(); !j.Done || alive(pid) || len(leftovers(s.KeygenDir)) != 0 {
		t.Errorf("the service stopped: %+v, alive %v", j, alive(pid))
	}
}

// The workstation's own ssh-keygen (where there is one), as the unit's makes them: PKCS#8,
// read by the key store's parser, its public half the one written.
func TestMakeKeyRealKeygen(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		if os.Getenv("CON_NG_REQUIRE_SSH") == "1" {
			t.Fatal("missing program: ssh-keygen is not on this machine, and CON_NG_REQUIRE_SSH=1 asks for the tests of the real ssh-keygen")
		}
		t.Skip("missing program: ssh-keygen is not on this machine: this test of the real ssh-keygen is not run (CON_NG_REQUIRE_SSH=1 makes it fail)")
	}
	s, _, _ := open(t)
	s.Keygen = keygen
	for _, typ := range MadeTypes {
		if testing.Short() && typ == KeyRSA4096 {
			continue
		}
		start := time.Now()
		if _, err := s.MakeKey("k-"+typ, typ, "alice"); err != nil {
			t.Fatal(err)
		}
		s.waitKeyJob()
		j, _ := s.KeyJob()
		t.Logf("%s: %v", typ, time.Since(start))
		if j.Error != "" {
			t.Fatalf("%s: %s", typ, j.Error)
		}
		_, p, ok := s.usableKey("k-" + typ)
		if !ok || !strings.HasPrefix(p.PEM, "-----BEGIN "+"PRIVATE KEY-----\n") {
			t.Errorf("%s: not PKCS#8: %.40q", typ, p.PEM)
		}
	}
	if len(leftovers(s.KeygenDir)) != 0 {
		t.Errorf("left %v", leftovers(s.KeygenDir))
	}
}

// CheckMadeKey (the job's check, and the image check's tool): the private file's public
// half must be the .pub line's key, of the type asked for, of its size.
func TestCheckMadeKey(t *testing.T) {
	priv, pub := madeKey(t, "rsa-2048")
	if _, err := CheckMadeKey(KeyRSA2048, priv, pub+" "); err != nil {
		t.Errorf("good: %v", err)
	}
	_, other := madeKey(t, "rsa-3072")
	for what, c := range map[string]struct{ typ, priv, pub, want string }{
		"other pub":  {KeyRSA2048, priv, other, "the public key ssh-keygen wrote is not its private key's"},
		"other size": {KeyRSA3072, priv, pub, "ssh-keygen made a 2048-bit RSA key, not a 3072-bit one"},
		"other type": {KeyECDSAP384, priv, pub, "ssh-keygen made a ssh-rsa key, not ecdsa-sha2-nistp384"},
		"no pub":     {KeyRSA2048, priv, "", "ssh-keygen wrote no public key"},
		"bad pub":    {KeyRSA2048, priv, "ssh-rsa !!!", "the public key ssh-keygen wrote is not one SSH key"},
		"not a key":  {KeyRSA2048, "x", pub, "the key is not an SSH private key: one key, in PEM, as ssh-keygen writes it"},
	} {
		if _, err := CheckMadeKey(c.typ, c.priv, c.pub); err == nil || err.Error() != c.want {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// Go's generators are not used to make keys (they take minutes on the unit): the package's
// own code calls none.
func TestNoGoKeyGeneration(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(f)
		for _, call := range []string{"rsa.GenerateKey(", "ecdsa.GenerateKey(", "ed25519.GenerateKey(", "rsa.GenerateMultiPrimeKey("} {
			if bytes.Contains(b, []byte(call)) {
				t.Errorf("%s calls %s", f, call)
			}
		}
	}
}

// The image check A51 runs the image's own ssh-keygen with the job's command lines:
// tests/outbound-keygen-argv.txt holds them, and this test keeps it in step
// (CON_NG_WRITE_ARGV=1 writes it).
func TestImageCheckKeygenArgv(t *testing.T) {
	const file = "../../../tests/outbound-keygen-argv.txt"
	want := imageCheckKeygenArgv()
	if os.Getenv("CON_NG_WRITE_ARGV") == "1" {
		if err := os.WriteFile(file, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("%s is not the job's command lines now:\n%s\nwant:\n%s", file, got, want)
	}
}

// imageCheckKeygenArgv is the file: a type and its command line, shell-quoted, one a line.
func imageCheckKeygenArgv() string {
	var b strings.Builder
	b.WriteString("# The key store's ssh-keygen command lines, as console/internal/systems makes them (its test\n" +
		"# TestImageCheckKeygenArgv keeps this file in step): the image check A51 runs the image's own\n" +
		"# ssh-keygen with the ecdsa-p384 and rsa-2048 ones. TYPE, a tab, the arguments shell-quoted.\n")
	for _, typ := range MadeTypes {
		var q []string
		for _, a := range keygenArgs(typ, "/run/con-ng/console/systems/keygen-1") {
			q = append(q, shellQuote(a))
		}
		b.WriteString(typ + "\t" + strings.Join(q, " ") + "\n")
	}
	return b.String()
}

func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// A panic inside the key job does not take the service down: the job ends saying so, the
// panic and its stack go to the service's log, and the store goes on (another key is made).
func TestMakeKeyPanicContained(t *testing.T) {
	s, _, _ := open(t)
	var logged []string
	s.Logf = func(format string, v ...any) { logged = append(logged, fmt.Sprintf(format, v...)) }
	BeforeMakeKey = func() { panic("a fault in the job") }
	t.Cleanup(func() { BeforeMakeKey = nil })
	if _, err := s.MakeKey("k", KeyECDSAP384, "alice"); err != nil {
		t.Fatal(err)
	}
	s.waitKeyJob()
	if j, _ := s.KeyJob(); !j.Done || j.Error != "the key was not made: see the unit's log" {
		t.Errorf("job: %+v", j)
	}
	if text := strings.Join(logged, "\n"); !strings.Contains(text, "a fault in the job") || !strings.Contains(text, "goroutine ") {
		t.Errorf("log: %q", text)
	}
	BeforeMakeKey = nil
	if _, err := s.MakeKey("k", KeyECDSAP384, "alice"); err != nil {
		t.Fatal(err)
	}
	s.waitKeyJob()
	if j, _ := s.KeyJob(); j.Error != "" || len(s.Keys()) != 1 {
		t.Errorf("after: %+v", j)
	}
}

// A panic anywhere in the key job, after the key was made too (keeping it, its audit line,
// the change handlers), is contained: no lock is left held, the store stays whole (the key
// listed whole, or not at all, in memory and in its files alike), and the job ends with a
// text; the service goes on (another key is made).
func TestKeyJobPanicsAfterMaking(t *testing.T) {
	for _, where := range []string{"add", "audit", "changed"} {
		t.Run(where, func(t *testing.T) {
			s, dir, _ := open(t)
			var logged []string
			s.Logf = func(format string, v ...any) { logged = append(logged, fmt.Sprintf(format, v...)) }
			jobFault = func(at string) {
				if at == where {
					panic("a fault at " + at)
				}
			}
			t.Cleanup(func() { jobFault = nil })
			s.MakeKey("k", KeyECDSAP384, "alice")
			s.waitKeyJob()
			j, _ := s.KeyJob()
			if !j.Done || j.Error == "" || !strings.Contains(j.Error, "see the unit's log") {
				t.Errorf("job: %+v", j)
			}
			if text := strings.Join(logged, "\n"); !strings.Contains(text, "a fault at "+where) || !strings.Contains(text, "goroutine ") {
				t.Errorf("log: %q", text)
			}
			// No lock left: the store answers; and what it lists is what its files hold.
			done := make(chan []KeyView, 1)
			go func() { done <- s.Keys() }()
			var keys []KeyView
			select {
			case keys = <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("the store's lock was left held")
			}
			s2, err := Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			again := s2.Keys()
			if len(keys) != len(again) || (len(keys) == 1 && (!keys[0].Private || !again[0].Private || keys[0].Fingerprint != again[0].Fingerprint)) {
				t.Errorf("listed %+v, files hold %+v", keys, again)
			}
			jobFault = nil
			if _, err := s.MakeKey("k2", KeyECDSAP521, "alice"); err != nil {
				t.Fatal(err)
			}
			s.waitKeyJob()
			if j, _ := s.KeyJob(); j.Error != "" {
				t.Errorf("the next job: %+v", j)
			}
		})
	}
}

// Cancel against the key's completion is decided under the store's lock: a cancel that
// lands after the key was made but before it is kept wins (nothing written, cancelled); a
// cancel after it was kept is refused with "the key was already made", and the key stays.
func TestKeyJobCancelRace(t *testing.T) {
	s, dir, _ := open(t)
	jobFault = func(at string) {
		if at == "made" {
			if err := s.CancelKeyJob("alice"); err != nil {
				t.Errorf("cancel between making and keeping: %v", err)
			}
		}
	}
	t.Cleanup(func() { jobFault = nil })
	s.MakeKey("k", KeyECDSAP384, "alice")
	s.waitKeyJob()
	if j, _ := s.KeyJob(); j.Error != "cancelled" || len(s.Keys()) != 0 {
		t.Errorf("cancel won: %+v, %d keys", j, len(s.Keys()))
	}
	for _, f := range []string{KeysFile, SecretsFile} {
		if _, err := os.Lstat(filepath.Join(dir, f)); err == nil {
			t.Errorf("%s written after the cancel", f)
		}
	}
	jobFault = nil
	s.MakeKey("k", KeyECDSAP384, "alice")
	s.waitKeyJob()
	if err := s.CancelKeyJob("alice"); err == nil || err.Error() != "the key was already made" {
		t.Errorf("cancel after: %v", err)
	}
	if j, _ := s.KeyJob(); j.Error != "" || len(s.Keys()) != 1 {
		t.Errorf("the key made: %+v", j)
	}
}
