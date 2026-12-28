// SPDX-License-Identifier: GPL-2.0-only

package uprun

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The other end is console-c/src/uprun.c's (uplink-files serve), which needs root: the
// account's test runs the two together (tests/test_uplink_account.sh). Here a stand-in, this
// test's own program, does as that one does.
func TestMain(m *testing.M) {
	if how := os.Getenv("UPRUN_STANDIN"); how != "" {
		standIn(how)
		return
	}
	os.Exit(m.Run())
}

func standIn(how string) {
	word := make([]byte, 4)
	if how == "refuse" {
		binary.NativeEndian.PutUint32(word, uint32(syscall.EPERM))
	}
	syscall.Write(3, word)
	if how == "refuse" {
		return
	}
	var cmd *exec.Cmd
	for {
		b, oob := make([]byte, 5000), make([]byte, 100)
		n, on, _, _, err := syscall.Recvmsg(3, b, oob, 0)
		if err != nil || n <= 0 {
			return
		}
		if cmd != nil {
			cmd.Process.Kill()
			cmd = nil
		}
		if n <= 4 {
			continue
		}
		if how == "again" { // ended by the account with the request, and started again
			cs, _ := syscall.ParseSocketControlMessage(oob[:on])
			fds, _ := syscall.ParseUnixRights(&cs[0])
			syscall.Close(fds[0])
			syscall.Close(fds[1])
			syscall.Write(3, make([]byte, 4))
			how = "serve"
			continue
		}
		if how == "late" { // started again while the request waited
			syscall.Write(3, make([]byte, 4))
		}
		cs, _ := syscall.ParseSocketControlMessage(oob[:on])
		fds, _ := syscall.ParseUnixRights(&cs[0])
		in, out := os.NewFile(uintptr(fds[0]), "in"), os.NewFile(uintptr(fds[1]), "out")
		argv := strings.Split(strings.TrimSuffix(string(b[4:n]), "\x00"), "\x00")
		cmd = exec.Command(argv[0], argv[1:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, out
		told := make([]byte, 12)
		copy(told, b[:4])
		err = cmd.Start()
		in.Close()
		out.Close()
		if err != nil {
			binary.NativeEndian.PutUint32(told[4:], uint32(syscall.ENOENT))
			syscall.Write(3, told)
			cmd = nil
			continue
		}
		if how == "mute" {
			continue
		}
		go func(c *exec.Cmd) {
			c.Wait()
			binary.NativeEndian.PutUint32(told[8:], uint32(c.ProcessState.Sys().(syscall.WaitStatus)))
			syscall.Write(3, told)
		}(cmd)
	}
}

func start(t *testing.T, how string) *Runner {
	t.Helper()
	t.Setenv("UPRUN_STANDIN", how)
	r, err := Start(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	os.Unsetenv("UPRUN_STANDIN")
	t.Cleanup(r.Close)
	return r
}

func TestRun(t *testing.T) {
	r := start(t, "serve")
	var out bytes.Buffer
	big := strings.Repeat("0123456789abcdef", 1<<16) // far over a pipe's room, both ways
	if err := r.Run(context.Background(), strings.NewReader(big), &out, "/bin/cat"); err != nil || out.String() != big {
		t.Fatalf("%v, %d bytes", err, out.Len())
	}
	out.Reset()
	err := r.Run(context.Background(), nil, &out, "/bin/sh", "-c", "echo no >&2; exit 7")
	if err == nil || err.Error() != "exit status 7" || out.String() != "no\n" {
		t.Fatalf("%v %q", err, out.String())
	}
	if err := r.Run(context.Background(), nil, &out, "/no/such"); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("no program: %v", err)
	}
	// one that takes none of its input
	if err := r.Run(context.Background(), strings.NewReader(big), &out, "/bin/true"); err != nil {
		t.Fatal(err)
	}
}

// Whoever has the account may never answer, or keep the output open: the service goes on.
func TestNeverAnswers(t *testing.T) {
	for _, args := range [][]string{{"/bin/true"}, {"/bin/sleep", "30"}} {
		r := start(t, "mute")
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		began := time.Now()
		if err := r.Run(ctx, nil, &bytes.Buffer{}, args...); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%v: %v", args, err)
		}
		if time.Since(began) > 3*time.Second {
			t.Fatal("it was waited for")
		}
	}
}

func TestGone(t *testing.T) {
	r := start(t, "serve")
	r.cmd.Process.Kill()
	for range 2 {
		if err := r.Run(context.Background(), nil, &bytes.Buffer{}, "/bin/true"); err == nil {
			t.Fatal("run by nobody")
		}
	}
}

func TestRefused(t *testing.T) {
	t.Setenv("UPRUN_STANDIN", "refuse")
	if _, err := Start(os.Args[0]); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("%v", err)
	}
}

func TestTooLong(t *testing.T) {
	r := start(t, "serve")
	for _, args := range [][]string{{"/bin/echo", strings.Repeat("x", 5000)}, strings.Split(strings.Repeat("x ", 12)+"x", " "), {"/bin/echo", "a\x00b"}} {
		if err := r.Run(context.Background(), nil, &bytes.Buffer{}, args...); err == nil {
			t.Errorf("%d words taken", len(args))
		}
	}
}

// The runner was ended by its account and started again: a request lost with it is not waited
// for, one that the next one took is answered.
func TestStartedAgain(t *testing.T) {
	r := start(t, "again")
	began := time.Now()
	if err := r.Run(context.Background(), nil, &bytes.Buffer{}, "/bin/true"); !errors.Is(err, errLost) || time.Since(began) > 8*time.Second {
		t.Fatalf("lost: %v after %v", err, time.Since(began))
	}
	for range 2 {
		if err := r.Run(context.Background(), nil, &bytes.Buffer{}, "/bin/true"); err != nil {
			t.Fatal(err)
		}
	}
	if err := start(t, "late").Run(context.Background(), nil, &bytes.Buffer{}, "/bin/true"); err != nil {
		t.Fatal(err)
	}
}
