// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// A restore by command writes the settings while the service does not run: running, it would go
// on with the systems it has and the rights in the new files, and write its own over them as it
// ends. The command holds a lock, has the service end, and writes; the start script's
// loop starts the service again, which waits at its start until the lock is free. The kernel
// frees it however the command ends (con-reset takes it too, so that a reset and a restore are
// never at once), so nothing it does can leave the unit without its service.

// restoreLockFile is root's, in a folder of root's.
const restoreLockFile = "/run/con-ng/restore.lock"

var errRestoring = errors.New("another restore, or a factory reset, is under way")

// restoreTry is how long the lock is tried for: a service at its start has it for a moment.
const restoreTry = time.Second

// holdService takes the lock for a restore ("": none is used). The file stays.
func holdService(path string) (release func(), err error) {
	if path == "" {
		return func() {}, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	for until := time.Now().Add(restoreTry); ; {
		switch err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); {
		case err == nil:
			return func() { f.Close() }, nil
		case errors.Is(err, syscall.EWOULDBLOCK) && time.Now().Before(until):
			time.Sleep(50 * time.Millisecond)
		case errors.Is(err, syscall.EWOULDBLOCK):
			f.Close()
			return nil, errRestoring
		case !errors.Is(err, syscall.EINTR):
			f.Close()
			return nil, err
		}
	}
}

// waitRestore waits, as the service starts, for a restore by command to end. waiting is told
// once if there is one.
func waitRestore(ctx context.Context, path string, waiting func()) error {
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	for said := false; ; said = true {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
		if err == nil || !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return err
		}
		if !said {
			waiting()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// How long the service may take to end: after a TERM (S70console waits as long), and after a KILL (tests shorten them).
var endTime, killTime = 25 * time.Second, 5 * time.Second

func sameFolder(a, b string) bool {
	x, err := os.Stat(a)
	y, err2 := os.Stat(b)
	return err == nil && err2 == nil && os.SameFile(x, y)
}

// services are the processes under proc that are the service on the state directory state:
// not a command of this program, nor the panel's, nor a service on another directory.
func services(proc, state string) (pids []int) {
	dirs, _ := filepath.Glob(filepath.Join(proc, "[0-9]*"))
	for _, d := range dirs {
		pid, err := strconv.Atoi(filepath.Base(d))
		if err != nil {
			continue
		}
		line, _ := os.ReadFile(filepath.Join(d, "cmdline")) // empty for one that has ended
		args := strings.Split(string(line), "\x00")
		i := slices.Index(args, "-state")
		if filepath.Base(args[0]) == "con-consoled" && i > 0 && i+1 < len(args) && sameFolder(args[i+1], state) && slices.Contains(args, "-listen") {
			pids = append(pids, pid)
		}
	}
	return pids
}

// endService has the service on the state directory end, and waits until it has. (One that
// starts meanwhile waits for the lock; one that had it free just before is found here.)
func endService(proc, state string) error {
	for _, step := range []struct {
		sig  syscall.Signal
		wait time.Duration
	}{{syscall.SIGTERM, endTime}, {syscall.SIGKILL, killTime}} {
		pids := services(proc, state)
		if len(pids) == 0 {
			return nil
		}
		for _, p := range pids {
			syscall.Kill(p, step.sig)
		}
		for until := time.Now().Add(step.wait); time.Now().Before(until); time.Sleep(100 * time.Millisecond) {
			now := services(proc, state)
			if !slices.ContainsFunc(pids, func(p int) bool { return slices.Contains(now, p) }) {
				return nil
			}
		}
	}
	return fmt.Errorf("the console service does not end: nothing was changed")
}
