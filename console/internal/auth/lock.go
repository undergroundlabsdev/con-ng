// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// The accounts file is changed by two programs: the service, and the commands root runs
// (con-users, con-settings). Each reads it, changes it and writes it whole, so one at a
// time: from the reading to the writing it holds a lock on the file's folder (flock), which
// goes with the program that holds it, however that ends. The other settings in the folder
// are changed under it too where the rights to do so must still hold (Hold).
//
// It is taken before the store's own mu and never waited for with mu held: looking up a
// user, which the ports and the open terminals do all the time, waits for no other program.

// lockWait is the longest a change waits for its turn: longer than any holder needs (a
// change made of several, with a password's hash), and an end to the wait for a program
// that was stopped. The tests shorten it.
var lockWait = 20 * time.Second

const lockStep = 20 * time.Millisecond // how often a held folder is asked for again

// Hold takes the lock for several changes made as one, or for a change that depends on
// what the accounts say. The changes are made through the store it returns (the store
// itself would wait for the lock); release gives the lock back, once.
func (s *Store) Hold() (held *Store, release func(), err error) {
	if s.held {
		return s, func() {}, nil
	}
	release, err = s.lock()
	if err != nil {
		return nil, nil, err
	}
	return &Store{accounts: s.accounts, held: true}, release, nil
}

// lock takes the lock unless s holds it already (Hold).
func (s *Store) lock() (release func(), err error) {
	if s.held {
		return func() {}, nil
	}
	dir := filepath.Dir(s.path)
	busy := busyError(dir)
	until := time.Now().Add(lockWait)
	t := time.NewTimer(lockWait)
	defer t.Stop()
	// This program's own changes first: in turn, and also where the folder cannot be locked.
	select {
	case s.turn <- struct{}{}:
	case <-t.C:
		return nil, busy
	}
	d, err := lockDir(dir, until)
	if errors.Is(err, errHeld) {
		<-s.turn
		return nil, busy
	}
	// What the change starts from is read anew: by its time and size alone a file written
	// twice within a second may look like the one last read.
	s.mu.Lock()
	s.seen = fileStamp{}
	s.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			unlockDir(d)
			<-s.turn
		})
	}, nil
}

// Lock takes the lock of the accounts file at path without reading the file, for one who
// replaces it, whatever is in it (con-settings restore).
func Lock(path string) (release func(), err error) {
	dir := filepath.Dir(path)
	d, err := lockDir(dir, time.Now().Add(lockWait))
	if errors.Is(err, errHeld) {
		return nil, busyError(dir)
	}
	return func() { unlockDir(d) }, nil
}

func busyError(dir string) error {
	return fmt.Errorf("%s is being changed by another program: try again", dir)
}

// unlockDir gives lockDir's lock back (nil: none).
func unlockDir(d *os.File) {
	if d == nil {
		return
	}
	// Said, not left to the closing: a program just being started may still have a copy
	// of the file for a moment.
	syscall.Flock(int(d.Fd()), syscall.LOCK_UN)
	d.Close()
}

var errHeld = errors.New("held")

// lockDir locks a folder, asking again until a time. A folder that cannot be opened or
// locked at all gives nil and an error other than errHeld: the change goes on without, and
// fails by itself if it cannot be saved.
func lockDir(dir string, until time.Time) (*os.File, error) {
	d, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	for {
		err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case err == nil:
			return d, nil
		case err != syscall.EWOULDBLOCK && err != syscall.EINTR:
			d.Close()
			return nil, err
		case !time.Now().Before(until):
			d.Close()
			return nil, errHeld
		}
		time.Sleep(lockStep)
	}
}
