// SPDX-License-Identifier: GPL-2.0-only

package portlog

import (
	"errors"
	"maps"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// ErrNotReady: the storage was still being checked when the service ended, so what was kept for it is
// lost. ErrSlow: the storage did not take a log's end in time, so whether it is there is not known.
var (
	ErrNotReady = errors.New("the log storage was not ready")
	ErrSlow     = errors.New("the log storage is too slow")
)

// syncAll and syncOne write a storage, and a file of it, through to the card (tests replace them).
var (
	syncAll = func(f *os.File) error { return unix.Syncfs(int(f.Fd())) }
	syncOne = (*os.File).Sync
)

// Ending ends the logs at the service's end: all at once, then their storage is written through, in a
// limited time. The zero value is ready.
type Ending struct {
	mu   sync.Mutex
	logs map[int]*Log
	lost map[int]error
	also []<-chan struct{}
}

// Also has Wait wait, too, until done is closed: something else that is written to the storage.
func (e *Ending) Also(done <-chan struct{}) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.also = append(e.also, done)
}

// End has port n's log l write out what is waiting and stop, and does not wait for it. The hub has let
// it go.
func (e *Ending) End(n int, l *Log) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.logs == nil {
		e.logs, e.lost = map[int]*Log{}, map[int]error{}
	}
	e.logs[n], e.lost[n] = l, ErrSlow
	l.last.Store(true)
	close(l.ch)
}

// Wait waits, limit at most, until the logs given to End are on the storage. It gives why the last of
// what a port's device sent is not in its log, or is not known to be (ErrSlow), by port: not with no
// log storage there, nor for a system's log that has had its share. Who attached and left does not
// count: the activity record has it. No End may come after it.
func (e *Ending) Wait(limit time.Duration) map[int]error {
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.finish()
	}()
	select {
	case <-done:
	case <-time.After(limit): // the program ends all the same
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return maps.Clone(e.lost)
}

func (e *Ending) finish() {
	e.mu.Lock()
	logs, also := maps.Clone(e.logs), slices.Clone(e.also)
	e.mu.Unlock()
	defer func() {
		for _, done := range also {
			<-done
		}
	}()
	// known notes how port n's log ended; nil: well.
	known := func(n int, err error) {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.lost[n] = err; err == nil {
			delete(e.lost, n)
		}
	}
	var wrote sync.WaitGroup
	for n, l := range logs {
		wrote.Go(func() {
			if <-l.done; l.lost != nil || l.kept == nil {
				known(n, l.lost)
			}
		})
	}
	wrote.Wait()
	// All of it in one go first: file by file, each would be a commit of its own on the card. Then each
	// file's own, which only says how that went.
	for _, l := range logs {
		if l.kept != nil {
			syncAll(l.kept)
			break
		}
	}
	for n, l := range logs {
		if l.kept == nil {
			continue
		}
		// A card that fails says so only now: a write goes to memory first.
		if err := syncOne(l.kept); l.lost == nil {
			if errors.Is(err, syscall.EINVAL) {
				err = nil // nothing there to write through to
			}
			known(n, err)
		}
		l.kept.Close()
	}
}
