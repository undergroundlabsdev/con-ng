// SPDX-License-Identifier: GPL-2.0-only

package audit

import (
	"errors"
	"fmt"
	"time"
)

// queueBytes is how much waits for a storage that is slow at most. The kinds in low, which others
// than administrators can cause in any number, leave a quarter of it to the logins and changes.
const queueBytes = 64 << 10

var low = [kinds]bool{Other: true, event: true, refused: true, change: true, logStop: true, restartNo: true}

// patience is how long whoever records waits for the storage at most.
const patience = 2 * time.Second

var (
	// ErrLate: the storage has not taken the line yet. It is written if the storage goes on
	// while the program runs.
	ErrLate = errors.New("the storage has not taken the line yet")
	errLost = errors.New("the storage is too slow: the line is only counted")
)

// waiting is a line to be written.
type waiting struct {
	line string
	keep bool          // for the second file too
	lost int           // it is the count of so many lost lines
	done chan struct{} // closed when it was written, or could not be:
	err  error
}

// lost is in the place of a line that was only counted.
var lost = func() *waiting {
	l := &waiting{done: make(chan struct{}), err: errLost}
	close(l.done)
	return l
}()

// queue is the lines not written yet; all under the Audit's mu.
type queue struct {
	lines []*waiting // the first is the one being written
	bytes int
	lost  int       // lines not taken since the last one that was
	busy  bool      // writer runs
	since time.Time // when it began the one being written
	write func(path string, max int64, line string) error
}

// room says whether a line of n bytes may wait too, below most; with the count of those lost before it.
func (q *queue) room(n, most int) bool {
	if q.lost > 0 {
		n += MaxFrom // more than the count takes
	}
	return q.bytes+n <= most
}

// put adds a line for which there is room, after the count of those lost before it. Under a.mu.
func (a *Audit) put(l *waiting) {
	q := &a.queue
	if q.lost > 0 {
		q.push(a.countLost())
	}
	q.push(l)
	if !q.busy {
		q.busy, q.since = true, time.Now()
		go a.writer()
	}
}

func (q *queue) push(l *waiting) {
	q.lines = append(q.lines, l)
	q.bytes += len(l.line)
}

func (a *Audit) countLost() *waiting {
	s := "s were"
	if a.queue.lost == 1 {
		s = " was"
	}
	n := a.queue.lost
	a.queue.lost = 0
	text := fmt.Sprintf("%d activity line%s lost: the storage was too slow", n, s)
	return &waiting{line: lineOf(a.now(), "-", "-", text), keep: true, lost: n, done: make(chan struct{})}
}

// writer writes what waits, and ends when nothing does.
func (a *Audit) writer() {
	q := &a.queue
	a.mu.Lock()
	defer a.mu.Unlock()
	for failed := false; ; {
		if len(q.lines) == 0 {
			// A count that could not be written comes again with the next line, not at once.
			if q.lines = nil; q.lost == 0 || failed {
				q.busy = false
				return
			}
			q.push(a.countLost())
		}
		l := q.lines[0]
		q.since = time.Now()
		a.mu.Unlock()
		// The whole record first: a line only it has is still shown in its place.
		l.err = q.write(a.path, a.max, l.line)
		failed = l.err != nil
		if l.keep {
			l.err = errors.Join(l.err, q.write(keepPath(a.path), a.max, l.line))
		}
		a.mu.Lock()
		a.unsaved = l.err != nil // before whoever waits goes on, and may ask
		close(l.done)
		if failed {
			q.lost += l.lost
		}
		q.lines[0] = nil
		q.lines = q.lines[1:]
		q.bytes -= len(l.line)
	}
}

// wait waits until l was written, for as long as the storage has patience left: with one that hangs
// already for so long, not at all.
func (a *Audit) wait(l *waiting) error {
	select {
	case <-l.done:
		return l.err
	default:
	}
	a.mu.Lock()
	left := time.Until(a.queue.since.Add(patience))
	a.mu.Unlock()
	return a.waitFor(l, max(left, 0))
}

func (a *Audit) waitFor(l *waiting, most time.Duration) error {
	t := time.NewTimer(min(most, patience))
	defer t.Stop()
	select {
	case <-l.done:
		return l.err
	case <-t.C:
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	select {
	case <-l.done:
		return l.err
	default:
	}
	a.unsaved = true
	return ErrLate
}

// last is the last line that waits, or nil.
func (a *Audit) last() *waiting {
	a.mu.Lock()
	defer a.mu.Unlock()
	if n := len(a.queue.lines); n > 0 {
		return a.queue.lines[n-1]
	}
	return nil
}
