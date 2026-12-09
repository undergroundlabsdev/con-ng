// SPDX-License-Identifier: GPL-2.0-only

// Package audit is the unit's record of who did what: logins, sessions on the ports,
// changes to ports, users and the network. One line an event, in the service's state:
// "2026-12-03 09:15:00 USER FROM WHAT" (UTC). Past its size the file becomes FILE.1 (the
// one before is dropped), so the record never takes more than twice its size.
package audit

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// Audit writes the record.
type Audit struct {
	path string
	max  int64
	now  func() time.Time
	mu   sync.Mutex

	// Tap, if set, is called for each line Record writes (after cleaning; "-" is passed as
	// ""): the event ring's copy of the activity. It must not wait.
	Tap func(who, from, what string)
}

// New writes the record to path, keeping each file under max bytes.
func New(path string, max int64) *Audit { return &Audit{path: path, max: max, now: time.Now} }

// clean keeps a field to one line of printable text.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// dash gives "-" (nobody, nowhere) as "".
func dash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

// Record adds an event: who (a user, or "-"), from where (an address, or ""), and what.
// A record that cannot be written is not an error for the caller: the event happened.
func (a *Audit) Record(who, from, what string) { a.record(who, from, what, true) }

// RecordOnly writes a line without the tap: for events that reach the ring in their own
// kind (alerts, acknowledgements).
func (a *Audit) RecordOnly(who, from, what string) { a.record(who, from, what, false) }

func (a *Audit) record(who, from, what string, tap bool) {
	if a == nil {
		return
	}
	if who = clean(who); who == "" {
		who = "-"
	}
	if from = clean(from); from == "" {
		from = "-"
	}
	what = clean(what)
	if tap && a.Tap != nil {
		defer func() { a.Tap(dash(who), dash(from), what) }()
	}
	line := fmt.Sprintf("%s %s %s %s\n", a.now().UTC().Format("2006-01-02 15:04:05"), who, from, what)
	a.mu.Lock()
	defer a.mu.Unlock()
	if fi, err := os.Stat(a.path); err == nil && fi.Size()+int64(len(line)) > a.max {
		os.Rename(a.path, a.path+".1")
	}
	f, err := os.OpenFile(a.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	f.WriteString(line)
	f.Close()
}

// Tail gives the last n lines of the record (both files), or with q the last n lines that
// hold q (case ignored).
func Tail(path string, n int, q string) (string, error) {
	q = strings.ToLower(q)
	var lines []string
	for _, p := range []string{path + ".1", path} {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if q == "" || strings.Contains(strings.ToLower(sc.Text()), q) {
				lines = append(lines, sc.Text())
			}
		}
		f.Close()
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	if len(lines) == 0 {
		return "", nil
	}
	return strings.Join(lines, "\n") + "\n", nil
}
