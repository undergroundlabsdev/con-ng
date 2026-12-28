// SPDX-License-Identifier: GPL-2.0-only

package uplink

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"time"

	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/pushed"
	"con-ng/console/internal/refusal"
)

// The users that mothership gives the unit (docs/superpowers/specs/2026-12-25-pushed-users-design.md,
// 9): this program tells mothership what the console service says of its key and its list, and hands
// on the lists that come. It can read none of them, and decides nothing.

const (
	// maxUsersLine is the longest line with a list, for the longest list any unit takes.
	maxUsersLine = (pushed.MostList+pushed.Overhead+2)/3*4 + 64
	// usersTimeout is how long the service has for a list: one may wait for the one before it.
	usersTimeout = 2 * time.Minute
)

// tellUsers sends what the service says of the users: once, then each time l.users wakes it, if it
// has changed since or a list was answered meanwhile (mothership then waits to hear what the unit has).
func (u *uplink) tellUsers(ctx context.Context, l *linkRun, send func(link.Msg)) {
	last := ""
	for {
		answered := l.usersAnswered.Swap(false)
		c, _, r, err := u.ask(ctx, socketRequest{Op: "users-state"}, offersTimeout)
		if err == nil {
			c.Close()
		}
		if err == nil && r.OK && r.UsersKey != nil && r.UsersKey.Op == link.OpUsersKey && (answered || r.UsersMark != last) {
			send(*r.UsersKey)
			last = r.UsersMark
		}
		if err != nil { // the service is being started again, most likely
			if answered {
				l.usersAnswered.Store(true)
			}
			select {
			case <-ctx.Done():
				return
			case <-u.cfg.after("users", policyRetry):
				continue
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-l.users:
		}
	}
}

func (l *linkRun) wakeUsers() {
	select {
	case l.users <- struct{}{}:
	default: // already woken
	}
}

// takeUsersMark takes the service's mark of what it says of the users, and says whether it changed.
func (u *uplink) takeUsersMark() bool {
	was := u.usersMark
	u.usersMark = u.toldUsers
	return was != u.usersMark
}

// tellUsersAll wakes each link to ask the service what it now says of the users.
func (u *uplink) tellUsersAll() {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, l := range u.links {
		l.wakeUsers()
	}
}

// usersStream takes a list, one at a time over all links (usersRead, taken by acceptStreams), and
// answers what the service says to it. Like a database it is judged by progress.
func (u *uplink) usersStream(ctx context.Context, c net.Conn, l *linkRun) {
	defer c.Close()
	defer func() { <-u.usersRead }()
	if link.Answer(c, "") != nil {
		return
	}
	stall := u.cfg.dbStall
	if stall <= 0 {
		stall = dbStallDefault
	}
	line, err := readUsersLine(bufio.NewReader(progressReader{c, stall}))
	c.SetReadDeadline(time.Time{})
	why := ""
	switch {
	case err != nil:
		why = err.Error()
	default:
		sc, _, r, err := u.askWith(ctx, socketRequest{Op: "users"}, line, usersTimeout)
		switch {
		case err != nil:
			u.logf("a list of users cannot be given to the console service: %v", err)
			why = "not checked" // mothership sends it again
		case !r.OK:
			why = refusal.Clip(r.Error)
			if why == "" {
				why = "not checked"
			}
		}
		if sc != nil {
			sc.Close()
		}
	}
	u.mu.Lock()
	name := l.entry.Name
	u.mu.Unlock()
	if why != "" {
		u.logf("a list of users from %s refused: %s", name, why)
	} else {
		u.logf("a list of users from %s taken", name)
	}
	link.Answer(c, why)
	l.usersAnswered.Store(true)
	l.wakeUsers()
}

// readUsersLine reads the one line of a list, which it does not look into. One that is too long is
// read no further.
func readUsersLine(br *bufio.Reader) ([]byte, error) {
	var b bytes.Buffer
	for {
		part, err := br.ReadSlice('\n')
		if b.Len()+len(part) > maxUsersLine {
			return nil, pushed.ErrLength
		}
		b.Write(part)
		switch {
		case err == nil:
			return b.Bytes(), nil
		case err != bufio.ErrBufferFull:
			return nil, fmt.Errorf("unreadable list of users")
		}
	}
}
