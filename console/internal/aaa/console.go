// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"fmt"
	"sync"
	"time"

	"con-ng/console/internal/auth"
)

// The serial console's login asks nobody here (pam_unix decides it): pam_con_console.so only
// tells what happened, as a question without a user, "\0EVENT\0NAME\0", answered "OK\n".
const (
	consoleAccepted = "console-accepted"
	consoleRefused  = "console-refused"
	consoleLogout   = "console-logout"

	// ldapGone is con-ldap gone: those in doubt are really gone. The answer has their names.
	ldapGone = "ldap-gone"

	// consoleFrom stands where a network login has its address.
	consoleFrom = "serial console"

	// At most so many refused logins at the console get a line each in consoleHour, from the
	// first; the rest are counted, so that noise on the line, or somebody at it, cannot push
	// the record's older lines out.
	consoleRefusedMax = 5
	consoleHour       = time.Hour
)

// consoleState is what the service keeps about the console between two notes.
type consoleState struct {
	mu            sync.Mutex
	refused, more int
	timer         *time.Timer
	turnedAway    string // the user whose login the shell turns away: no logout for it
}

// console records one note of the serial console's login.
func (p *PAMServer) console(event, name string) {
	u, exists := p.Checker.Users.Lookup(name)
	who := name
	if !exists {
		who = "?" // never what was typed
	}
	p.cons.mu.Lock()
	defer p.cons.mu.Unlock()
	switch event {
	case consoleAccepted:
		// The login takes an ordinary user's password; the shell it starts does not.
		if exists && u.Role != auth.RoleAdmin {
			p.cons.turnedAway = name
			p.consoleNo(who, "the account is for the device ports only")
			return
		}
		p.cons.turnedAway = ""
		p.record(who, consoleFrom, "password at the serial console accepted ("+passwordOf(u)+")", true)
	case consoleRefused:
		how := passwordOf(u)
		if !exists {
			how = "no such user"
		}
		p.consoleNo(who, how)
	case consoleLogout:
		if name != "" && name == p.cons.turnedAway {
			p.cons.turnedAway = ""
			return
		}
		p.note(who, "logout at the serial console")
	}
}

// consoleNo records a refused login, or counts it. p.cons.mu is held.
func (p *PAMServer) consoleNo(who, how string) {
	if p.cons.timer == nil {
		window := p.consoleWindow
		if window == 0 {
			window = consoleHour
		}
		p.cons.timer = time.AfterFunc(window, p.Flush)
	}
	if p.cons.refused >= consoleRefusedMax {
		p.cons.more++
		return
	}
	p.cons.refused++
	p.record(who, consoleFrom, "password at the serial console refused ("+how+")", false)
}

// Flush records how many refused console logins got no line of their own, and starts the
// count anew: when the hour is over, and at the service's stop.
func (p *PAMServer) Flush() {
	p.cons.mu.Lock()
	defer p.cons.mu.Unlock()
	if p.cons.more > 0 {
		p.note("-", fmt.Sprintf("%d more refused logins at the serial console in the last hour, not listed", p.cons.more))
	}
	if p.cons.timer != nil {
		p.cons.timer.Stop()
		p.cons.timer = nil
	}
	p.cons.refused, p.cons.more = 0, 0
}

func (p *PAMServer) record(who, from, what string, ok bool) {
	if p.Record != nil {
		p.Record(who, from, what, ok)
	}
}

func (p *PAMServer) note(who, what string) {
	if p.Note != nil {
		p.Note(who, what)
	}
}
