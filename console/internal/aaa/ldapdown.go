// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// Which servers are not waited for, and the search account that was refused (design, sections 5
// and 3). All times are on the running clock.

// serverDown is a server that was silent. It is asked again in the background only.
type serverDown struct {
	tries int
	next  time.Duration
	since time.Duration
	said  bool // in the record
}

// serverBack is a server that was silent a short time ago (since end). If it is again, the times of
// the tries go on where they were, and the record has no second line until that has lasted.
type serverBack struct {
	tries int
	end   time.Duration
}

var downAfter = []time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second, time.Minute}

// refusal: the search account was refused. Its password is then sent by the tries alone, or units
// with an old one would keep the account locked for those with the new one.
type refusal struct {
	word  string // the server's, or wordNoPassword
	text  string
	tries int
	next  time.Duration
}

const wordNoPassword = "missing" // there is none to send: no tries

// wait is the time to the next try, spread by chance (0 to 1) so that units do not go together.
func (r *refusal) wait(chance float64) time.Duration {
	d := 6 * time.Hour
	switch {
	case r.word == "refused-locked": // ends by itself
		d = 15 * time.Minute
	case r.word == "refused-wrong":
	case r.tries == 0:
		d = 15 * time.Minute
	case r.tries == 1:
		d = time.Hour
	}
	return time.Duration(float64(d) * (0.75 + chance/2))
}

// up are the servers without a mark, in the setting's order.
func (l *LDAP) up() (s []string) {
	for _, name := range l.cfg.Servers {
		if l.downs[name] == nil {
			s = append(s, name)
		}
	}
	return s
}

// away: no server is to be asked by a login or a round.
func (l *LDAP) away() bool { return l.refused != nil || len(l.up()) == 0 }

// heard takes what became of the servers of a question. background: it was the background's own, the
// only one that moves the times of the next tries on.
func (l *LDAP) heard(rows []ldapServer, tlsAlone, background bool) {
	now, was, news := l.Run(), l.away(), ""
	for _, row := range rows {
		if !slices.Contains(l.cfg.Servers, row.Server) {
			continue
		}
		d := l.downs[row.Server]
		if row.Word == "silent" || row.Word == "error" {
			if d == nil {
				d = &serverDown{since: now, said: true}
				if b, ok := l.backs[row.Server]; ok && now-b.end < roundEvery {
					d.tries, d.said = min(b.tries+1, len(downAfter)-1), false
				}
				d.next = now + downAfter[d.tries]
				l.downs[row.Server] = d
				if d.said {
					news += "LDAP: " + row.Server + " does not answer: " + row.Text
				}
			} else if background {
				d.tries = min(d.tries+1, len(downAfter)-1)
				d.next = now + downAfter[d.tries]
				if !d.said && now-d.since >= goneEvery {
					d.said = true
					news += "LDAP: " + row.Server + " does not answer: " + row.Text
				}
			}
			continue
		}
		if d != nil {
			delete(l.downs, row.Server)
			l.backs[row.Server] = serverBack{d.tries, now}
			if d.said {
				l.Note("LDAP: " + row.Server + " answers again")
			}
		}
		switch {
		case tlsAlone:
		case row.Word == "ok":
			if l.refused != nil {
				l.refused = nil
				l.Note("LDAP: the search account is accepted again")
			}
		case l.refused == nil:
			l.refused = &refusal{word: row.Word, text: row.Text}
			l.refused.next = now + l.refused.wait(l.Chance())
			l.tlsNext = now + l.spread()
			news += "LDAP: " + row.Server + " refuses the search account: " + row.Text
		case background:
			l.refused.word, l.refused.text = row.Word, row.Text
			l.refused.tries++
			l.refused.next = now + l.refused.wait(l.Chance())
		}
	}
	if news != "" {
		if l.away() {
			news += l.goOn()
		}
		l.Note(news)
	}
	if was && !l.away() {
		l.roundNext = max(now+time.Duration(l.Chance()*float64(time.Minute)), l.notBefore)
	}
}

// goOn is what the record says of the keys once no server is left to ask.
func (l *LDAP) goOn() string {
	n, last := l.Kept.Newest(l.cfg.LDAP.KeepHours, true)
	if n == 0 {
		return ""
	}
	at := ""
	if last >= clockSet {
		at = " at " + time.Unix(last, 0).UTC().Format("2006-01-02 15:04") + " UTC"
	}
	return fmt.Sprintf("; the SSH keys received%s go on working (people: %d)", at, n)
}

// downText is the alert about silent servers.
func (l *LDAP) downText() string {
	var s []string
	for _, name := range l.cfg.Servers {
		if l.downs[name] != nil {
			s = append(s, name)
		}
	}
	if len(s) == 0 {
		return ""
	}
	text := "LDAP: no answer from " + strings.Join(s, ", ")
	if len(s) == len(l.cfg.Servers) {
		text += ": the unit's own passwords count, and the SSH keys received go on working for the time set"
	}
	if l.Now().Unix() < clockSet {
		text += " (the unit's clock is not set, so no certificate can be checked)"
	}
	return text
}

func (l *LDAP) refusedText() string {
	if l.refused == nil {
		return ""
	}
	if l.refused.word == wordNoPassword {
		return "LDAP: the search account's password is missing: enter it again; until then the unit's own passwords count"
	}
	return "LDAP: the search account is refused (" + l.refused.text + "): the unit's own passwords count; it is tried again seldom, or at once with Test"
}
