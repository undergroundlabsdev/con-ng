// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What the service and its helper program say to each other about LDAP: console-c/aaa/ldap.h has
// the form. The program (con-aaa-tls ldap-login, ldap-round) does the talking on both makes; the
// service decides what follows from the answer.

// Words for a person, beside those of ldapstate.go.
const (
	wordOK       = "ok"
	wordNotFound = "notfound"
	wordSeveral  = "several"
	wordField    = "field"    // the field beside {user} was not in the entry found
	wordEntry    = "entry"    // too large, or cannot be read
	wordGroup    = "group"    // not in it
	wordPassword = "password" // refused
	wordUntested = "untested" // a test without a password
	wordLate     = "late"     // the server fell silent after his entry had begun
	wordUnknown  = "unknown"  // the unit has no such user: his password was not tried
)

var (
	roundWords  = []string{wordOK, wordNotFound, wordSeveral, wordField, wordEntry, wordGroup, stateDisabled, stateExpired, stateLocked, stateLockedNow, stateUnseen, stateUnreadable}
	loginWords  = append(slices.Clone(roundWords), wordPassword, wordUntested, wordLate, wordUnknown)
	serverWords = []string{"ok", "silent", "error", "refused", "refused-wrong", "refused-locked"}
)

const (
	ldapNamesMax = 1000
	ldapRoundMax = 5 * time.Minute
	ldapUserMax  = 64
	ldapTypedMax = 256 // bytes of a password
)

// ldapServer is what became of one server that was asked.
type ldapServer struct{ Server, Word, Text string }

// ldapPerson is what the directory says of one person.
type ldapPerson struct {
	told          bool // Kept.Login had it already
	Name, Word    string
	Keys, Refused []string
}

type ldapStep struct{ Mark, Text string } // "+", "-", or "" for one not done

// ldapAnswer is the program's answer to a login or a round.
type ldapAnswer struct {
	Kind    byte // Y N U E B of a login, D P U E B of a round
	Server  string
	Text    string
	Shake   time.Duration
	Servers []ldapServer
	People  []ldapPerson // of a login: the one, if Kind is Y or N
	DN      string       // of a login
	Steps   []ldapStep   // of a test
}

type fields struct {
	bytes.Buffer
	bad bool
}

func (f *fields) put(s ...string) {
	for _, v := range s {
		if len(v) > 0xffff { // what is behind it would be read as the next fields
			f.bad = true
			return
		}
		f.Write(binary.BigEndian.AppendUint16(nil, uint16(len(v))))
		f.WriteString(v)
	}
}

func flag(b bool) string {
	if b {
		return "1"
	}
	return ""
}

// ldapSetting is the beginning of both questions.
func (c Config) ldapSetting(whole time.Duration) *fields {
	f, l := &fields{}, c.LDAP
	key := ""
	if l.Keys {
		key = l.KeyField
	}
	f.put(l.Kind, l.Encryption, c.ServerName, l.Account, l.Password, l.Base, l.Filter, l.Group, key,
		strconv.Itoa(int(c.timeout()/time.Second)), strconv.Itoa(int(whole/time.Millisecond)), strconv.Itoa(len(c.Servers)))
	f.put(c.Servers...)
	return f
}

func (f *fields) end(ca []byte) ([]byte, error) {
	f.Write(binary.BigEndian.AppendUint32(nil, uint32(len(ca))))
	f.Write(ca)
	if f.bad {
		return nil, errLDAPQuestion
	}
	return f.Bytes(), nil
}

// errLDAPQuestion: nothing is asked, which is a refusal, never "no server answered".
var errLDAPQuestion = errors.New("the question to the directory cannot be put: a field is too long, empty or damaged")

// errLDAPOtherCA: whoever asks, the search password goes out with the CA it was entered for alone.
var errLDAPOtherCA = errors.New("the search account's password was entered for another CA of the servers")

func ldapField(s string, most int) bool {
	return s != "" && len(s) <= most && strings.IndexByte(s, 0) < 0
}

// ldapLogin asks about one person. The password may be empty in a test alone: it is not tried
// then. known: the unit has this user; else nobody's password is
// tried, so that strangers' guesses do not lock the accounts of people who have nothing to do
// with the unit.
func (c Config) ldapLogin(user, password string, known, test bool, ca []byte) ([]byte, error) {
	if !ldapField(user, ldapUserMax) || !ldapField(password, ldapTypedMax) && !(test && password == "") {
		return nil, errLDAPQuestion
	}
	if c.besides(ca).otherCA {
		return nil, errLDAPOtherCA
	}
	f := c.ldapSetting(loginServers)
	f.put(user, password, flag(known), flag(test))
	return f.end(ca)
}

// loginServers is the time a login's servers have together (console-c's AAA_LOGIN_MS).
const loginServers = 15 * time.Second

// ldapRound asks about many; seen: he is asked for alone before it is believed that he is gone.
// With nobody it is the background's look whether the directory works; with TLS alone when the
// search account is not to be tried (it was refused).
func (c Config) ldapRound(names []string, seen func(string) bool, tlsAlone bool, ca []byte) ([]byte, error) {
	if tlsAlone {
		l := *c.LDAP
		l.Account, l.Password, c.LDAP, names = "", "", &l, nil
	}
	if len(names) > ldapNamesMax {
		return nil, errLDAPQuestion
	}
	if c.besides(ca).otherCA {
		return nil, errLDAPOtherCA
	}
	f := c.ldapSetting(ldapRoundMax)
	f.put(strconv.Itoa(len(names)))
	for _, n := range names {
		if !ldapField(n, ldapUserMax) {
			return nil, errLDAPQuestion
		}
		f.put(flag(seen(n)), n)
	}
	return f.end(ca)
}

var errLDAPAnswer = errors.New("the program's answer makes no sense")

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) str(most int) string {
	if r.bad || len(r.b) < 2 {
		r.bad = true
		return ""
	}
	n := int(binary.BigEndian.Uint16(r.b))
	if n > most || n > len(r.b)-2 {
		r.bad = true
		return ""
	}
	s := string(r.b[2 : 2+n])
	r.b = r.b[2+n:]
	return s
}

func (r *reader) num(most int) int {
	s := r.str(12)
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > most || strconv.Itoa(n) != s {
		r.bad = true
		return 0
	}
	return n
}

func (r *reader) word(of []string) string {
	s := r.str(16)
	if !slices.Contains(of, s) {
		r.bad = true
	}
	return s
}

// keys reads a person's keys and refused values; each key is looked at once more.
func (r *reader) keys(p *ldapPerson) {
	for range r.num(dirKeysMax) {
		k := r.str(200)
		if again, why := directoryKey([]byte(k)); why != "" || again != k {
			r.bad = true
			return
		}
		p.Keys = append(p.Keys, k)
	}
	for range r.num(dirValuesMax) {
		p.Refused = append(p.Refused, clean(r.str(400)))
	}
}

// readLDAPAnswer takes the program's answer apart; names are the round's (nil: a login of user).
// Whatever does not fit is an error: the login is then refused, and never "no server answered".
func readLDAPAnswer(b []byte, round bool, names []string) (ldapAnswer, error) {
	kinds := "YNUEB"
	if round {
		kinds = "DPUEB"
	}
	if len(b) == 0 || bytes.IndexByte([]byte(kinds), b[0]) < 0 {
		return ldapAnswer{}, errLDAPAnswer
	}
	a := ldapAnswer{Kind: b[0]}
	r := &reader{b: b[1:]}
	a.Server, a.Text = r.str(300), clean(r.str(1024))
	a.Shake = time.Duration(r.num(60000)) * time.Millisecond
	for range r.num(MaxServers) {
		a.Servers = append(a.Servers, ldapServer{r.str(300), r.word(serverWords), clean(r.str(400))})
	}
	if round {
		had := map[int]bool{}
		for range r.num(len(names)) {
			i := r.num(len(names) - 1)
			if r.bad || had[i] {
				return ldapAnswer{}, errLDAPAnswer
			}
			had[i] = true
			p := ldapPerson{Name: names[i], Word: r.word(roundWords)}
			r.keys(&p)
			a.People = append(a.People, p)
		}
		if a.Kind == 'D' && len(a.People) != len(names) {
			r.bad = true
		}
	} else if a.Kind == 'Y' || a.Kind == 'N' {
		p := ldapPerson{Name: names[0], Word: r.word(loginWords)}
		a.DN = clean(r.str(1024))
		r.keys(&p)
		for range r.num(16) {
			a.Steps = append(a.Steps, ldapStep{r.str(1), clean(r.str(400))})
		}
		a.People = []ldapPerson{p}
		if (a.Kind == 'Y') != (p.Word == wordOK) {
			r.bad = true
		}
	}
	if r.bad || len(r.b) != 0 {
		return ldapAnswer{}, fmt.Errorf("%w", errLDAPAnswer)
	}
	return a, nil
}
