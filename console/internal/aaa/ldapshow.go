// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// What the settings page shows of LDAP: a test's steps, and how the background stands.

// LDAPShownStep is one line of a test: "+", "-", or "" for what was not looked at.
type LDAPShownStep struct {
	Mark string `json:"mark"`
	Text string `json:"text"`
}

// LDAPTest is what a test found.
type LDAPTest struct {
	Reached, OK bool
	Server      string
	Text        string
	Steps       []LDAPShownStep
	Shake       time.Duration
}

var errLDAPTesting = errors.New("another test is under way: try again in a moment")

// Test asks about one login with a setting that need not be in force. known: the unit has this
// user; nobody else's password is tried. Nothing is learned from it.
func (l *LDAP) Test(ctx context.Context, c Config, ca []byte, user, password string, known bool) (t LDAPTest, err error) {
	if !l.testing.TryLock() {
		return t, errLDAPTesting
	}
	defer l.testing.Unlock()
	question, err := c.ldapLogin(user, password, known, true, ca)
	if err != nil {
		return t, err
	}
	b, err := l.Ask(ctx, false, question)
	if err != nil {
		return t, err
	}
	a, err := readLDAPAnswer(b, false, []string{user})
	if err != nil {
		return t, err
	}
	for _, s := range a.Servers {
		mark, text := "-", s.Text
		switch s.Word {
		case "ok":
			mark, text = "+", "the certificate is right, the search account was accepted"
		case "silent":
			text = "no answer: " + text
		}
		t.Steps = append(t.Steps, LDAPShownStep{mark, clean(s.Server + ": " + text)})
	}
	for _, s := range a.Steps {
		t.Steps = append(t.Steps, LDAPShownStep{s.Mark, s.Text})
	}
	if len(a.People) == 1 {
		if a.DN != "" {
			t.Steps = append(t.Steps, LDAPShownStep{"", "the entry: " + a.DN})
		}
		if c.LDAP.Keys {
			for _, k := range a.People[0].Keys {
				t.Steps = append(t.Steps, LDAPShownStep{"+", "SSH key that works: " + keyText(k)})
			}
			for _, k := range a.People[0].Refused {
				t.Steps = append(t.Steps, LDAPShownStep{"-", "SSH key refused: " + k})
			}
			if a.Kind == 'Y' && len(a.People[0].Keys)+len(a.People[0].Refused) == 0 { // (whoever is shut out or unknown is not asked about keys)
				t.Steps = append(t.Steps, LDAPShownStep{"", "no SSH key seen in the field " + c.LDAP.KeyField})
			}
		}
	}
	t.Reached, t.OK = a.Kind == 'Y' || a.Kind == 'N', a.Kind == 'Y'
	t.Server, t.Text, t.Shake = clean(a.Server), a.Text, a.Shake
	return t, nil
}

// keyText is a key as people compare it: its type and its fingerprint.
func keyText(line string) string {
	kind, b64, _ := strings.Cut(line, " ")
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return kind
	}
	sum := sha256.Sum256(blob)
	return kind + " SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// LoginMark names what decides whether people get in with this setting: a test of it holds for a
// setting with the same mark. (Where the keys are, how long they are kept and how long a server is
// waited for shut nobody's password out.)
func (c Config) LoginMark(ca []byte) string {
	own := *c.LDAP
	own.Keys, own.KeepHours = false, 0
	c.LDAP, c.TimeoutS = &own, 0
	return c.ldapMark(ca)
}

// LDAPState is how the background stands.
type LDAPState struct {
	On      bool              `json:"on"`
	Servers []LDAPServerState `json:"servers"`
	Refused string            `json:"refused"` // why the search account does not work; "": it does
	// The last whole round and the next: seconds ago and from now, -1: none.
	RoundAgo int               `json:"round_ago_s"`
	RoundIn  int               `json:"round_in_s"`
	Fetching bool              `json:"fetching"`
	InDoubt  []string          `json:"in_doubt"`
	LeftOut  []string          `json:"left_out"`
	People   []LDAPPersonState `json:"people"`
}

// LDAPServerState is one server; Down: it was silent, and no login waits for it.
type LDAPServerState struct {
	Server string `json:"server"`
	Down   bool   `json:"down"`
	DownS  int    `json:"down_s"` // since when, in seconds
}

// LDAPPersonState is what the directory gave one of the unit's users.
type LDAPPersonState struct {
	Name    string   `json:"name"`
	Keys    []string `json:"keys"` // in force, as fingerprints
	Refused int      `json:"refused"`
	Why     string   `json:"why"` // what the last answer said against him; "": nothing
	Out     bool     `json:"out"` // last seen shut out: without a server his own password is refused
	Doubt   bool     `json:"doubt"`
}

// State is for the page.
func (l *LDAP) State() LDAPState {
	l.init()
	all, _ := l.People()
	left := l.LeftOut()
	l.mu.Lock()
	defer l.mu.Unlock()
	s := LDAPState{On: l.mark != "" && !l.broken, RoundAgo: -1, RoundIn: -1,
		Servers: []LDAPServerState{}, InDoubt: []string{}, LeftOut: []string{}, People: []LDAPPersonState{}}
	if !s.On {
		return s
	}
	now := l.Run()
	for _, name := range l.cfg.Servers {
		v := LDAPServerState{Server: name}
		if d := l.downs[name]; d != nil {
			v.Down, v.DownS = true, int((now-d.since)/time.Second)
		}
		s.Servers = append(s.Servers, v)
	}
	if l.refused != nil {
		s.Refused = l.refusedText()
	}
	if l.began {
		s.RoundAgo = int((now - l.roundAt) / time.Second)
	}
	if !l.away() {
		s.RoundIn = int(max(l.roundNext-now, 0) / time.Second)
	}
	s.Fetching = l.fetch != nil
	s.InDoubt = append(s.InDoubt, l.Kept.InDoubt()...)
	s.LeftOut = append(s.LeftOut, left...)
	keys := map[string][]string{}
	for _, p := range l.Kept.InForce(l.cfg.LDAP.KeepHours, l.away()) {
		keys[p.ID] = p.Keys
	}
	for _, q := range all {
		p := LDAPPersonState{Name: q.Name, Keys: []string{}, Refused: l.nope[q.ID], Out: l.Kept.ShutOut(q.ID) != "",
			Doubt: slices.Contains(s.InDoubt, q.Name)}
		for _, k := range keys[q.ID] {
			p.Keys = append(p.Keys, keyText(k))
		}
		if w := l.words[q.ID]; w != wordOK && w != wordPassword && w != wordUntested {
			p.Why = outWords[w]
		}
		if p.Out && p.Why == "" {
			p.Why = outWords[l.Kept.ShutOut(q.ID)]
		}
		s.People = append(s.People, p)
	}
	return s
}

// Forget takes away what is known of one of the unit's users: his keys, and that he was last seen
// shut out. The next answer about him begins anew.
func (l *LDAP) Forget(name string) error {
	l.init()
	all, _ := l.People()
	i := slices.IndexFunc(all, func(p LDAPPerson) bool { return p.Name == name })
	if i < 0 {
		return fmt.Errorf("no user %q whom the directory is asked about", clean(name))
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.Kept.Forget(all[i].ID)
	l.unlearn(all[i].ID) // he is asked for as a new user is
	l.show()
	l.Wake()
	return nil
}
