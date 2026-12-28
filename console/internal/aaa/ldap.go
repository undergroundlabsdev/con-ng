// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/safefile"
	"con-ng/console/internal/sysacct"
)

// ldapCA reads the CA of the directory's servers.
func ldapCA(dir string) ([]byte, error) {
	path := filepath.Join(dir, CAFile)
	b, err := safefile.Read(path)
	if err != nil && !absent(path) {
		return nil, &unreadError{err}
	}
	if err != nil {
		return nil, errors.New("LDAP needs the CA of the servers' certificates (none set)")
	}
	if !x509.NewCertPool().AppendCertsFromPEM(b) {
		return nil, errors.New("the CA: no certificate in it")
	}
	return b, nil
}

// whole is c, just read, with the search account's password: where it does not open any more, the one
// read earlier since the start for the same account and servers. An error: nobody knows whether it is
// lost (the chip with the unit's key cannot be read). ch.setting is held.
func (ch *Checker) whole(c Config) (Config, error) {
	if c.Mode != "ldap" || c.Lost() == nil || c.otherCA {
		return c, nil
	}
	if l := ch.last; l != nil && l.LDAP != nil && l.LDAP.Password != "" && slices.Equal(c.ldapBind(), l.ldapBind()) {
		c.KeepSecret(*l)
		return c, nil
	}
	if masterkey.Unsure() {
		return c, &unreadError{c.Lost()}
	}
	return c, nil
}

// LDAPSetting is the setting for the LDAP type's background. As at a login, the last one read holds
// while the file cannot be used; a search password that cannot be read is none to ask with.
func (ch *Checker) LDAPSetting() (Config, []byte, error) {
	ch.setting.Lock()
	defer ch.setting.Unlock()
	c, err := LoadKept(ch.Path)
	var unsure error
	if err == nil && c.Mode == "ldap" {
		c.ca, err = ldapCA(filepath.Dir(ch.Path))
		if err == nil {
			// (against the very CA the question will have: the file may have changed since LoadKept)
			if c, unsure = ch.whole(c.besides(c.ca)); unsure == nil && c.unread == nil {
				ch.took(c)
			}
		}
	}
	if (err != nil || unsure != nil || c.unread != nil) && ch.last != nil {
		c, err = *ch.last, nil
	}
	return c, c.ca, err
}

// personOf is u for LDAP: one that mothership gave by his permanent id, since his uid can come to
// belong to another person.
func personOf(u auth.User) LDAPPerson {
	id := LocalID(u.UID)
	if u.PushedID != "" {
		id = PushedID(u.PushedID)
	}
	return LDAPPerson{Name: u.Name, ID: id, Admin: u.Role == auth.RoleAdmin}
}

// LDAPPeople are the users the directory is asked about: the unit's own but the one it has no say
// about, and those of mothership's list whose name none of them has. open: that list was read, or
// there is to be none.
func (ch *Checker) LDAPPeople() ([]LDAPPerson, bool) {
	c, _, _ := ch.LDAPSetting()
	out := []LDAPPerson{}
	for _, u := range ch.Users.Users() {
		if !c.own(ch.Users, u.Name) {
			out = append(out, personOf(u))
		}
	}
	open := ch.Users.PushedState() != auth.PushedNotOpen // (before the names: a list that comes between is no loss)
	for name := range ch.Users.PushedNames() {
		if u, ok := ch.Users.Lookup(name); ok && u.PushedID != "" {
			out = append(out, personOf(u))
		}
	}
	return out, open
}

// ldapWhy is why the directory refused somebody, for the activity record.
func ldapWhy(v LDAPVerdict) string {
	switch v.Word {
	case wordPassword:
		return "the password was refused"
	case wordLate:
		return "it fell silent while it was asked: try again"
	case wordOK, "":
		return clean(v.Text)
	}
	if s := outWords[v.Word]; s != "" {
		return s
	}
	return clean(v.Text)
}

// ldapLogin is Login with LDAP. u is the unit's user of that name, if it has one. busy: the directory
// could not be asked, which tells nothing about the password.
func (ch *Checker) ldapLogin(ctx context.Context, u auth.User, exists bool, user, password string, busy *bool) (auth.User, bool, string) {
	notAsked := func(v LDAPVerdict, user string) {
		*busy = true
		ch.note(fmt.Sprintf("the LDAP servers could not be asked (%s): the login of %s refused", clean(v.Text), user))
	}
	ctx = context.WithoutCancel(ctx) // as Check: hanging up changes nothing
	if !exists {
		// Searched for, so that the answer takes as long; his password is sent nowhere.
		v := LDAPVerdict{Kind: LDAPSilent}
		if user != sysacct.RecoveryName {
			v = ch.LDAP.Login(ctx, user, nil, password)
		}
		switch v.Kind {
		case LDAPSilent:
			ch.Users.Check(user, password)
		case LDAPBusy: // (in the log without the name: that takes as long as a known one's)
			notAsked(v, "an unknown user")
		}
		return auth.User{}, false, "no such user"
	}
	who := personOf(u)
	v := ch.LDAP.Login(ctx, user, &who, password)
	server := "LDAP"
	if v.Server != "" {
		server = "LDAP server " + clean(v.Server)
	}
	switch v.Kind {
	case LDAPYes:
		u.Outside = true
		return u, true, server
	case LDAPNo:
		how := server
		if why := ldapWhy(v); why != "" {
			how += " (" + why + ")"
		}
		return u, false, how
	case LDAPSilent:
		if v.Out != "" {
			why := outWords[v.Out]
			return u, false, "refused: no LDAP server answered, and the last answer was: " + why
		}
		u, ok := ch.own(user, password)
		return u, ok, passwordOf(u) + " (no LDAP server answered)"
	}
	notAsked(v, user)
	return u, false, "refused: the LDAP servers could not be asked"
}

// The names of the alerts about the setting itself (Look).
const (
	alertSetting = "setting"
	alertOwn     = "own"
)

// Look says, in alerts, that the setting is damaged and that the choice of the one administrator
// does not hold; "" ends one. Called now and then: it is not to wait for a login.
func (ch *Checker) Look(alert func(name, text string)) {
	c, _, err := ch.LDAPSetting()
	_, fresh := Load(ch.Path)
	damaged, void := "", ""
	if err == nil {
		err = fresh
	}
	if err != nil {
		damaged = "the outside password check's setting cannot be used: " + clean(err.Error())
	} else if why := c.OwnVoid(ch.Users); why != "" {
		void = fmt.Sprintf("%s does not log in by the unit's own password always any more: %s. Choose an administrator again (Login servers)", clean(c.Own.Name), why)
	}
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if ch.said == nil {
		ch.said = map[string]string{}
	}
	for name, text := range map[string]string{alertSetting: damaged, alertOwn: void} {
		if ch.said[name] != text {
			ch.said[name] = text
			alert(name, text)
		}
	}
}

// WithLDAPKeys are users with the keys from the directory that are in force (LDAPKeysFile at path),
// after their own and each once, if the setting in dir looks for keys. A setting that cannot be used
// takes nobody's: the service empties the file whenever keys are to go, and holds the last setting it
// read. With an error the users are given all the same.
func WithLDAPKeys(users []auth.User, store *auth.Store, dir, path string) ([]auth.User, error) {
	if !LDAPOn {
		return users, nil
	}
	c, err := LoadKept(filepath.Join(dir, File))
	if err == nil && (c.Mode != "ldap" || !c.LDAP.Keys) {
		return users, nil
	}
	if err != nil {
		err = fmt.Errorf("they stay as they are, for the setting cannot be used: %w", err)
	}
	keys, e := ReadLDAPKeys(path)
	if e != nil { // (console-sync looks for these words, and tries again)
		return users, fmt.Errorf("none could be read: %w", e)
	}
	bare := func(line string) string {
		f := strings.Fields(line)
		return strings.Join(f[:min(2, len(f))], " ")
	}
	out := slices.Clone(users)
	for i, u := range out {
		if c.own(store, u.Name) {
			continue
		}
		var had []string
		for _, k := range u.Keys {
			had = append(had, bare(k))
		}
		all := slices.Clone(u.Keys)
		for _, k := range keys.For(u.Name, personOf(u).ID) {
			if !slices.Contains(had, k) {
				all, had = append(all, k), append(had, k)
			}
		}
		out[i].Keys = all
	}
	return out, err
}
