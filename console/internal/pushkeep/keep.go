// SPDX-License-Identifier: GPL-2.0-only

// Package pushkeep keeps, for the console service, the users that mothership gives the unit
// (design: docs/superpowers/specs/2026-12-25-pushed-users-design.md, 3, 4, 7 and 12): the switch and
// the key pair (package mpolicy, users.go), the list as it came, encrypted, and the list in use, in
// memory and in /run, where the store of users (package auth) and root's half find it.
//
// The files are the truth: con-mothership, con-reset and a leave change them beside the service,
// which looks at them every second. Nothing here is asked at a login.
package pushkeep

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/pushed"
	"con-ng/console/internal/refusal"
	"con-ng/console/internal/safefile"
)

// Most is what an SLC takes.
var Most = pushed.Limits{Users: 1000, Bytes: 512 << 10}

// The answers to a list that say nothing against it: mothership sends one again.
var (
	ErrNotStored = errors.New("not stored")
	ErrOff       = errors.New("this unit takes no users from a mothership")
	ErrOtherCA   = errors.New("this unit has another mothership's certificate than the one its users come from")
	errStopped   = errors.New("not checked (the console service is ending, or the link did)")
)

// Keeper keeps the users from mothership for one service. Set the fields, then Start, then Loop.
type Keeper struct {
	Dir    string // the service's state
	Run    string // the list in clear: auth.PushedFile
	Helper string // "": DefaultHelper
	Users  *auth.Store
	Logf   func(string, ...any)
	Record func(text string)         // an event for the activity record (nil: none)
	Alert  func(text, detail string) // nil: only to the log
	// Every is how often a list is begun at most (0: 10 s).
	Every time.Duration
	// Look is how often the files are looked at (0: a second).
	LookEvery time.Duration

	slotMu sync.Mutex
	slots  int // lists being taken, or held

	turn     chan struct{} // one is taken at a time
	last     time.Time     // when the last was begun; for who has the turn
	refusals refusal.Limiter

	mu       sync.Mutex // held for each change of what follows; not while waiting for a turn
	seen     string     // the files, as last looked at
	sw       *mpolicy.Users
	list     *auth.PushedList // the one in use
	stored   *pushed.Header   // where the stored one stands, if that is another
	unopened bool             // the stored one is to be opened
	unread   bool             // the switch could not be read, for now
	keyOK    bool             // the pair is usable: looked at since the files changed
	again    time.Time        // not before
	otherCA  bool
	warned   bool // of an own administrator that is missing, or found to be there

	stateMu sync.Mutex
	state   State
	said    link.Msg // what mothership is told
}

// State is what the unit's page shows.
type State struct {
	Level      string   `json:"level"` // off, ordinary or administrators
	Damaged    string   `json:"damaged,omitempty"`
	Key        string   `json:"key,omitempty"` // to compare: mpolicy.Users.ShortKey
	Sealed     bool     `json:"sealed,omitempty"`
	OtherCA    bool     `json:"other_ca,omitempty"`
	Opening    bool     `json:"opening,omitempty"`
	Unreadable string   `json:"unreadable,omitempty"` // why the stored list cannot be opened
	List       *Shown   `json:"list,omitempty"`       // none: the key waits to be accepted, or the list is on its way
	names      []string // of the list
}

// Shown is the list in use.
type Shown struct {
	From     string   `json:"from"`
	Made     string   `json:"made,omitempty"`
	Position uint64   `json:"position"`
	Users    int      `json:"users"`
	Server   int      `json:"server,omitempty"` // of them, who has neither password nor key
	Own      []string `json:"own,omitempty"`    // not used: the unit has its own of the name
	Stored   bool     `json:"stored"`
}

func (k *Keeper) logf(format string, args ...any) {
	if k.Logf != nil {
		k.Logf(format, args...)
	}
}

func (k *Keeper) alert(text, detail string) {
	if k.Alert != nil {
		k.Alert(text, detail)
	} else {
		k.logf("ALERT: %s: %s", text, detail)
	}
}

func (k *Keeper) record(format string, args ...any) {
	if k.Record != nil {
		k.Record(fmt.Sprintf(format, args...))
	}
	k.logf(format, args...)
}

func (k *Keeper) helper() string {
	if k.Helper == "" {
		return DefaultHelper
	}
	return k.Helper
}

func (k *Keeper) box() string { return filepath.Join(k.Dir, mpolicy.UsersBlock) }

// most is what people from mothership get here: the unit's settings for mothership.
func (k *Keeper) most() (ports, systems auth.Level) {
	p, _ := mpolicy.Load(filepath.Join(k.Dir, mpolicy.File)) // a damaged file: the closed policy
	v, err := mpolicy.LoadSystems(filepath.Join(k.Dir, mpolicy.SystemsFile))
	if err != nil {
		v = "none"
	}
	return auth.Level(p.PortLevel()), auth.Level(mpolicy.SystemsLevel(v))
}

// Start takes what is there without opening anything: the switch, and the list in /run if the
// service alone started again. Local logins wait for nothing more; Loop does the rest.
func (k *Keeper) Start() {
	k.turn = make(chan struct{}, 1)
	k.turn <- struct{}{}
	k.mu.Lock()
	defer k.mu.Unlock()
	defer k.tell()
	k.look()
}

// Loop looks after the files until ctx ends.
func (k *Keeper) Loop(ctx context.Context) {
	every := k.LookEvery
	if every == 0 {
		every = time.Second
	}
	for {
		k.Look()
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// Look looks at the files now, and opens the stored list if that is still to be done.
func (k *Keeper) Look() {
	k.mu.Lock()
	defer k.mu.Unlock()
	defer k.tell()
	k.look()
	k.reopen()
	if k.sw != nil && !k.warned {
		k.warned = true
		if !k.Users.HasOwnAdmin() {
			k.alert("people from mothership may log in, and this unit's own administrator has the factory password", "")
		}
	}
}

// stamp tells whether one of the files changed.
func (k *Keeper) stamp() string {
	var b strings.Builder
	for _, p := range []string{filepath.Join(k.Dir, mpolicy.UsersFile), filepath.Join(k.Dir, "mothership.json"),
		filepath.Join(k.Dir, "mothership-ca.pem"), filepath.Join(masterkey.Dir, "settings"), filepath.Join(masterkey.Dir, "state")} {
		if fi, err := os.Lstat(p); err == nil {
			ino := uint64(0)
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				ino = st.Ino
			}
			fmt.Fprintf(&b, "%d %d %d,", fi.Size(), fi.ModTime().UnixNano(), ino)
		} else {
			fmt.Fprintf(&b, "%t,", errors.Is(err, os.ErrNotExist))
		}
	}
	return b.String()
}

// look takes over what changed. Called with mu held.
func (k *Keeper) look() {
	if k.stamp() == k.seen {
		return
	}
	serr := mpolicy.SealUsers(k.Dir)
	k.seen, k.keyOK = k.stamp(), false // before the file is read: a change meanwhile is seen next time
	was := k.sw
	sw, err := mpolicy.LoadUsers(k.Dir)
	switch {
	case err != nil && !errors.Is(err, mpolicy.ErrUsersDamaged): // it may pass: all stays as it is
		if k.seen = ""; !k.unread {
			k.unread = true
			k.logf("the setting for users from mothership: %v", err)
			if was == nil {
				k.Users.SetPushed(&auth.Pushed{NotOpen: true})
			}
		}
		return
	case err != nil:
		k.off()
		masterkey.Put(k.box(), nil) //nolint:errcheck // worth nothing without the pair, which was in that file
		k.show(func(s *State) { s.Damaged = err.Error() })
		k.alert("the setting for users from mothership cannot be read: it is off. Turn it on again, and have the unit's new key accepted on mothership", err.Error())
		return
	case sw == nil:
		if err := mpolicy.ForgetUsers(k.Dir); err != nil { // what is left of it
			k.logf("the users from mothership: %v", err)
		}
		k.off()
		return
	case !mpolicy.Joined(k.Dir): // left by an older con-ng in the other bank, or by hand
		if err := mpolicy.ForgetUsers(k.Dir); err != nil {
			k.logf("the users from mothership: %v", err)
		}
		k.off()
		k.seen = "" // seen again without the file
		k.record("the unit is with no mothership any more: users from mothership are off, their list and key removed")
		return
	}
	if was == nil {
		k.warned = false
	}
	if serr != nil {
		k.logf("the key for the users from mothership is not encrypted: %v", serr)
	}
	k.sw, k.unread = sw, false
	if was == nil || !bytes.Equal(was.Public, sw.Public) {
		k.fresh()
	} else if was.Level != sw.Level {
		k.relevel()
	}
	if ca := mpolicy.PresentCA(k.Dir); ca != nil { // one that cannot be read now says nothing
		other := !bytes.Equal(ca, sw.CA)
		if other && !k.otherCA {
			k.alert(ErrOtherCA.Error()+": the list in use stays, new ones are not taken. Turn the switch off and on again if this unit has joined another mothership", "")
		}
		k.otherCA = other
	}
	k.show(nil)
}

// off: there is no list, and nobody from mothership. The sessions end as those of removed users do.
func (k *Keeper) off() {
	on := k.sw != nil || k.list != nil
	k.sw, k.list, k.unopened, k.otherCA, k.unread = nil, nil, false, false, false
	k.Users.SetPushed(nil)
	if err := os.Remove(k.Run); err != nil && !errors.Is(err, os.ErrNotExist) {
		k.logf("the users from mothership: %v", err)
	}
	k.show(func(s *State) { *s = State{Level: mpolicy.UsersOff} })
	if on {
		k.logf("users from mothership: off")
	}
}

// fresh begins with another key: with the list in /run if it is for that one, else with the stored
// one, which is still to be opened.
func (k *Keeper) fresh() {
	k.list, k.unopened, k.again = nil, false, time.Time{}
	if p, err := auth.ReadPushed(k.Run); err != nil {
		k.logf("the users from mothership: %v", err)
	} else if p != nil && p.List != nil && p.List.Key == k.sw.KeyHash() {
		p.Admins = k.admins()
		k.use(p)
		return
	}
	os.Remove(k.Run) //nolint:errcheck // written over by the next list
	k.Users.SetPushed(&auth.Pushed{NotOpen: true})
	if _, err := os.Lstat(k.box()); !errors.Is(err, os.ErrNotExist) {
		k.unopened = true
	}
	k.show(func(s *State) { s.List, s.names = nil, nil })
}

func (k *Keeper) admins() bool { return k.sw.Level == mpolicy.UsersAdmins }

// use puts a list in use: in the store of users, and in /run for root's half.
func (k *Keeper) use(p *auth.Pushed) error {
	p.Most = k.most
	k.Users.SetPushed(p)
	k.list, k.unopened, k.stored = p.List, false, nil
	if !p.List.Stored {
		if b, err := safefile.ReadMax(k.box(), pushed.MostList+pushed.Overhead); err == nil {
			if h, err := pushed.ReadHeader(b); err == nil {
				k.stored = &h
			}
		}
	}
	err := os.MkdirAll(filepath.Dir(k.Run), 0o700)
	if err == nil {
		err = auth.WritePushed(k.Run, p)
	}
	if err != nil {
		// Without the file nobody from mothership has an account of the system: better than who
		// was removed having one.
		os.Remove(k.Run) //nolint:errcheck
		k.alert("the users from mothership cannot log in by SSH: their list could not be written to memory", err.Error())
	}
	shown := &Shown{From: p.From, Made: p.List.Made, Position: p.List.Position, Users: len(p.Users), Stored: p.List.Stored}
	names := make([]string, len(p.Users))
	for i, u := range p.Users {
		names[i] = u.Name
		if u.Hash == "" && len(u.Keys) == 0 {
			shown.Server++
		}
	}
	k.show(func(s *State) { s.List, s.names, s.Unreadable = shown, names, "" })
	return err
}

// relevel: what administrators of mothership are here has changed.
func (k *Keeper) relevel() {
	p, err := auth.ReadPushed(k.Run)
	if err == nil && p != nil && p.List != nil && k.list != nil && p.List.Key == k.list.Key {
		p.Admins = k.admins()
		k.use(p)
		return
	}
	k.fresh() // its file is gone: from the stored block
}

func (k *Keeper) show(change func(*State)) {
	k.stateMu.Lock()
	defer k.stateMu.Unlock()
	if k.sw != nil {
		k.state.Level, k.state.Damaged = k.sw.Level, ""
		k.state.Key, k.state.Sealed, k.state.OtherCA, k.state.Opening = k.sw.ShortKey(), k.sw.Sealed(), k.otherCA, k.unopened
	}
	if change != nil {
		change(&k.state)
	}
}

// State is how things stand.
func (k *Keeper) State() State {
	k.stateMu.Lock()
	s := k.state
	k.stateMu.Unlock()
	if s.Level == "" {
		s.Level = mpolicy.UsersOff
	}
	if s.List != nil {
		l := *s.List
		own := map[string]bool{}
		for _, u := range k.Users.Users() {
			own[u.Name] = true
		}
		for _, n := range s.names {
			if own[n] {
				l.Own = append(l.Own, n)
			}
		}
		sort.Strings(l.Own)
		s.List = &l
	}
	return s
}

// reopen opens the stored list, once. Called with mu held.
func (k *Keeper) reopen() {
	if k.sw == nil || k.keyOK && !k.unopened {
		return
	}
	seed, ok := k.seed()
	if !ok || !k.unopened {
		return
	}
	now := time.Now()
	if now.Before(k.again) {
		return
	}
	block, err := safefile.ReadMax(k.box(), pushed.MostList+pushed.Overhead)
	if errors.Is(err, os.ErrNotExist) {
		k.unopened = false
		k.show(nil)
		return
	}
	var p *auth.Pushed
	if err == nil {
		p, _, err = k.read(seed, block, nil)
	}
	if err == nil {
		p.List.Stored = true
		k.use(p) //nolint:errcheck // said there
		k.logf("users from mothership %s: %d, list of %s", p.From, len(p.Users), p.List.Made)
		return
	}
	if first := k.again.IsZero(); first {
		k.alert("the list of users from mothership cannot be read: none of them can log in until it is there again", err.Error())
	}
	k.again = now.Add(time.Minute)
	if !errors.Is(err, ErrNotChecked) { // it never will: mothership sends it anew
		k.unopened = false
	}
	k.show(func(s *State) { s.Unreadable = err.Error() })
}

// seed is the private half; ok is false while it cannot be had. One that is lost with the unit's
// master key is replaced: another key, which waits to be accepted. The list in use goes on until the
// next start.
func (k *Keeper) seed() (seed []byte, ok bool) {
	seed, err := k.sw.Seed()
	if err == nil {
		k.keyOK = true
		return seed, true
	}
	if errors.Is(err, masterkey.ErrKeyUnread) || time.Now().Before(k.again) {
		return nil, false
	}
	s, public, nerr := newPair(k.helper())
	var u *mpolicy.Users
	if nerr == nil {
		u, nerr = mpolicy.NewUsers(k.sw.Level, k.sw.CA, s, public)
	}
	if nerr == nil {
		_, nerr = mpolicy.ReplaceUsers(k.Dir, k.sw, u)
	}
	if nerr != nil {
		k.logf("the key for the users from mothership is lost (%s), and a new one: %v", masterkey.Why(err), nerr)
		k.again = time.Now().Add(time.Minute)
		return nil, false
	}
	k.alert("the key for the users from mothership was lost with this unit's master key: a new one was made, which an administrator has to accept on mothership", masterkey.Why(err))
	k.sw, k.unopened, k.seen = u, false, "" // the list in use stays
	k.show(nil)
	return s, true
}

// read opens a block and reads the list in it.
func (k *Keeper) read(seed, block []byte, inUse *pushed.Header) (*auth.Pushed, []pushed.Left, error) {
	data, err := open(k.helper(), k.sw.CA, seed, block, inUse, Most.Bytes)
	if err != nil {
		return nil, nil, err
	}
	l, left, err := pushed.Read(data, Most)
	clear(data)
	if err != nil {
		return nil, nil, err
	}
	h, err := pushed.ReadHeader(block)
	if err != nil {
		return nil, nil, err
	}
	for i, one := range left {
		if i == 10 {
			k.logf("the users from mothership: %d more of the list are not used", len(left)-i)
			break
		}
		k.logf("the users from mothership: %v", one)
	}
	return &auth.Pushed{From: l.Mothership, Admins: k.admins(), Users: l.Users, List: &auth.PushedList{Key: k.sw.KeyHash(),
		Generation: h.Generation, Epoch: h.Epoch, Run: h.RunID(), Position: h.Position, Hash: l.Hash, Made: l.Made}}, left, nil
}

// header is where the list in use stands; nil: there is none, or it was for another key.
func (k *Keeper) header() *pushed.Header {
	if k.list == nil || k.list.Key != k.sw.KeyHash() {
		return nil
	}
	h := &pushed.Header{Generation: k.list.Generation, Epoch: k.list.Epoch, Position: k.list.Position}
	hex.Decode(h.Run[:], []byte(k.list.Run)) //nolint:errcheck // ours, from RunID
	return h
}

// Begin takes a place for a list that is to come: one is taken and one more held. ok is false
// (link.Busy) if both are. Call end when done with it.
func (k *Keeper) Begin() (end func(), ok bool) {
	k.slotMu.Lock()
	defer k.slotMu.Unlock()
	if k.slots >= 2 {
		return nil, false
	}
	k.slots++
	var once sync.Once
	return func() {
		once.Do(func() {
			k.slotMu.Lock()
			k.slots--
			k.slotMu.Unlock()
		})
	}, true
}

// Take takes a list, within Begin and end: at most one every Every is begun, and this one waits until
// then. The error's text is the answer to mothership.
func (k *Keeper) Take(ctx context.Context, block []byte) error {
	select {
	case <-k.turn:
	case <-ctx.Done():
		return errStopped
	}
	defer func() { k.turn <- struct{}{} }()
	every := k.Every
	if every == 0 {
		every = 10 * time.Second
	}
	if !k.last.IsZero() {
		select {
		case <-time.After(time.Until(k.last.Add(every))):
		case <-ctx.Done():
			return errStopped
		}
	}
	k.last = time.Now()
	k.mu.Lock()
	defer k.mu.Unlock()
	defer k.tell()
	err := k.take(block)
	if err != nil {
		if more, ok := k.refusals.Let(); ok {
			k.record("user list from mothership refused: %v%s", err, more)
		}
	}
	return err
}

func (k *Keeper) take(block []byte) error {
	k.look() // it may have been turned off this moment
	if k.sw == nil {
		return ErrOff
	}
	if k.otherCA {
		return ErrOtherCA
	}
	if k.reopen(); k.unopened {
		return fmt.Errorf("%w (the stored list is not open yet)", ErrNotChecked)
	}
	seed, ok := k.seed()
	if !ok {
		return fmt.Errorf("%w (%v)", ErrNotChecked, masterkey.ErrKeyUnread)
	}
	h, err := pushed.ReadHeader(block)
	if err != nil {
		return err
	}
	inUse := k.header()
	same := inUse != nil && h == *inUse
	if same {
		if k.list.Stored {
			return nil
		}
		inUse = nil // to be stored now, if it is that one: compared below
	}
	p, _, err := k.read(seed, block, inUse)
	clear(seed)
	if err != nil {
		return err
	}
	if same && p.List.Hash != k.list.Hash {
		return pushed.ErrOlder
	}
	var serr error
	still, err := mpolicy.ChangeUsers(k.Dir, k.sw, func(*mpolicy.Users) error {
		serr = safefile.Write(k.box(), block, 0o600)
		return nil
	})
	if err != nil {
		serr = err
	} else if !still {
		k.look()
		return ErrOff
	}
	before := k.Users.PushedNames()
	p.List.Stored = serr == nil
	uerr := k.use(p)
	if !same {
		k.record("user list %d from mothership %s: %d users (%s)", p.List.Position, p.From, len(p.Users), changes(before, p.Users))
	}
	switch {
	case serr != nil:
		k.logf("the users from mothership: the list is in use and not stored: %v", serr)
		return ErrNotStored
	case uerr != nil:
		p.List.Stored = false // so that it comes again
		return ErrNotStored
	}
	return nil
}

func changes(before map[string]string, now []auth.PushedUser) string {
	added := 0
	for _, u := range now {
		if before[u.Name] == u.ID {
			delete(before, u.Name)
		} else {
			added++
		}
	}
	return fmt.Sprintf("%d new, %d removed", added, len(before))
}

// Key is what mothership is told (link's users-key): that the switch is off, or the key and which
// list is stored. A list in use that could not be stored is told as the stored one with no hash that
// a list can have, so that mothership sends its list again whatever is in it. It waits for nothing.
func (k *Keeper) Key() link.Msg {
	k.stateMu.Lock()
	defer k.stateMu.Unlock()
	if k.said.Op == "" {
		return link.UsersKey{}.Msg()
	}
	return k.said
}

// tell works out what Key says. Called with mu held, at the end of whatever changed.
func (k *Keeper) tell() {
	var u link.UsersKey
	if k.sw != nil {
		u = link.UsersKey{On: true, Key: k.sw.Public, Users: Most.Users, Bytes: Most.Bytes}
		if h := k.header(); h != nil {
			hash := k.list.Hash
			if !k.list.Stored {
				h, hash = k.stored, strings.Repeat("0", 96)
			}
			if h != nil {
				u.Have = &link.UsersHave{Generation: h.Generation, Epoch: h.Epoch, Run: h.RunID(), Position: h.Position, Hash: hash}
			}
		}
	}
	m := u.Msg()
	k.stateMu.Lock()
	k.said = m
	k.stateMu.Unlock()
}
