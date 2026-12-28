// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/safefile"
)

// What a unit remembers of an LDAP directory, so that it can do without it for a while: each
// person's SSH keys with the time a server last confirmed them, whether the directory ever had
// him, and whether it last shut him out (docs/superpowers/specs/2026-12-25-ldap-design.md,
// sections 3 and 5).

// KeptFile is its name in the service's state directory. It is the service's own and in no backup.
const KeptFile = "ldap-kept.json"

const (
	doubtFor  = 24 * 60 * 60 // seconds of running time until many who are gone are believed to be
	doubtFrom = 3            // fewer than so many are judged one by one
	saveEvery = time.Hour    // confirmations alone are not written more often: a flash chip wears out
	// clockSet is 2026-01-01: a clock before it was never set (as auth/policy.go).
	clockSet = 1767225600

	// With 0 hours a key holds until a round or two should have confirmed it.
	keysSoon = 45 * 60

	wordNoKeys = "nokeys" // in doubt: found, but suddenly without keys
)

// LDAPPerson is a user of the unit, as LDAP needs him. ID says who he is, where a name could come
// to belong to somebody else.
type LDAPPerson struct {
	Name, ID string
	Admin    bool
}

// LocalID is the ID of one of the unit's own users.
func LocalID(uid int) string { return "uid:" + strconv.Itoa(uid) }

// PushedID is the ID of a user from mothership's list, from his permanent one.
func PushedID(id string) string { return "id:" + id }

func isPushed(id string) bool { return strings.HasPrefix(id, "id:") }

// personID: s looks like one of the two.
func personID(s string) bool {
	return ldapField(s, 128) && (strings.HasPrefix(s, "uid:") || isPushed(s))
}

// PersonKeys are the keys that somebody may use now.
type PersonKeys struct {
	Name, ID string
	Keys     []string
}

// KeptChange is what a round changed about people in doubt: Doubt are those newly in it, Believed
// those who no longer are because the time is over.
type KeptChange struct{ Doubt, Believed []string }

type keptDoubt struct {
	Word string `json:"word"`
	Ran  int64  `json:"ran"` // seconds of running time since
	from time.Duration
}

type keptPerson struct {
	Name string   `json:"name"`
	ID   string   `json:"id"`
	Keys []string `json:"keys,omitempty"`
	// Confirmed is the clock at the last confirmation (0: it was not set), Ran the seconds the
	// unit has run since.
	Confirmed int64      `json:"confirmed,omitempty"`
	Ran       int64      `json:"ran,omitempty"`
	Seen      bool       `json:"seen,omitempty"`
	Out       string     `json:"out,omitempty"`
	Doubt     *keptDoubt `json:"doubt,omitempty"`

	from  time.Duration // on the running clock, when Ran was 0
	fresh bool          // confirmed since the service started
	admin bool
	over  bool // the limits leave no room for his keys
}

type keptData struct {
	Setting string        `json:"setting"`
	People  []*keptPerson `json:"people"`
	Refused *keptRefusal  `json:"refused,omitempty"`
}

// keptRefusal is the refused search account, so that a service that is started again and again does
// not send its password each time.
type keptRefusal struct {
	Mark  string `json:"mark"` // of the setting, without the password
	Word  string `json:"word"`
	Text  string `json:"text"`
	Tries int    `json:"tries"`
	Wait  int64  `json:"wait"` // seconds until the next one
	next  time.Duration
}

// KeptLimits are how much is kept at most; 0: the SLC's, 1000 people and 512 KiB.
type KeptLimits struct{ People, Bytes int }

// Kept is that memory; safe for use by several at once.
type Kept struct {
	path  string
	limit KeptLimits
	now   func() time.Time
	run   func() time.Duration

	file    sync.Mutex // held while the file is written or removed; taken before mu
	mu      sync.Mutex
	setting string
	people  map[string]*keptPerson // by ID
	refused *keptRefusal
	written string        // what the file has, but for the times
	at      time.Duration // when it was written
}

// OpenKept reads what is kept. now is the clock, run how long the unit (or the service) has run. A
// file that is damaged gives an error and an empty memory that can be used.
func OpenKept(path string, limit KeptLimits, now func() time.Time, run func() time.Duration) (*Kept, error) {
	if limit.People == 0 {
		limit.People = ldapNamesMax
	}
	if limit.Bytes == 0 {
		limit.Bytes = 512 << 10
	}
	k := &Kept{path: path, limit: limit, now: now, run: run, people: map[string]*keptPerson{}, at: run()}
	b, err := safefile.ReadMax(path, int64(limit.Bytes))
	if err != nil && absent(path) {
		return k, nil
	}
	if err != nil {
		return k, err
	}
	var d keptData
	if err = json.Unmarshal(b, &d); err == nil {
		err = d.check(limit)
	}
	if err != nil {
		return k, fmt.Errorf("%s: %w", path, err)
	}
	k.setting = d.Setting
	if k.refused = d.Refused; k.refused != nil {
		k.refused.next = k.at + time.Duration(k.refused.Wait)*time.Second
	}
	for _, p := range d.People {
		p.from = k.at - time.Duration(p.Ran)*time.Second
		if p.Doubt != nil {
			p.Doubt.from = k.at - time.Duration(p.Doubt.Ran)*time.Second
		}
		k.people[p.ID] = p
	}
	_, k.written = k.encode()
	return k, nil
}

func (d *keptData) check(limit KeptLimits) error {
	const long = 1 << 40 // seconds: no sum of these runs over
	had := map[string]bool{}
	if len(d.People) > limit.People {
		return errors.New("too many people")
	}
	if r := d.Refused; r != nil && (!strings.HasPrefix(r.Word, "refused") || !slices.Contains(serverWords, r.Word) ||
		r.Tries < 0 || r.Wait < 0 || r.Wait > 24*60*60 || len(r.Text) > 1024 || clean(r.Text) != r.Text) {
		return errors.New("an unknown refusal")
	}
	for _, p := range d.People {
		if p == nil || had[p.ID] || !ldapField(p.Name, ldapUserMax) || !personID(p.ID) {
			return errors.New("a person twice, or without a name")
		}
		had[p.ID] = true
		if p.Ran < 0 || p.Ran > long || p.Confirmed < 0 || p.Confirmed > long || len(p.Keys) > dirKeysMax {
			return errors.New("a person's times or keys")
		}
		for _, key := range p.Keys {
			if again, why := directoryKey([]byte(key)); why != "" || again != key {
				return errors.New("something that is no key")
			}
		}
		if p.Out != "" && !shutsOut(p.Out) && !goes(p.Out) {
			return errors.New("an unknown word")
		}
		if q := p.Doubt; q != nil && (q.Ran < 0 || q.Ran > long || !goes(q.Word) && q.Word != wordNoKeys) {
			return errors.New("an unknown doubt")
		}
	}
	return nil
}

// shutsOut: disabled, expired or locked for good holds from any answer, at once.
func shutsOut(word string) bool {
	return word == stateDisabled || word == stateExpired || word == stateLocked
}

// goes: no longer there, or no longer in the group: may be the setting's fault, not the person's.
func goes(word string) bool { return word == wordNotFound || word == wordGroup }

// keptAge is how old somebody's keys are, in seconds, and whether they still hold: the larger of
// what the clock says and of how long the unit has run since; without a clock that can be
// believed, the running time alone.
func keptAge(confirmed, ran, now int64, hours int) (age int64, good bool) {
	age = max(ran, 0)
	if confirmed >= clockSet && now >= clockSet && now-confirmed > age {
		age = now - confirmed
	}
	return age, age < int64(hours)*3600
}

func (k *Kept) age(p *keptPerson, hours int) (int64, bool) {
	return keptAge(p.Confirmed, seconds(k.run()-p.from), k.now().Unix(), hours)
}

func seconds(d time.Duration) int64 { return int64(d / time.Second) }

// settingMark says which people and keys the setting means: with another one the kept keys are
// nobody's. The servers, their encryption and the search account are not in it.
func (c Config) settingMark() string {
	if c.Mode != "ldap" || c.LDAP == nil {
		return ""
	}
	l, f := c.LDAP, &fields{}
	key := ""
	if l.Keys {
		key = l.KeyField
	}
	f.put(l.Kind, l.Base, l.Filter, l.Group, key)
	sum := sha256.Sum256(f.Bytes())
	return hex.EncodeToString(sum[:])
}

// WouldDrop says of how many people the keys go with this setting.
func (k *Kept) WouldDrop(c Config) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	if c.settingMark() == k.setting {
		return 0
	}
	n := 0
	for _, p := range k.people {
		if len(p.Keys) != 0 {
			n++
		}
	}
	return n
}

// Setting takes the setting in force: if it means other people or keys than before, the keys go,
// and who was in doubt is compared anew. Who was shut out stays so. It says how many lost keys.
func (k *Kept) Setting(c Config) int {
	n := k.WouldDrop(c)
	k.mu.Lock()
	defer k.mu.Unlock()
	if mark := c.settingMark(); mark != k.setting {
		k.setting = mark
		for _, p := range k.people {
			p.Keys, p.Doubt = nil, nil
		}
	}
	return n
}

// Refuse keeps that the search account was refused under the setting with this mark; nil: it is not.
func (k *Kept) Refuse(r *refusal, mark string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	// (without the password nobody can know better: the refusal still holds once it is there again)
	if r != nil && r.word == wordNoPassword && k.refused != nil && k.refused.Mark == mark {
		return
	}
	k.refused = nil
	if r != nil && r.word != wordNoPassword {
		k.refused = &keptRefusal{Mark: mark, Word: r.word, Text: clean(r.text), Tries: r.tries, next: r.next}
	}
}

// Refused is what is kept of a refusal; its next is counted from now. A setting saved while the
// service did not run may have a new password: that is found out at the next try, or by Test.
func (k *Kept) Refused(mark string) *refusal {
	k.mu.Lock()
	defer k.mu.Unlock()
	r := k.refused
	if r == nil || r.Mark != mark {
		return nil
	}
	return &refusal{word: r.Word, text: r.Text, tries: r.Tries, next: max(r.next-k.run(), 0)}
}

// Off forgets everything: LDAP was switched off.
func (k *Kept) Off() error {
	k.file.Lock()
	defer k.file.Unlock()
	k.mu.Lock()
	defer k.mu.Unlock()
	k.people, k.setting, k.written, k.refused = map[string]*keptPerson{}, "", "", nil
	if absent(k.path) {
		return nil
	}
	return safefile.Remove(k.path)
}

// People says who there is now: what is kept for others goes. open: mothership's list has been
// read (or there is to be none); until then what is kept for its users stays.
func (k *Kept) People(all []LDAPPerson, open bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	there := map[string]LDAPPerson{}
	for _, p := range all {
		there[p.ID] = p
	}
	for id, p := range k.people {
		if q, ok := there[id]; ok {
			if k.of(q) != nil {
				p.admin = q.Admin
			}
		} else if open || !isPushed(id) {
			delete(k.people, id)
		}
	}
	k.fit()
}

// of is what is kept of q, nil for nothing. A uid of the unit can come to another person (the users
// of a backup): what was the other's goes. Mothership's ids cannot, there only the name changes. But
// the directory was asked about the old name, which can be somebody else's now: its keys go, while
// being shut out stays until the directory says otherwise of the new one.
func (k *Kept) of(q LDAPPerson) *keptPerson {
	p := k.people[q.ID]
	if p == nil || p.Name == q.Name {
		return p
	}
	if !isPushed(q.ID) {
		delete(k.people, q.ID)
		return nil
	}
	p.Name, p.Keys, p.Doubt = q.Name, nil, nil
	return p
}

// Is sees to it that nothing is kept under q's id that is another person's.
func (k *Kept) Is(q LDAPPerson) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.of(q)
}

func (k *Kept) record(q LDAPPerson) *keptPerson {
	p := k.of(q)
	if p == nil {
		p = &keptPerson{ID: q.ID}
		k.people[q.ID] = p
	}
	p.Name, p.admin = q.Name, q.Admin
	return p
}

// good takes an answer in which the person's account is in order.
func (k *Kept) good(p *keptPerson, keys []string) {
	p.Seen, p.Out, p.Doubt, p.Keys = true, "", nil, slices.Clone(keys)
	p.from, p.Confirmed, p.fresh = k.run(), 0, true
	if now := k.now().Unix(); now >= clockSet {
		p.Confirmed = now
	}
}

func (p *keptPerson) shut(word string) {
	p.Seen, p.Out, p.Doubt, p.Keys = true, word, nil, nil
}

// Login takes what a login's answer said of the person; true: a round for all should follow, as he
// was there before and is not found or not in the group, or had keys and has none, and only a round
// can tell whether that is his doing.
func (k *Kept) Login(q LDAPPerson, a ldapPerson) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case a.Word == wordOK || a.Word == wordPassword || a.Word == wordUntested:
		p := k.record(q)
		if len(a.Keys) == 0 && len(p.Keys) != 0 {
			p.Seen, p.Out = true, ""
			return p.Doubt == nil
		}
		k.good(p, a.Keys)
	case shutsOut(a.Word):
		k.record(q).shut(a.Word)
	case goes(a.Word):
		p := k.of(q)
		return p != nil && p.Seen && p.Out == ""
	}
	k.fit()
	return false
}

// Round takes a round's answers about people; those without one stay as they were. hours is the
// setting's time for keys without a server.
func (k *Kept) Round(people []LDAPPerson, answers []ldapPerson, hours int) (ch KeptChange) {
	k.mu.Lock()
	defer k.mu.Unlock()
	who := map[string]LDAPPerson{}
	for _, p := range people {
		who[p.Name] = p
	}
	// Those who are suddenly gone, and those suddenly without keys, each out of how many. Who is in
	// doubt already is in neither number.
	var gone, lost []*keptPerson
	words := map[*keptPerson]string{}
	seen, keyed := 0, 0
	for _, a := range answers {
		q, ok := who[a.Name]
		if !ok {
			continue
		}
		p := k.of(q)
		if p == nil {
			if a.Word == wordOK || shutsOut(a.Word) {
				p = k.record(q)
			} else {
				continue // never seen, and nothing to remember
			}
		}
		p.Name, p.admin = q.Name, q.Admin
		words[p] = a.Word
		without := !goes(a.Word) && len(p.Keys) != 0 && (a.Word != wordOK || len(a.Keys) == 0)
		still := true // the answer says what the doubt says
		if p.Doubt != nil {
			// Only an answer in order ends it; one trouble in place of another does not start its
			// time anew.
			switch {
			case goes(a.Word):
				p.Doubt.Word = a.Word
			case without:
				p.Doubt.Word = wordNoKeys
			case a.Word == wordOK:
				p.Doubt = nil
			default:
				still = false
			}
		}
		if p.Doubt == nil {
			if p.Seen && p.Out == "" {
				seen++
			}
			if len(p.Keys) != 0 {
				keyed++
			}
		}
		switch {
		case shutsOut(a.Word):
			p.shut(a.Word)
		case goes(a.Word) && p.Out != "":
			p.shut(a.Word)
		case p.Doubt != nil:
			if hours == 0 {
				p.Keys = nil
			}
			if still && seconds(k.run()-p.Doubt.from) >= doubtFor {
				p.believe()
				ch.Believed = append(ch.Believed, p.Name)
			}
		case goes(a.Word) && p.Seen:
			gone = append(gone, p)
		case without:
			lost = append(lost, p)
			if a.Word == wordOK {
				p.Seen, p.Out = true, ""
			}
		case a.Word == wordOK && !a.told:
			k.good(p, a.Keys)
		}
	}
	judge := func(those []*keptPerson, of int, word func(*keptPerson) string) {
		many := len(those) >= doubtFrom && 2*len(those) > of
		for _, p := range those {
			p.Doubt = &keptDoubt{Word: word(p), from: k.run()}
			if !many {
				p.believe()
				continue
			}
			ch.Doubt = append(ch.Doubt, p.Name)
			if hours == 0 {
				p.Keys = nil
			}
		}
	}
	judge(gone, seen, func(p *keptPerson) string { return words[p] })
	judge(lost, keyed, func(*keptPerson) string { return wordNoKeys })
	k.fit()
	slices.Sort(ch.Doubt)
	slices.Sort(ch.Believed)
	return ch
}

// believe: what was in doubt is so.
func (p *keptPerson) believe() {
	if goes(p.Doubt.Word) {
		p.Out = p.Doubt.Word
	}
	p.Doubt, p.Keys = nil, nil
}

// ReallyGone believes what is in doubt (the button "They are really gone"), of these alone (nil: of all).
func (k *Kept) ReallyGone(only []string) (names []string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, p := range k.people {
		if p.Doubt != nil && (only == nil || slices.Contains(only, p.Name)) {
			p.believe()
			names = append(names, p.Name)
		}
	}
	slices.Sort(names)
	return names
}

// InDoubt are those of whom the last rounds said what is not believed yet.
func (k *Kept) InDoubt() (names []string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, p := range k.people {
		if p.Doubt != nil {
			names = append(names, p.Name)
		}
	}
	slices.Sort(names)
	return names
}

// Forget takes away what is known of somebody (the button of that name).
func (k *Kept) Forget(id string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.people, id)
}

// ShutOut is the word for why the directory last shut somebody out; "": it did not. Without a
// server his own password on the unit is then refused over the network.
func (k *Kept) ShutOut(id string) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if p := k.people[id]; p != nil {
		return p.Out
	}
	return ""
}

// Seen says whether the directory ever had this person, as one who may log in or as one shut out.
func (k *Kept) Seen(id string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	p := k.people[id]
	return p != nil && p.Seen
}

// holds: his keys are young enough.
func (k *Kept) holds(p *keptPerson, hours int, down bool) bool {
	if hours == 0 {
		return p.fresh && !down && seconds(k.run()-p.from) < keysSoon
	}
	_, good := k.age(p, hours)
	return good
}

// HasKeys: there are keys of his, whether they hold or not.
func (k *Kept) HasKeys(id string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	p := k.people[id]
	return p != nil && len(p.Keys) != 0
}

// Holds: something is kept of him; over: but there was no room for his keys.
func (k *Kept) Holds(id string) (have, over bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	p := k.people[id]
	return p != nil, p != nil && p.over
}

// Newest says of how many people keys are in force, and when a server last confirmed some (Unix
// time; 0: the clock was not set).
func (k *Kept) Newest(hours int, down bool) (people int, at int64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, p := range k.people {
		if len(p.Keys) != 0 && !p.over && k.holds(p, hours, down) {
			people++
			at = max(at, p.Confirmed)
		}
	}
	return people, at
}

// InForce are the keys that hold now, by name. down: no server answers; with 0 hours the keys
// are then over at once, and else 45 minutes after a server confirmed them, whatever the reason.
func (k *Kept) InForce(hours int, down bool) (out []PersonKeys) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, p := range k.people {
		if len(p.Keys) == 0 || p.over {
			continue
		}
		if k.holds(p, hours, down) {
			out = append(out, PersonKeys{p.Name, p.ID, slices.Clone(p.Keys)})
		}
	}
	slices.SortFunc(out, func(a, b PersonKeys) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID)) })
	return out
}

// Ending says of how many people the keys end within the last sixth of their time, and when the
// first of them do. Whatever kept a server from confirming them is not asked.
func (k *Kept) Ending(hours int) (people int, first time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	all := int64(hours) * 3600
	for _, p := range k.people {
		age, good := k.age(p, hours)
		if len(p.Keys) == 0 || p.over || !good || 6*age < 5*all {
			continue
		}
		people++
		if end := k.now().Add(time.Duration(all-age) * time.Second); first.IsZero() || end.Before(first) {
			first = end
		}
	}
	return people, first
}

// before is the order in which people have room: a list from mothership can be long, and takes none
// from the unit's own.
func before(a, b LDAPPerson) int {
	rank := func(p LDAPPerson) (n int) {
		if isPushed(p.ID) {
			n = 2
		}
		if !p.Admin {
			n++
		}
		return n
	}
	return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a.Name, b.Name))
}

// order: the unit's own users first, then administrators, then by name; what does not fit is at the end.
func (k *Kept) order() []*keptPerson {
	all := make([]*keptPerson, 0, len(k.people))
	for _, p := range k.people {
		all = append(all, p)
	}
	slices.SortFunc(all, func(a, b *keptPerson) int {
		return cmp.Or(before(LDAPPerson{a.Name, a.ID, a.admin}, LDAPPerson{b.Name, b.ID, b.admin}), cmp.Compare(a.ID, b.ID))
	})
	return all
}

// fit marks those whose keys the limits leave no room for.
func (k *Kept) fit() {
	all := k.order()
	for len(all) > k.limit.People {
		delete(k.people, all[len(all)-1].ID)
		all = all[:len(all)-1]
	}
	room := k.limit.Bytes - 128
	for _, p := range all {
		room -= 170 + len(p.Name) + len(p.ID) // at most what there is but the keys
	}
	for _, p := range all {
		n := 12
		for _, key := range p.Keys {
			n += len(key) + 3
		}
		if p.over = len(p.Keys) != 0 && n > room; !p.over {
			room -= n
		} else {
			room = 0 // nobody behind him comes before him
		}
	}
}

// LeftOut are those whose keys are not used for want of room.
func (k *Kept) LeftOut() (names []string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, p := range k.people {
		if p.over {
			names = append(names, p.Name)
		}
	}
	slices.Sort(names)
	return names
}

// encode gives the file, and the same without the times.
func (k *Kept) encode() (file []byte, still string) {
	d := keptData{Setting: k.setting, People: []*keptPerson{}}
	bare := d
	if k.refused != nil {
		r := *k.refused
		r.Wait = 0 // (as read, it is still there)
		bare.Refused = &r
		with := r
		with.Wait = max(seconds(r.next-k.run()), 0)
		d.Refused = &with
	}
	for _, p := range k.order() {
		q := *p
		if p.over {
			q.Keys = nil
		}
		b := q
		b.Confirmed, b.Ran = 0, 0
		q.Ran = seconds(k.run() - p.from)
		if p.Doubt != nil {
			q.Doubt = &keptDoubt{Word: p.Doubt.Word, Ran: seconds(k.run() - p.Doubt.from)}
			b.Doubt = &keptDoubt{Word: p.Doubt.Word}
		}
		if len(q.Keys) == 0 {
			q.Confirmed, q.Ran = 0, 0
		}
		d.People, bare.People = append(d.People, &q), append(bare.People, &b)
	}
	file, _ = json.Marshal(d) // texts and numbers
	s, _ := json.Marshal(bare)
	return append(file, '\n'), string(s)
}

// Save writes the file if somebody's keys or state are others than in it, or if an hour has
// passed. On an error everything stays in memory, and the next Save tries again. The memory can be
// used while the file is written.
func (k *Kept) Save() error {
	k.file.Lock()
	defer k.file.Unlock()
	k.mu.Lock()
	file, still := k.encode()
	at := k.run()
	idle := still == k.written && (at-k.at < saveEvery || len(k.people) == 0 && k.refused == nil)
	k.mu.Unlock()
	if idle {
		return nil
	}
	if err := safefile.Write(k.path, file, os.FileMode(0o600)); err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.written, k.at = still, at
	return nil
}
