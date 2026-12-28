// SPDX-License-Identifier: GPL-2.0-only

package pushed

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"con-ng/console/internal/auth"
)

// The levels a person can have on a unit.
const (
	Viewer   = auth.LevelViewer
	Operator = auth.LevelOperator
	Manager  = auth.LevelManager
	Admin    = auth.LevelAdmin
)

// Form is the form of the list that this version writes and reads: a unit says it with its key
// (link's users-key), and mothership writes nothing in a list that the unit's form does not have.
const Form = 1

const (
	MostNumber = auth.MostPushedNumber // User.Number: 1 to this
	MostKeys   = 8                     // for each user
	MostKey    = 1024                  // bytes of a key
)

// List is what mothership sends a unit. Mothership and Made are only shown.
type List struct {
	Mothership string `json:"mothership"`
	Made       string `json:"made"` // RFC 3339, UTC
	Hash       string `json:"hash"` // ContentHash
	Users      []User `json:"users"`
}

// User is one person in the list.
type User = auth.PushedUser

// Encode is the list's JSON as it is sealed, its content hash set.
func (l List) Encode() ([]byte, error) {
	if l.Users == nil {
		l.Users = []User{}
	}
	h, err := l.ContentHash()
	if err != nil {
		return nil, err
	}
	l.Hash = h
	return encode(l)
}

// ContentHash is the SHA-384 of the list without the time it was made.
func (l List) ContentHash() (string, error) {
	l.Made, l.Hash = "", ""
	if l.Users == nil {
		l.Users = []User{}
	}
	b, err := encode(l)
	if err != nil {
		return "", err
	}
	h := sha512.Sum384(b)
	return hex.EncodeToString(h[:]), nil
}

func encode(l List) ([]byte, error) { return marshal(l) }

func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Size is how many bytes a user's entry has in the list's JSON.
func Size(u User) int { return size(u) }

// EmptySize is how many bytes the list has without its users, sealed with a time and a hash.
func EmptySize(l List) int {
	l.Made, l.Hash, l.Users = "2026-12-25T20:00:00Z", strings.Repeat("0", 2*sha512.Size384), []User{}
	return size(l)
}

func size(v any) int {
	b, _ := marshal(v) // strings and numbers only
	return len(b)
}

// Limits are what a unit takes.
type Limits struct{ Users, Bytes int }

// Left is an entry, or the hash or a key of one, that is not used, and why.
type Left struct{ Name, Why string }

func (l Left) String() string { return l.Name + ": " + l.Why }

// ErrList: the list cannot be read as a whole.
var ErrList = errors.New("the list cannot be read")

var (
	idForm   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hashForm = regexp.MustCompile(`^\$6\$rounds=([1-9][0-9]{3,4})\$[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{86}$`)
	sha384   = regexp.MustCompile(`^[0-9a-f]{96}$`)
	madeForm = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`)
)

// goodHash says whether a hash is one that costs a login no more than the unit's own: with more
// rounds each login of that person would hold the unit's processor.
func goodHash(h string) bool {
	m := hashForm.FindStringSubmatch(h)
	if m == nil {
		return false
	}
	n, err := strconv.Atoi(m[1])
	return err == nil && n >= 1000 && n <= 10000
}

// shownName is mothership's name, if it is one to show: 1 to 64 characters, none of them a control
// character.
func shownName(s string) string {
	if s == "" || utf8.RuneCountInString(s) > 64 || strings.ContainsFunc(s, unicode.IsControl) {
		return "mothership"
	}
	return s
}

// Read reads a list that was opened, and checks it although it is signed. An entry that is wrong
// in any way is left out, and said in left, so that it never keeps the others from being used. So
// is one with a field or a level that this version does not know: it may be a limit, and nobody is
// let in past one. A password hash or a key of a form that is not taken is left out by itself, as
// without it the person can only do less. A field beside the users that is not known is passed
// over: a newer mothership must not lock everybody out, and never puts a limit there. What cannot
// be read as a whole, or is over the limits, is an error.
func Read(data []byte, most Limits) (l *List, left []Left, err error) {
	if len(data) > most.Bytes {
		return nil, nil, fmt.Errorf("the list has %d bytes, this unit takes %d", len(data), most.Bytes)
	}
	var raw struct {
		Mothership *string            `json:"mothership"`
		Made       *string            `json:"made"`
		Hash       *string            `json:"hash"`
		Users      *[]json.RawMessage `json:"users"`
	}
	if json.Unmarshal(data, &raw) != nil || raw.Mothership == nil || raw.Made == nil || raw.Hash == nil || raw.Users == nil || !sha384.MatchString(*raw.Hash) {
		return nil, nil, ErrList
	}
	if len(*raw.Users) > most.Users {
		return nil, nil, fmt.Errorf("the list has %d users, this unit takes %d", len(*raw.Users), most.Users)
	}
	l = &List{Mothership: shownName(*raw.Mothership), Hash: *raw.Hash, Users: make([]User, 0, len(*raw.Users))}
	if madeForm.MatchString(*raw.Made) {
		l.Made = *raw.Made
	}
	ids, numbers, names := map[string]bool{}, map[int]bool{}, map[string]bool{}
	for i, r := range *raw.Users {
		u, drop, why := readUser(r)
		if why == "" {
			switch {
			case ids[u.ID]:
				why = "its id is there twice"
			case numbers[u.Number]:
				why = "its number is there twice"
			case names[u.Name]:
				why = "its name is there twice"
			}
		}
		if why != "" {
			name := u.Name
			if !auth.ValidName(name) {
				name = "entry " + strconv.Itoa(i+1)
			}
			left = append(left, Left{name, why})
			continue
		}
		for _, d := range drop {
			left = append(left, Left{u.Name, d})
		}
		ids[u.ID], numbers[u.Number], names[u.Name] = true, true, true
		l.Users = append(l.Users, u)
	}
	return l, left, nil
}

func strict(data []byte, to any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(to); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrList
	}
	return nil
}

// readUser reads one entry: why it cannot be used, or what of it, the hash or a key, cannot.
func readUser(data []byte) (u User, drop []string, why string) {
	var raw struct {
		User
		Hash *string `json:"hash"`
	}
	if strict(data, &raw) != nil {
		var name struct{ Name string }
		_ = json.Unmarshal(data, &name)
		return User{Name: name.Name}, nil, "has something that this version does not know"
	}
	u = raw.User
	switch {
	case !auth.ValidName(u.Name):
		return u, nil, "not a user name"
	case auth.ReservedName(u.Name):
		return u, nil, "the name of one of the unit's own accounts"
	case !idForm.MatchString(u.ID):
		return u, nil, "its id is wrong"
	case u.Number < 1 || u.Number > MostNumber:
		return u, nil, "its number is wrong"
	case u.Level != Viewer && u.Level != Operator && u.Level != Manager && u.Level != Admin:
		return u, nil, "a level that this version does not know"
	case len(u.Keys) > MostKeys:
		return u, nil, "too many SSH keys"
	}
	switch {
	case raw.Hash == nil:
	case goodHash(*raw.Hash):
		u.Hash = *raw.Hash
	default:
		drop = append(drop, "its password hash has a form that is not taken")
	}
	keys := u.Keys
	u.Keys = nil
	for i, k := range keys {
		clean, err := auth.CleanKey(k)
		if err != nil || len(k) > MostKey {
			drop = append(drop, fmt.Sprintf("SSH key %d is not one that this unit takes", i+1))
			continue
		}
		u.Keys = append(u.Keys, auth.KeyOnly(clean))
	}
	return u, drop, ""
}
