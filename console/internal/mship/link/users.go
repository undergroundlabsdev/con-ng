// SPDX-License-Identifier: GPL-2.0-only

package link

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// The users that mothership gives to units (docs/superpowers/specs/2026-12-25-pushed-users-design.md,
// 9). A mothership says CanUsers in the control stream's line; a unit that knows them says it in
// its hello, and only to such a mothership tells its key: the op users-key, after the hello, when
// something of it changes, and after each list it took or refused as older. Without a key that a
// person accepted, mothership makes no list. The list goes on a db stream of the kind DBKindUsers.
const (
	CanUsers    = "users"
	DBKindUsers = "users"
	OpUsersKey  = "users-key"
)

// UsersForm is the form of the list, and of users-key, that this version knows.
const UsersForm = 1

// UsersKey is what a unit says of the users: that its switch is off (all else empty), or its
// public key, the list it has, and how much it takes.
type UsersKey struct {
	On    bool
	Key   []byte     // ML-KEM-1024
	Have  *UsersHave // nil: it has no list
	Users int
	Bytes int // of the list as JSON
}

// UsersHave is the list that a unit has: its place in the order, and its content's hash.
type UsersHave struct {
	Generation uint64 `json:"generation"`
	Epoch      uint64 `json:"epoch"`
	Run        string `json:"run"`
	Position   uint64 `json:"position"`
	Hash       string `json:"hash"`
}

// ErrUsersForm is a users-key of a form that this version does not know, or without one.
var ErrUsersForm = errors.New("a form of the list that this version does not know")

// ReadUsersKey reads a users-key. An error says why it counts for nothing; it never guesses.
func ReadUsersKey(m Msg) (UsersKey, error) {
	if m.On == nil {
		return UsersKey{}, errors.New("it does not say whether the switch is on")
	}
	if !*m.On {
		return UsersKey{}, nil
	}
	if m.Form != UsersForm {
		return UsersKey{}, fmt.Errorf("%w (%d)", ErrUsersForm, m.Form)
	}
	k := UsersKey{On: true}
	if json.Unmarshal(m.Key, &k.Key) != nil || len(k.Key) == 0 {
		return UsersKey{}, errors.New("its key cannot be read")
	}
	if json.Unmarshal(m.Users, &k.Users) != nil || json.Unmarshal(m.Bytes, &k.Bytes) != nil || k.Users < 1 || k.Bytes < 1 {
		return UsersKey{}, errors.New("it does not say how many users it takes")
	}
	if len(m.Have) != 0 && json.Unmarshal(m.Have, &k.Have) != nil ||
		k.Have != nil && (!lowerHex(k.Have.Run, 16) || !lowerHex(k.Have.Hash, 48)) {
		return UsersKey{}, errors.New("the list it has cannot be read")
	}
	return k, nil
}

func lowerHex(s string, n int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == n && s == strings.ToLower(s)
}

// Msg is the message that says k.
func (k UsersKey) Msg() Msg {
	m := Msg{Op: OpUsersKey, On: &k.On}
	if !k.On {
		return m
	}
	raw := func(v any) json.RawMessage { b, _ := json.Marshal(v); return b } // no value here can fail
	m.Form, m.Key, m.Users, m.Bytes = UsersForm, raw(k.Key), raw(k.Users), raw(k.Bytes)
	if k.Have != nil {
		m.Have = raw(k.Have)
	}
	return m
}

// EncodeUsers is the line of a db stream of the kind users.
func EncodeUsers(block []byte) []byte {
	enc := base64.StdEncoding
	b := make([]byte, 0, len(`{"users":""}`)+enc.EncodedLen(len(block))+1) // and a newline
	b = append(b, `{"users":"`...)
	b = enc.AppendEncode(b, block)
	return append(b, `"}`...)
}
