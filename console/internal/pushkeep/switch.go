// SPDX-License-Identifier: GPL-2.0-only

package pushkeep

import (
	"bytes"
	"errors"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/mpolicy"
	"path/filepath"
)

// Why the switch is not turned on.
var (
	ErrNoOwnAdmin  = errors.New("first give this unit an administrator of its own with a password of his own: neither the factory one nor one still to be changed")
	ErrFingerprint = errors.New("the fingerprint is not that of the mothership this unit has joined: nothing was changed")
	ErrOnForOther  = errors.New("it is on for another mothership: turn it off first")
	errChanged     = errors.New("it was changed at the same time: look again")
)

// Switch turns the switch to level: for the page, and for con-mothership, which does it beside the
// service. To turn it on, fingerprint must be that of the CA's certificate of the mothership the unit
// has joined, as a person compared it, and that very certificate is stored. A new key pair is made
// each time it is turned on. hold, if given, is called once before anything is written: whoever asked
// must still have the right to it then, and nothing is written on its error.
func Switch(dir, helper string, users *auth.Store, level, fingerprint string, hold func() (release func(), err error)) error {
	if hold == nil {
		hold = func() (func(), error) { return func() {}, nil }
	}
	if level == mpolicy.UsersOff {
		release, err := hold()
		if err != nil {
			return err
		}
		defer release()
		return mpolicy.ForgetUsers(dir)
	}
	if level != mpolicy.UsersOrdinary && level != mpolicy.UsersAdmins {
		return errors.New("say off, ordinary or administrators")
	}
	ca := mpolicy.PresentCA(dir)
	if ca == nil {
		return mpolicy.ErrNoMothership
	}
	if !users.HasOwnAdmin() {
		return ErrNoOwnAdmin
	}
	was, err := mpolicy.LoadUsers(dir)
	if err == nil && was != nil { // a damaged file is off
		if !bytes.Equal(was.CA, ca) {
			return ErrOnForOther
		}
		release, err := hold()
		if err != nil {
			return err
		}
		defer release()
		still, err := mpolicy.SetUsersLevel(dir, was, level)
		if err == nil && !still {
			err = errChanged
		}
		return err
	}
	if !mpolicy.SameFingerprint(ca, fingerprint) {
		return ErrFingerprint
	}
	if helper == "" {
		helper = DefaultHelper
	}
	seed, public, err := newPair(helper)
	if err != nil {
		return err
	}
	u, err := mpolicy.NewUsers(level, ca, seed, public)
	if err != nil {
		return err
	}
	release, err := hold()
	if err != nil {
		return err
	}
	defer release()
	// a list for an earlier key, if one was left
	if err := masterkey.Put(filepath.Join(dir, mpolicy.UsersBlock), nil); err != nil {
		return err
	}
	return mpolicy.SaveUsers(dir, u)
}

// Set is Switch for the page; the keeper follows at once.
func (k *Keeper) Set(level, fingerprint string, hold func() (release func(), err error)) error {
	err := Switch(k.Dir, k.helper(), k.Users, level, fingerprint, hold)
	k.Look()
	return err
}
