// SPDX-License-Identifier: GPL-2.0-only

package auth

import "time"

// loneAfter is how long after a login its cookie may come without its key and mean nothing:
// the browser's other tabs have the new cookie at once, the key a moment later.
const loneAfter = 10 * time.Second

// Lone notes that a session's cookie came without its key (package guard): whose session it is,
// and whether this is the first time, to be told of. false for no session, or one that has just
// begun.
func (s *Sessions) Lone(token string) (user string, first bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	se, ok := s.m[token]
	if now := s.now(); !ok || se.lone || now.Sub(se.seen) > s.idle || now.Sub(se.began) > maxLife || now.Sub(se.began) < loneAfter {
		return "", false
	}
	se.lone = true
	return se.user, true
}
