// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"testing"
	"time"
)

// A look at a session does not keep it alive.
func TestPeek(t *testing.T) {
	ss := NewSessions(time.Hour)
	now := time.Now()
	ss.now = func() time.Time { return now }
	tok, err := ss.New("ann", "stamp")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(50 * time.Minute)
	if u, stamp, ok := ss.Peek(tok); !ok || u != "ann" || stamp != "stamp" {
		t.Errorf("%q %q %v", u, stamp, ok)
	}
	now = now.Add(20 * time.Minute)
	if _, _, ok := ss.Peek(tok); ok {
		t.Error("the session was kept alive")
	}
}
