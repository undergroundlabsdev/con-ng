// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"testing"
	"time"
)

func TestChangeRate(t *testing.T) {
	now := time.Unix(1e9, 0)
	c := ChangeRate{Now: func() time.Time { return now }}
	for i := range OwnChanges {
		if c.Full("bob") || !c.Take("bob") {
			t.Fatalf("change %d held off", i+1)
		}
		now = now.Add(time.Minute)
	}
	if !c.Full("bob") || c.Take("bob") {
		t.Error("one more than the limit")
	}
	if c.Full("eve") || !c.Take("eve") {
		t.Error("another user is held off")
	}
	c.Give("bob")
	if !c.Take("bob") || c.Take("bob") {
		t.Error("one given back is one more")
	}
	now = now.Add(ownWindow - 5*time.Minute) // the first is over
	if !c.Take("bob") || c.Take("bob") {
		t.Error("one is over: one more")
	}
	now = now.Add(2 * ownWindow)
	c.Take("bob")
	if len(c.m) != 1 {
		t.Errorf("%d users remembered", len(c.m))
	}
}
