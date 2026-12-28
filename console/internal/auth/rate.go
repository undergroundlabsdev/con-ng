// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"sync"
	"time"
)

// The most changes of the own password a user makes within ownWindow: each costs a slow hash
// (or several, with former passwords to compare), a write of the users' file and a line of the
// activity record.
const (
	OwnChanges = 5
	ownWindow  = 10 * time.Minute
)

// ChangeRate counts each user's changes of the own password. An administrator's reset is not
// counted. The zero value is ready.
type ChangeRate struct {
	Now func() time.Time // nil: time.Now
	mu  sync.Mutex
	m   map[string][]time.Time
}

func (c *ChangeRate) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// recent is the user's changes within the window. Under c.mu.
func (c *ChangeRate) recent(name string, now time.Time) []time.Time {
	var kept []time.Time
	for _, t := range c.m[name] {
		if now.Sub(t) < ownWindow {
			kept = append(kept, t)
		}
	}
	return kept
}

// Full says whether the user has no change left now.
func (c *ChangeRate) Full(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.recent(name, c.now())) >= OwnChanges
}

// Take counts a change before its slow part, so that many at once cannot all get through;
// false: none is left. Give takes it back.
func (c *ChangeRate) Take(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for n := range c.m { // those whose window is over
		if r := c.recent(n, now); len(r) == 0 {
			delete(c.m, n)
		} else {
			c.m[n] = r
		}
	}
	if len(c.m[name]) >= OwnChanges {
		return false
	}
	if c.m == nil {
		c.m = map[string][]time.Time{}
	}
	c.m[name] = append(c.m[name], now)
	return true
}

// Give takes back the last Take of a change that was none: the current password was wrong.
func (c *ChangeRate) Give(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if v := c.m[name]; len(v) > 0 {
		c.m[name] = v[:len(v)-1]
	}
}
