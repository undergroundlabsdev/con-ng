// SPDX-License-Identifier: GPL-2.0-only

package attach

import (
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"con-ng/console/internal/auth"
)

func list(id string, number int, level string) *auth.Pushed {
	return &auth.Pushed{From: "central", Users: []auth.PushedUser{{ID: strings.Repeat(id, 32), Number: number, Name: "tester", Level: level}},
		Most: func() (auth.Level, auth.Level) { return auth.Use, auth.None }}
}

// The account a connection has must be that of the person who has the name now: by its uid at the
// start, by the uid and the permanent id while it lasts.
func TestAnotherPersonOfTheName(t *testing.T) {
	f := setup(t)
	users := f.srv.Users
	var uid atomic.Uint32
	uid.Store(auth.FirstUID)
	f.srv.PeerUID = func(net.Conn) (uint32, error) { return uid.Load(), nil }
	if err := users.SetPassword("admin1", "irrelevant here", auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	in := func() net.Conn {
		t.Helper()
		c, _, err := Dial(f.path, 1)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	out := func(what string) {
		t.Helper()
		if c, _, err := Dial(f.path, 1); err == nil {
			c.Close()
			t.Errorf("%s: let in", what)
		}
	}
	cut := func(c net.Conn, what string) {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 4096)
		for {
			if _, err := c.Read(buf); err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					t.Errorf("%s: the session goes on", what)
				}
				c.Close()
				return
			}
		}
	}
	c := in()
	users.SetPushed(list("a", 5, auth.LevelOperator)) // the unit's own is there: nothing changes
	time.Sleep(150 * time.Millisecond)
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal("the unit's own user was cut off")
	}
	if err := users.Delete("tester"); err != nil {
		t.Fatal(err)
	}
	cut(c, "the unit's own user removed, mothership's of the name there")
	out("with the account of the one who was removed")
	uid.Store(auth.PushedUID + 5)
	c = in()
	users.SetPushed(list("b", 5, auth.LevelOperator))
	cut(c, "the same name and number, another person")
	c = in()
	users.SetPushed(list("b", 6, auth.LevelOperator))
	cut(c, "another number")
	out("with the former number")
	uid.Store(auth.PushedUID + 6)
	c = in()
	users.SetPushed(list("b", 6, auth.LevelViewer))
	cut(c, "only to watch now")
	c = in()
	users.SetPushed(nil)
	cut(c, "switched off")
}
