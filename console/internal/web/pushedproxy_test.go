// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/proxy"
)

// Somebody from mothership keeps what he opened, until his password or he himself is another.
func TestHoldsOpeningFromMothership(t *testing.T) {
	f := setup(t)
	give := func(id, hash string) {
		f.srv.Users.SetPushed(&auth.Pushed{Users: []auth.PushedUser{{ID: strings.Repeat(id, 32), Number: 1, Name: "bea", Level: "operator", Hash: hash}},
			Most: func() (auth.Level, auth.Level) { return auth.Use, auth.Use }})
	}
	give("1", "$6$a$b")
	u, ok := f.srv.Users.Lookup("bea")
	if !ok {
		t.Fatal("no bea")
	}
	p := proxy.Person{User: "bea", Stamp: u.Stamp(), End: time.Now().Add(time.Hour)}
	if why := f.srv.HoldsOpening(p, 101); why != "" {
		t.Errorf("ended: %s", why)
	}
	for _, c := range [][2]string{{"1", "$6$a$c"}, {"2", "$6$a$b"}} {
		give(c[0], c[1])
		if why := f.srv.HoldsOpening(p, 101); why != "the password was changed" {
			t.Errorf("%v: %q", c, why)
		}
	}
}
