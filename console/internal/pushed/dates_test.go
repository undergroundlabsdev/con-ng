// SPDX-License-Identifier: GPL-2.0-only

package pushed

import (
	"testing"
	"time"

	"con-ng/console/internal/mship/ca"
)

// A unit's clock may be anything after a start without a network: the dates in the CA's certificate
// are not asked for, neither when they are over nor when they have not begun.
func TestNoDatesAsked(t *testing.T) {
	seed, public, err := NewPair()
	if err != nil {
		t.Fatal(err)
	}
	list, err := (List{Mothership: "central", Made: "2026-12-25T20:00:00Z"}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	for _, year := range []int{1950, 2040} {
		c, err := ca.Create(t.TempDir(), time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		if now := time.Now(); now.After(c.Cert().NotBefore) && now.Before(c.Cert().NotAfter) {
			t.Fatalf("%d: the certificate is valid now", year)
		}
		b, err := Seal(c, public, Header{Generation: 1, Position: 1, Run: [16]byte{1}}, list)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Open(c.Cert(), seed, b, nil); err != nil {
			t.Errorf("%d: %v", year, err)
		}
	}
}
