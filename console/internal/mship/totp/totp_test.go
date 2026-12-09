// SPDX-License-Identifier: GPL-2.0-only

package totp

import (
	"strings"
	"testing"
	"time"
)

var rfcSecret = []byte("12345678901234567890")

func TestRFC6238Vectors(t *testing.T) {
	for _, v := range []struct {
		unix int64
		code string
	}{{59, "287082"}, {1111111109, "081804"}, {1234567890, "005924"}, {2000000000, "279037"}} {
		if got := Code(rfcSecret, time.Unix(v.unix, 0)); got != v.code {
			t.Errorf("T=%d: got %s, want %s", v.unix, got, v.code)
		}
	}
}

func TestNewSecret(t *testing.T) {
	a, err := NewSecret()
	if err != nil || len(a) != 20 {
		t.Fatalf("NewSecret: %v len %d", err, len(a))
	}
	b, _ := NewSecret()
	if string(a) == string(b) {
		t.Fatal("two secrets equal")
	}
}

func TestVerifyWindow(t *testing.T) {
	now := time.Unix(1111111109, 0)
	for _, d := range []time.Duration{0, -30 * time.Second, 30 * time.Second} {
		code := Code(rfcSecret, now.Add(d))
		if _, ok := Verify(rfcSecret, code, now, 0); !ok {
			t.Errorf("offset %v rejected", d)
		}
	}
	for _, d := range []time.Duration{-61 * time.Second, 61 * time.Second} {
		code := Code(rfcSecret, now.Add(d))
		if _, ok := Verify(rfcSecret, code, now, 0); ok {
			t.Errorf("offset %v accepted", d)
		}
	}
}

func TestVerifyNoReuse(t *testing.T) {
	now := time.Unix(1111111109, 0)
	code := Code(rfcSecret, now)
	step, ok := Verify(rfcSecret, code, now, 0)
	if !ok || step != 1111111109/30 {
		t.Fatalf("first: %d %v", step, ok)
	}
	if _, ok := Verify(rfcSecret, code, now, step); ok {
		t.Fatal("code accepted twice")
	}
	// an older step's code is refused once a later one was used
	old := Code(rfcSecret, now.Add(-30*time.Second))
	if _, ok := Verify(rfcSecret, old, now, step); ok {
		t.Fatal("older step accepted")
	}
}

func TestVerifyMalformed(t *testing.T) {
	now := time.Unix(1111111109, 0)
	code := Code(rfcSecret, now)
	if _, ok := Verify(rfcSecret, " "+code+" ", now, 0); !ok {
		t.Error("trimmed code rejected")
	}
	for _, c := range []string{"", code[:5], code + "0", "12345a", "０８１８０４", "+81804", code[:3] + " " + code[3:]} {
		if _, ok := Verify(rfcSecret, c, now, 0); ok {
			t.Errorf("%q accepted", c)
		}
	}
}

func TestURI(t *testing.T) {
	got := URI("Con NG", "ann@example.org", rfcSecret)
	want := "otpauth://totp/Con%20NG:ann@example.org?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Con+NG&algorithm=SHA1&digits=6&period=30"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if strings.Contains(URI("a", "b", rfcSecret), "=") && strings.Contains(URI("a", "b", rfcSecret), "==") {
		t.Error("padding present")
	}
}

// A colon in the issuer or the account would end the label early.
func TestTOTPURIEscapes(t *testing.T) {
	got := URI("a:b", "c:d", rfcSecret)
	if !strings.HasPrefix(got, "otpauth://totp/a%3Ab:c%3Ad?") || !strings.Contains(got, "&issuer=a%3Ab&") {
		t.Errorf("got %s", got)
	}
}
