// SPDX-License-Identifier: GPL-2.0-only

package screens

import (
	"context"
	"crypto/sha512"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/systems"
)

// viewer is a browser's side of VNC that keeps nothing.
type viewer struct {
	in  chan []byte
	got atomic.Int64
}

func (v *viewer) Send(_ context.Context, text bool, b []byte) error {
	if !text {
		v.got.Add(int64(len(b)))
	}
	return nil
}

func (v *viewer) Recv(ctx context.Context) (bool, []byte, error) {
	select {
	case b := <-v.in:
		return false, b, nil
	case <-ctx.Done():
		return false, nil, ctx.Err()
	}
}

func (v *viewer) Close(string) {}

// TestWithTheProgram opens four screens by the unit's own con-devtls, for tests/emu_screens.sh: only
// with CON_NG_SCREENS_TEST="SOCKET HOST PORT vnc|rdp". It waits for the script (a file) at each step, which
// looks at the memory meanwhile.
func TestWithTheProgram(t *testing.T) {
	f := strings.Fields(os.Getenv("CON_NG_SCREENS_TEST"))
	if len(f) != 4 {
		t.Skip("only in emulation: tests/emu_screens.sh")
	}
	port := 0
	fmt.Sscan(f[2], &port)
	store, err := systems.OpenMarked(t.TempDir(), func(by, text string, m audit.Mark) {})
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{Dialler: &Dialler{Socket: f[0], Wait: 30 * time.Second}, Store: store, Rate: &Rate{PerSecond: 4 << 20}, MaxRDP: 4,
		Event: func(who, from, what string, m audit.Mark) { fmt.Println("EVENT", what) },
		Alert: func(n int, label, text string) { fmt.Println("ALERT", text) }}
	defer m.Stop()
	step := func(name string) {
		fmt.Println("STEP", name)
		for i := 0; i < 1200; i++ {
			if os.Remove("/run/t/"+name) == nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("the script did not go on after " + name)
	}
	step("0")
	for n := 101; n <= 104; n++ {
		def := systems.Def{N: n, Name: fmt.Sprintf("Machine-%d", n), Host: f[1], TCPPort: port, Protocol: f[3], SSHOff: true, Screen: &systems.Screen{}}
		if f[3] == systems.RDP {
			def.Screen.User = "op"
		}
		if err := store.Set(def, "admin"); err != nil {
			t.Fatal(err)
		}
		def, _ = store.Def(n)
		if n == 101 {
			// Not a device of its own: con-devtls refuses the unit's addresses.
			own := def
			own.Host = "127.0.0.1"
			_, err := m.Dialler.Probe(t.Context(), own, "new")
			var de *DeviceError
			if !errors.As(err, &de) {
				t.Errorf("a loopback address: %v", err)
			}
			fmt.Println("LOOPBACK", err)
		}
		if n > 101 {
			time.Sleep(11 * time.Second) // con-devtls looks at a device once in 10 s
		}
		offer, err := m.Dialler.Probe(t.Context(), def, "new")
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("OFFER", offer.Sec, offer.Ver, offer.TLS)
		a := systems.Accepted{Sec: "x509-none", TLS: "new", Cert: &systems.Cert{SHA384: fmt.Sprintf("%x", sha512.Sum384(offer.Cert)), TLS: offer.Ver, At: "2026-12-25"}}
		if f[3] == systems.RDP {
			if len(offer.Sec) != 1 || offer.Sec[0] != "nla" {
				t.Fatal("not nla")
			}
			a.Sec = "nla"
			if n == 104 { // for the time without the login: this server does either
				a.Sec = "tls"
			}
		}
		if err := store.AcceptScreen(n, def.Place(), a, "admin"); err != nil {
			t.Fatal(err)
		}
		def, _ = store.Def(n)
		name := fmt.Sprintf("person-%d", n/103)
		began := time.Now()
		s, err := m.Open(t.Context(), Person{Name: name, Session: name, Still: func(int) (auth.Level, string) { return auth.Use, "" }}, n, Request{User: "op", Typed: true, Password: []byte("Rdp-Pass-1"), For: m.Shown(def)})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("OPENED after", time.Since(began).Round(time.Millisecond))
		if _, err := m.Attach(n, s.ID, name); err != nil {
			t.Fatal(err)
		}
		v := &viewer{in: make(chan []byte, 8)}
		go func() { fmt.Println("ENDED", s.Serve(context.Background(), v)) }()
		if f[3] == systems.RDP {
			v.in <- []byte("\x03\x00\x00\x08join")
		} else {
			v.in <- []byte("RFB 003.008\n")
			v.in <- []byte{1}
			v.in <- []byte{1}
			v.in <- []byte{3, 0, 0, 0, 0, 0, 2, 128, 1, 224}
		}
		for i := 0; v.got.Load() < 3<<20; i++ {
			if i == 1200 {
				t.Fatalf("%d bytes of the screen in a minute", v.got.Load())
			}
			time.Sleep(50 * time.Millisecond)
		}
		step(fmt.Sprint(n - 100))
	}
}
