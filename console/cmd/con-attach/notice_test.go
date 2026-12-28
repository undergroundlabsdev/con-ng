// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"context"
	"net"
	"os/user"
	"path/filepath"
	"testing"
	"time"

	"con-ng/console/internal/attach"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portset"
)

// The notice a person sees, end to end: the attach server's real reply for a defined system
// (named as its definition is) and for a serial port (its hub's name, as always).
func TestAttachNoticeFromServer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serial := hub.New("port-01", func() (port.Port, error) { return port.NewSim("dev"), nil })
	go serial.Run(ctx)
	set := portset.New([]*hub.Hub{serial})
	system := hub.New("system-101", func() (port.Port, error) { return port.NewSim("sys"), nil })
	go system.Run(ctx)
	if err := set.Add(101, system); err != nil {
		t.Fatal(err)
	}
	users, err := auth.OpenStore(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := users.SetPassword("tester", "irrelevant here", auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	me, _ := user.Current()
	_ = me
	srv := &attach.Server{Hubs: set, Users: users, HelloTimeout: time.Second,
		PeerUID: func(net.Conn) (uint32, error) { return auth.FirstUID, nil }, LookupUser: func(uint32) (string, error) { return "tester", nil },
		SystemName: func(n int) (string, bool) { return "LabCore", n == 101 }}
	path := filepath.Join(t.TempDir(), "a.sock")
	l, err := attach.Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go srv.Serve(l)
	for n, want := range map[int]string{
		101: "[NET-A: LabCore. To leave, close the connection (with ssh: Enter, then ~.)]\r\n",
		1:   "[port 1: port-01. To leave, close the connection (with ssh: Enter, then ~.)]\r\n",
	} {
		c, name, err := attach.Dial(path, n)
		if err != nil {
			t.Fatalf("%d: %v", n, err)
		}
		c.Close()
		if got := attachNotice(n, name, false); got != want {
			t.Errorf("%d: %q, want %q", n, got, want)
		}
	}
}
