// SPDX-License-Identifier: GPL-2.0-only

package attach

import (
	"context"
	"io"
	"net"
	"os"
	"syscall"
	"testing"

	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portset"
)

// PEOPLE counts the systems that are open through a port of the unit, beside whoever is on a port.
func TestPeopleOpenings(t *testing.T) {
	n := 0
	h := hub.New("port-01", func() (port.Port, error) { return port.NewSim("one"), nil })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	s := &Server{Hubs: portset.New([]*hub.Hub{h}), Openings: func() int { return n }}
	asked := func() string {
		t.Helper()
		fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		var ends [2]net.Conn
		for i, fd := range fds {
			f := os.NewFile(uintptr(fd), "pair")
			if ends[i], err = net.FileConn(f); err != nil {
				t.Fatal(err)
			}
			f.Close()
		}
		defer ends[0].Close()
		s.people(ends[1])
		got, _ := io.ReadAll(ends[0])
		return string(got)
	}
	for _, c := range []struct {
		n    int
		want string
	}{{0, "OK 0\n"}, {3, "OK 3\n"}} {
		if n = c.n; asked() != c.want {
			t.Errorf("%d open: not %q", c.n, c.want)
		}
	}
	s.Openings = nil
	if got := asked(); got != "OK 0\n" {
		t.Errorf("a unit without: %q", got)
	}
}
