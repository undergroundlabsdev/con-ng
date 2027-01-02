// SPDX-License-Identifier: GPL-2.0-only

package msock

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/pushed"
)

type taker struct {
	mu    sync.Mutex
	key   link.Msg
	n     int
	took  [][]byte
	hold  chan struct{} // not nil: Take waits for it
	ended int           // by the link's end
	err   error
}

func (k *taker) Key() link.Msg { k.mu.Lock(); defer k.mu.Unlock(); return k.key }
func (k *taker) Begin() (func(), bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.n == 2 {
		return nil, false
	}
	k.n++
	return func() { k.mu.Lock(); k.n--; k.mu.Unlock() }, true
}
func (k *taker) Take(ctx context.Context, b []byte) error {
	if k.hold != nil {
		select {
		case <-k.hold:
		case <-ctx.Done():
			k.mu.Lock()
			k.ended++
			k.mu.Unlock()
			return errors.New("ended")
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.took = append(k.took, bytes.Clone(b))
	return k.err
}

func (k *taker) count() (n, took, ended int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.n, len(k.took), k.ended
}

// sendList sends a list as con-uplink does.
func (f *fixture) sendList(t *testing.T, line string) (net.Conn, func() string) {
	t.Helper()
	c, err := net.Dial("unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	fmt.Fprint(c, `{"op":"users"}`+"\n")
	go fmt.Fprint(c, line) // refused in the middle, the rest is not taken
	return c, func() string {
		c.SetReadDeadline(time.Now().Add(20 * time.Second))
		b := make([]byte, 1024)
		n, _ := c.Read(b)
		return string(b[:n])
	}
}

func TestUsers(t *testing.T) {
	k := &taker{key: link.UsersKey{}.Msg()}
	f := setupWith(t, func(s *Server) { s.PushedUsers = k })
	r := f.do(t, Request{Op: "users-state"})
	if !r.OK || r.UsersKey == nil || r.UsersKey.Op != "users-key" || *r.UsersKey.On {
		t.Errorf("%+v", r)
	}
	mark := f.do(t, Request{Op: "policy"}).UsersMark
	if mark == "" || mark != r.UsersMark {
		t.Errorf("the marks %q %q", mark, r.UsersMark)
	}
	k.mu.Lock()
	k.key = link.UsersKey{On: true, Key: []byte{1, 2, 3}, Users: 200, Bytes: 131072}.Msg()
	k.mu.Unlock()
	r = f.do(t, Request{Op: "users-state"})
	if u, err := link.ReadUsersKey(*r.UsersKey); err != nil || !u.On || len(u.Key) != 3 {
		t.Errorf("%+v %v", u, err)
	}
	if now := f.do(t, Request{Op: "policy"}).UsersMark; now == mark || now != r.UsersMark {
		t.Error("the mark did not change with it")
	}
	block := bytes.Repeat([]byte{0, 255, 7}, 5000)
	line := string(link.EncodeUsers(block)) + "\n"
	if _, got := f.sendList(t, line); got() != `{"ok":true}`+"\n" || !bytes.Equal(k.took[0], block) {
		t.Error("the list did not go on as it came")
	}
	k.mu.Lock()
	k.err = pushed.ErrOlder
	k.mu.Unlock()
	if _, got := f.sendList(t, line); !strings.Contains(got(), `"older than the list in use"`) {
		t.Error("the reason")
	}
	// The longest goes through; what is no list, or longer, does not reach who checks it.
	k.mu.Lock()
	k.err, k.took = nil, nil
	k.mu.Unlock()
	if _, got := f.sendList(t, string(link.EncodeUsers(make([]byte, pushed.MostList+pushed.Overhead)))+"\n"); !strings.Contains(got(), "true") {
		t.Error("the longest")
	}
	for _, bad := range []string{"\n", "{}\n", `{"users":""}x` + "\n", `{"users":"%%%%"}` + "\n", `{"users":"AA\n"}` + "\n", `{"other":"AAAA"}` + "\n",
		`{"users":"` + strings.Repeat("A", MaxUsersLine) + `"}` + "\n"} {
		if _, got := f.sendList(t, bad); !strings.Contains(got(), "not a list of users") {
			t.Errorf("%.40q", bad)
		}
	}
	if _, n, _ := k.count(); n != 1 {
		t.Errorf("%d reached it", n)
	}
	// (a place is given back just after the answer went out)
	n, _, _ := k.count()
	for end := time.Now().Add(5 * time.Second); n != 0 && time.Now().Before(end); n, _, _ = k.count() {
		time.Sleep(time.Millisecond)
	}
	if n != 0 {
		t.Errorf("%d places still taken", n)
	}
}

// One at work and one held; a third is told busy at once. The link's end lets a held one go.
func TestUsersBusy(t *testing.T) {
	k := &taker{key: link.UsersKey{}.Msg(), hold: make(chan struct{})}
	f := setupWith(t, func(s *Server) { s.PushedUsers = k })
	line := `{"users":"` + base64.StdEncoding.EncodeToString([]byte("abc")) + `"}` + "\n"
	places := func(want int) {
		t.Helper()
		for i := 0; ; i++ {
			if n, _, _ := k.count(); n == want {
				return
			} else if i > 500 {
				t.Fatalf("%d places, want %d", n, want)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	_, one := f.sendList(t, line)
	places(1)
	held, _ := f.sendList(t, line)
	places(2)
	if _, three := f.sendList(t, ""); !strings.Contains(three(), `"error":"busy"`) {
		t.Error("a third")
	}
	time.Sleep(50 * time.Millisecond)
	held.Close()
	places(1)
	close(k.hold)
	if !strings.Contains(one(), `"ok":true`) {
		t.Error("the first")
	}
	if _, took, ended := k.count(); took != 1 || ended != 1 {
		t.Errorf("taken %d, ended %d", took, ended)
	}
}

// Without the part (nil), nothing is said of it.
func TestUsersNone(t *testing.T) {
	f := setup(t)
	if r := f.do(t, Request{Op: "policy"}); r.UsersMark != "" || r.UsersKey != nil {
		t.Errorf("%+v", r)
	}
	if r := f.do(t, Request{Op: "users-state"}); r.OK {
		t.Errorf("%+v", r)
	}
	if _, got := f.sendList(t, ""); !strings.Contains(got(), "takes no users") {
		t.Error("a list")
	}
}
