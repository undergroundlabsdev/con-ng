// SPDX-License-Identifier: GPL-2.0-only

package uplink

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/msock"
	"con-ng/console/internal/pushed"
)

// usersService answers as the console service does to policy, users-state and users.
type usersService struct {
	path string
	mu   sync.Mutex
	key  *link.Msg // nil: a service of before
	mark string
	say  string // to a list; "" takes it
	got  [][]byte
	n    int // users-state asked
	wait chan struct{}
}

func (s *usersService) set(mark string, k *link.Msg, say string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mark, s.key, s.say = mark, k, say
}

func newUsersService(t *testing.T) *usersService {
	dir, err := os.MkdirTemp("", "msock")
	if err != nil {
		t.Fatal(err)
	}
	s := &usersService{path: filepath.Join(dir, "m.sock")}
	l, err := net.Listen("unix", s.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close(); os.RemoveAll(dir) })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *usersService) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	line, _ := br.ReadBytes('\n')
	var req msock.Request
	json.Unmarshal(line, &req)
	s.mu.Lock()
	r, say, wait := msock.Reply{OK: true}, s.say, s.wait
	switch req.Op {
	case "policy":
		p := mpolicy.Closed()
		r.Policy, r.SystemsSet = &p, "none"
		r.UsersMark = s.mark
	case "users-state":
		s.n++
		r.UsersMark, r.UsersKey = s.mark, s.key
		if s.key == nil {
			r = msock.Reply{Error: "unknown request"}
		}
	}
	s.mu.Unlock()
	if req.Op == "users" {
		if say == link.Busy { // before a byte is read
			r = msock.Reply{Error: say}
		} else {
			list, _ := br.ReadBytes('\n')
			if wait != nil {
				<-wait
			}
			s.mu.Lock()
			s.got = append(s.got, list)
			s.mu.Unlock()
			if say != "" {
				r = msock.Reply{Error: say}
			}
		}
	}
	b, _ := json.Marshal(r)
	c.Write(append(b, '\n'))
}

func startUsers(t *testing.T, s *usersService, can string) *asking {
	t.Helper()
	return startLinkedCan(t, newClock(0), s.path, can, func(c *config) { c.askPolicy = true })
}

func (x *asking) sendUsers(line []byte) error {
	c, err := link.Open(x.l.sess, link.Header{Type: "db", Kind: link.DBKindUsers})
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(wait))
	go c.Write(line)
	return link.ReadAnswer(c)
}

func refusedFor(err error) string {
	var ref *link.RefusedError
	if errors.As(err, &ref) {
		return ref.Reason
	}
	return fmt.Sprint(err)
}

func TestUsersKeyTold(t *testing.T) {
	s := newUsersService(t)
	off := link.UsersKey{}.Msg()
	on := link.UsersKey{On: true, Key: []byte{1, 2, 3}, Users: 200, Bytes: 131072}.Msg()
	s.set("a", &off, "")
	x := startUsers(t, s, "systems usb users")
	if !link.Can(strings.Join(x.l.hello.Hello.Can, " "), link.CanUsers) {
		t.Errorf("the hello's words: %v", x.l.hello.Hello.Can)
	}
	if m := nextOp(t, x.ms, link.OpUsersKey); m.On == nil || *m.On {
		t.Errorf("%+v", m)
	}
	s.set("b", &on, "")
	m := nextOp(t, x.ms, link.OpUsersKey)
	if k, err := link.ReadUsersKey(m); err != nil || !bytes.Equal(k.Key, []byte{1, 2, 3}) {
		t.Errorf("%+v %v", k, err)
	}
	noOp(t, x.ms, link.OpUsersKey, 300*time.Millisecond) // nothing new, though asked at each look

	// A list goes on as it came, and the answer comes back; after it mothership hears what the unit has.
	for _, want := range []string{"", pushed.ErrOlder.Error(), "not stored", link.Busy} {
		s.set("b", &on, want)
		line := append(link.EncodeUsers(bytes.Repeat([]byte{7}, 9000)), '\n')
		err := x.sendUsers(line)
		if want == "" && err != nil || want != "" && refusedFor(err) != want {
			t.Errorf("%q: %v", want, err)
		}
		if want != link.Busy {
			s.mu.Lock()
			if !bytes.Equal(s.got[len(s.got)-1], line) {
				t.Error("not as it came")
			}
			s.mu.Unlock()
		}
		nextOp(t, x.ms, link.OpUsersKey)
	}
	// The longest there is, one that is longer, and one without an end.
	s.set("b", &on, "")
	most := pushed.MostList
	if os.Getenv("CON_UPLINK_RIG") != "" { // the Opengear's, which takes less (console-c/src/pushed.h)
		most = 128 << 10
	}
	if err := x.sendUsers(append(link.EncodeUsers(make([]byte, most+pushed.Overhead)), '\n')); err != nil {
		t.Errorf("the longest: %v", err)
	}
	if err := x.sendUsers([]byte(strings.Repeat("A", maxUsersLine) + "\n")); refusedFor(err) != pushed.ErrLength.Error() {
		t.Errorf("a longer one: %v", err)
	}
	// It is the same link.
	x.send(t, link.Msg{Op: "renew-now"})
	nextOp(t, x.ms, "renew")
}

// One list at a time, and a database goes beside it.
func TestUsersOneAtATime(t *testing.T) {
	s := newUsersService(t)
	off := link.UsersKey{}.Msg()
	s.set("a", &off, "")
	s.wait = make(chan struct{})
	x := startUsers(t, s, "users")
	line := append(link.EncodeUsers([]byte("abc")), '\n')
	first := make(chan error, 1)
	c, err := link.Open(x.l.sess, link.Header{Type: "db", Kind: link.DBKindUsers})
	if err != nil {
		t.Fatal(err)
	}
	c.Write(line)
	go func() { first <- link.ReadAnswer(c) }()
	if err := x.sendUsers(line); refusedFor(err) != link.Busy {
		t.Errorf("a second: %v", err)
	}
	d, err := link.Open(x.l.sess, link.Header{Type: "db"})
	if err != nil {
		t.Errorf("a database meanwhile: %v", err)
	} else {
		io.WriteString(d, "x\n")
		if got := refusedFor(link.ReadAnswer(d)); !strings.HasPrefix(got, "unreadable") {
			t.Errorf("a database meanwhile: %s", got)
		}
	}
	close(s.wait)
	if err := <-first; err != nil {
		t.Errorf("the first: %v", err)
	}
}

// To a mothership that does not say the word nothing is told, and from it nothing is taken; and a
// service that does not know the users says no word.
func TestUsersOnlyToThoseThatKnow(t *testing.T) {
	s := newUsersService(t)
	off := link.UsersKey{}.Msg()
	s.set("a", &off, "")
	x := startUsers(t, s, "systems usb")
	noOp(t, x.ms, link.OpUsersKey, 300*time.Millisecond)
	if err := x.sendUsers([]byte(`{"users":"` + base64.StdEncoding.EncodeToString([]byte("abc")) + `"}` + "\n")); refusedFor(err) != "unknown database kind" {
		t.Errorf("%v", err)
	}
	s2 := newUsersService(t)
	x = startUsers(t, s2, "systems usb users")
	if link.Can(strings.Join(x.l.hello.Hello.Can, " "), link.CanUsers) {
		t.Error("the word, for a service of before")
	}
	noOp(t, x.ms, link.OpUsersKey, 300*time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.n != 0 || len(s.got) != 0 {
		t.Errorf("asked %d, given %d", s.n, len(s.got))
	}
}
