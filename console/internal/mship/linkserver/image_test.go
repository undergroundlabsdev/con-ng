// SPDX-License-Identifier: GPL-2.0-only

package linkserver

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"con-ng/console/internal/mship/link"
)

func took(n int) link.Frame {
	return link.Frame{Kind: link.FrameTaken, Data: binary.BigEndian.AppendUint32(nil, uint32(n))}
}

// updateUnit is a unit that takes updates; take serves the streams image that it accepts.
func (e *env) updateUnit(take func(h link.Header, c net.Conn)) (*unit, string) {
	e.t.Helper()
	u := e.connect(e.enrol("unit-1"))
	h := hello("SLC16", "b1")
	h.Hello.Can, h.Hello.Takes = []string{"control", "port", link.CanUpdate}, "slc"
	u.send(h)
	u.mustRead("db")
	id := e.deviceID("unit-1")
	eventually(e.t, "online", func() bool { return e.reg.Live(id).Online })
	go func() {
		for {
			c, h, err := link.Accept(u.sess)
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if h.Type != "image" || h.Job != "job" {
					link.Answer(c, "no such job here")
					return
				}
				link.Answer(c, "")
				take(h, c)
			}()
		}
	}()
	return u, id
}

func TestSendImage(t *testing.T) {
	e := setup(t, true, wait)
	image := bytes.Repeat([]byte("con-ng"), 50000) // 300000 bytes
	got, most := make(chan []byte, 1), 0
	_, id := e.updateUnit(func(h link.Header, c net.Conn) {
		var all []byte
		unsaid := 0
		for {
			f, err := link.ReadFrame(c)
			if err != nil {
				return
			}
			if f.Kind == link.FrameDone {
				got <- all
				link.WriteFrame(c, took(unsaid))
				link.WriteFrame(c, link.Frame{Kind: link.FrameDone})
				return
			}
			all = append(all, f.Data...)
			unsaid += len(f.Data)
			most = max(most, unsaid)
			if unsaid == link.Unsaid { // only then: it must have waited
				time.Sleep(5 * time.Millisecond)
				link.WriteFrame(c, took(unsaid))
				unsaid = 0
			}
		}
	})
	var said []int64
	err := e.srv.SendImage(id, "job", "kernel", bytes.NewReader(image), int64(len(image)), func(n int64) { said = append(said, n) })
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(<-got, image) || most != link.Unsaid || !slices.IsSorted(said) || said[len(said)-1] != int64(len(image)) {
		t.Errorf("most %d, %v", most, said)
	}
	var no *link.RefusedError
	if err := e.srv.SendImage(id, "other", "kernel", bytes.NewReader(image), 5, nil); !errors.As(err, &no) || no.Reason != "no such job here" {
		t.Errorf("another job: %v", err)
	}
	if err := e.srv.SendImage(id, "job", "kernel", bytes.NewReader(image), int64(len(image))+1, nil); err == nil {
		t.Error("a file that is too short")
	}
	if err := e.srv.SendImage("nobody", "job", "kernel", bytes.NewReader(image), 5, nil); !errors.Is(err, ErrNoLink) {
		t.Error(err)
	}
}

func TestSendImageGoesWrong(t *testing.T) {
	stall, last := imageStall, imageLast
	imageStall, imageLast = 200*time.Millisecond, 400*time.Millisecond
	t.Cleanup(func() { imageStall, imageLast = stall, last })
	image := make([]byte, 200000)
	for name, c := range map[string]struct {
		take func(h link.Header, c net.Conn)
		want string
		no   bool
	}{
		"refused": {func(_ link.Header, c net.Conn) {
			link.ReadFrame(c)
			link.WriteFrame(c, link.Frame{Kind: link.FrameEnd, Data: []byte("no room")})
			io.Copy(io.Discard, c)
		}, "no room", true},
		"closed": {func(_ link.Header, c net.Conn) { link.ReadFrame(c) }, "ended before", false},
		"silent": {func(_ link.Header, c net.Conn) { io.Copy(io.Discard, c) }, "in time", false},
		"nothing taken, on and on": {func(_ link.Header, c net.Conn) {
			go io.Copy(io.Discard, c)
			for link.WriteFrame(c, took(0)) == nil {
				time.Sleep(20 * time.Millisecond)
			}
		}, "in time", false},
		"done too soon": {func(_ link.Header, c net.Conn) {
			link.WriteFrame(c, link.Frame{Kind: link.FrameDone})
			io.Copy(io.Discard, c)
		}, "before it had it all", false},
		"too many": {func(_ link.Header, c net.Conn) { link.WriteFrame(c, took(1<<30)); io.Copy(io.Discard, c) }, "more of the image", false},
		"a login": {func(_ link.Header, c net.Conn) {
			link.WriteFrame(c, link.Frame{Kind: link.FrameLogin})
			io.Copy(io.Discard, c)
		}, "kind 5", false},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t, true, wait)
			_, id := e.updateUnit(c.take)
			err := e.srv.SendImage(id, "job", "kernel", bytes.NewReader(image), int64(len(image)), nil)
			var no *link.RefusedError
			if err == nil || !strings.Contains(err.Error(), c.want) || errors.As(err, &no) != c.no {
				t.Errorf("%v", err)
			}
			if !e.reg.Live(id).Online {
				t.Error("the link went with it")
			}
		})
	}
}

// The word is needed to offer and to start, not to ask and to drop.
func TestUpdateWord(t *testing.T) {
	e := setup(t, true, wait)
	type said struct {
		id string
		u  link.Update
	}
	states := make(chan said, 4)
	e.srv.Updated = func(id string, u link.Update) { states <- said{id, u} }
	u, id := e.updateUnit(func(link.Header, net.Conn) {})
	u.answerRequests(func(m link.Msg) (link.Msg, bool) { return link.Msg{ID: m.ID, Op: m.Op, OK: true}, true })
	u.send(link.Msg{Op: "update-state"}) // of nothing
	u.send(link.Msg{Op: "update-state", Update: &link.Update{Job: "job", State: link.UpdateReady}})
	if s := <-states; s.id != id || s.u.State != link.UpdateReady {
		t.Errorf("%+v", s)
	}
	ask := func(op string) error {
		_, err := e.srv.Control(id, link.Msg{Op: op, Update: &link.Update{Job: "job"}})
		return err
	}
	for _, op := range []string{"update", "update-start", "update-ask", "update-drop"} {
		if err := ask(op); err != nil {
			t.Errorf("%s: %v", op, err)
		}
	}
	u.send(link.Msg{Op: "can"})
	eventually(t, "the word gone", func() bool { return errors.Is(ask("update"), ErrNotOffered) })
	if err := ask("update-start"); !errors.Is(err, ErrNotOffered) {
		t.Errorf("start: %v", err)
	}
	if err := e.srv.SendImage(id, "job", "kernel", bytes.NewReader(nil), 5, nil); !errors.Is(err, ErrNotOffered) {
		t.Errorf("image: %v", err)
	}
	if err := errors.Join(ask("update-ask"), ask("update-drop")); err != nil {
		t.Errorf("ask and drop: %v", err)
	}
	// A unit of before knows none of it, and is not asked.
	_, old := e.portUnit("unit-2", "control", "port", "manage")
	if _, err := e.srv.Control(old, link.Msg{Op: "update-ask", Update: &link.Update{Job: "job"}}); !errors.Is(err, ErrNotOffered) {
		t.Errorf("a unit of before: %v", err)
	}
}

// A unit takes one image at a time, and may still be at the end of the last one when the next comes: that is
// no refusal, unless it lasts.
func TestSendImageToABusyUnit(t *testing.T) {
	e := setup(t, true, wait)
	u := e.connect(e.enrol("unit-1"))
	h := hello("SLC16", "b1")
	h.Hello.Can, h.Hello.Takes = []string{"control", "port", link.CanUpdate}, "slc"
	u.send(h)
	u.mustRead("db")
	id := e.deviceID("unit-1")
	eventually(t, "online", func() bool { return e.reg.Live(id).Online })
	var busy atomic.Int32
	busy.Store(2)
	go func() {
		for {
			c, _, err := link.Accept(u.sess)
			if err != nil {
				return
			}
			if busy.Add(-1) >= 0 {
				link.Answer(c, link.Busy)
				continue
			}
			go func() {
				defer c.Close()
				link.Answer(c, "")
				n := 0
				for {
					f, err := link.ReadFrame(c)
					if err != nil {
						return
					}
					if n += len(f.Data); f.Kind == link.FrameDone {
						link.WriteFrame(c, took(n))
						link.WriteFrame(c, link.Frame{Kind: link.FrameDone})
						return
					}
				}
			}()
		}
	}()
	if err := e.srv.SendImage(id, "job", "rootfs", strings.NewReader("data"), 4, func(int64) {}); err != nil {
		t.Error(err)
	}
	was := imageBusy
	imageBusy = 300 * time.Millisecond
	defer func() { imageBusy = was }()
	busy.Store(1000)
	var no *link.RefusedError
	if err := e.srv.SendImage(id, "job", "rootfs", strings.NewReader("data"), 4, nil); !errors.As(err, &no) || no.Reason != link.Busy {
		t.Errorf("for good: %v", err)
	}
}
