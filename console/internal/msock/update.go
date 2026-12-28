// SPDX-License-Identifier: GPL-2.0-only

package msock

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"sync/atomic"
	"time"

	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
)

// The ops of a mothership's update of the unit (package mupdate):
//
//	update update              takes a job                                   (manage)
//	update-image kind update   {"ok":true}, then one image of it in frames, as in the link's stream
//	                           image: the bytes and their end from the peer, what is taken of them
//	                           and the end from here. No person: the job was taken from one
//	update-start update        the step                                      (manage)
//	update-drop update         forgets the job                               (manage)
//	update-ask update          where the unit is with a job; no person
//
// The answer to policy has where the unit is with the job that it holds, which con-uplink tells
// mothership when it changes.

const updateByOnly = "only an administrator may update the unit"

// imageSilence is how long the next bytes of an image may take, all before being taken.
var imageSilence = 2 * time.Minute

// imageSlowest is the least that must come on average, in bytes a second, imageSilence apart: a trickle
// would hold the unit's one place for an update (the IM4248 asks the same). The time this side takes does not count.
const imageSlowest = 16 << 10

// RecordUpdate adds a line about an update to the activity record, as mothership's person's.
func (s *Server) RecordUpdate(user, what string) { s.record(user, what, 0) }

// updateJob answers update-ask and update-image, which name no person; false: another op.
func (s *Server) updateJob(c net.Conn, br *bufio.Reader, req Request) bool {
	if req.Op != "update-ask" && req.Op != "update-image" {
		return false
	}
	up := req.Update
	if s.Updates == nil || up == nil || !reflect.DeepEqual(req, Request{Op: req.Op, Kind: req.Kind, Update: up}) ||
		!reflect.DeepEqual(*up, link.Update{Job: up.Job}) || req.Kind != "" && req.Op == "update-ask" {
		s.refuse(c, "not a request about an update of this unit")
		return true
	}
	if req.Op == "update-image" {
		s.updateImage(c, br, req.Kind, up.Job)
		return true
	}
	at, err := s.Updates.Ask(up.Job)
	if err != nil {
		s.refuse(c, err.Error())
		return true
	}
	s.answer(c, Reply{OK: true, Update: at})
	return true
}

// update answers a person's ops.
func (s *Server) update(req Request, asked mpolicy.Level) Reply {
	what := map[string]string{"update": "an update of the unit", "update-start": "the restart into an update", "update-drop": "dropping an update"}[req.Op]
	fail := func(err string) Reply {
		s.recordRefusal(req.User, what, err, 0)
		return Reply{Error: err}
	}
	switch {
	case s.Updates == nil:
		return fail("this unit is not updated from mothership")
	case asked < mpolicy.Manage:
		return fail(updateByOnly)
	case req.Update == nil || !reflect.DeepEqual(req, Request{Op: req.Op, User: req.User, Level: req.Level, Update: req.Update}):
		return fail("not a request about an update of this unit")
	}
	var err error
	switch req.Op {
	case "update":
		err = s.Updates.Offer(req.User, *req.Update)
	case "update-start":
		// (con-uplink may be gone meanwhile: the step is taken up, or not, all the same)
		err = s.Updates.Start(context.Background(), req.User, *req.Update)
	case "update-drop":
		at, derr := s.Updates.Drop(req.User, req.Update.Job)
		if derr == nil {
			return Reply{OK: true, Update: at}
		}
		err = derr
	}
	if err != nil {
		return fail(err.Error())
	}
	return Reply{OK: true}
}

func (s *Server) updateImage(c net.Conn, br *bufio.Reader, kind, job string) {
	r := &imageReader{c: c, br: br, frames: make(chan []byte, link.Unsaid/link.MaxFrame), quit: make(chan struct{})}
	t, err := s.Updates.Take(job, kind, r.cut)
	if err != nil {
		s.refuse(c, err.Error())
		return
	}
	if s.answer(c, Reply{OK: true}) != nil {
		t.Leave()
		return
	}
	r.size = t.Size()
	defer close(r.quit)
	go r.read()
	send := func(f link.Frame) error {
		c.SetWriteDeadline(time.Now().Add(s.writeTimeout()))
		return link.WriteFrame(c, f)
	}
	var said int64
	err = t.Run(r, func(n int64) {
		f := link.Frame{Kind: link.FrameTaken, Data: binary.BigEndian.AppendUint32(nil, uint32(n-said))}
		said = n
		r.taken.Store(n)
		if send(f) != nil {
			r.cut() // nobody is there any more
		}
	})
	if err != nil {
		send(link.Frame{Kind: link.FrameEnd, Data: []byte(short(err.Error()))})
		return
	}
	send(link.Frame{Kind: link.FrameDone})
}

// short is a reason that a frame can carry.
func short(s string) string { return s[:min(len(s), 4000)] }

// imageReader gives an image's bytes as the frames bring them: no more than link.Unsaid bytes
// are ever held here, and a sender that has more on its way is refused.
type imageReader struct {
	c      net.Conn
	br     *bufio.Reader
	size   int64
	frames chan []byte
	quit   chan struct{}
	err    error // why there are no more frames, once frames is closed
	taken  atomic.Int64
	gone   atomic.Bool
	buf    []byte
}

// cut ends it from this side.
func (r *imageReader) cut() {
	r.gone.Store(true)
	r.c.SetReadDeadline(time.Now())
}

func (r *imageReader) Read(p []byte) (int, error) {
	for len(r.buf) == 0 {
		b, ok := <-r.frames
		if !ok {
			return 0, r.err
		}
		r.buf = b
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (r *imageReader) read() {
	defer close(r.frames)
	var got int64
	var last []byte // the frame that makes it whole is held back until the end has come
	var waited time.Duration
	for {
		began := time.Now()
		for {
			r.c.SetReadDeadline(time.Now().Add(imageSilence))
			if r.gone.Load() {
				r.err = errors.New("the update was dropped")
				return
			}
			_, err := r.br.Peek(1)
			if errors.Is(err, os.ErrDeadlineExceeded) && !r.gone.Load() && last == nil && got > r.taken.Load() {
				continue // it is this side that takes long
			}
			break
		}
		f, err := link.ReadFrame(r.br)
		if got <= r.taken.Load() || last != nil {
			waited += time.Since(began)
		}
		switch {
		case r.gone.Load():
			r.err = errors.New("the update was dropped")
		case errors.Is(err, os.ErrDeadlineExceeded):
			r.err = errors.New("nothing came for 2 minutes")
		case err != nil:
			r.err = errors.New("the stream broke off")
		case waited > imageSilence+time.Duration(got)*time.Second/imageSlowest:
			r.err = errors.New("it came too slowly: less than 16 KB/s")
		case f.Kind == link.FrameEnd:
			r.err = errors.New("mothership gave it up")
		case f.Kind == link.FrameDone && last == nil:
			r.err = io.ErrUnexpectedEOF
		case f.Kind == link.FrameDone:
			r.err = io.EOF
			select {
			case r.frames <- last:
			case <-r.quit:
			}
			return
		case f.Kind != link.FrameData:
			r.err = fmt.Errorf("a frame of kind %d in an image", f.Kind)
		case len(f.Data) == 0:
			continue
		default:
			got += int64(len(f.Data))
			switch {
			case got > r.size:
				r.err = errors.New("more came than was announced")
			case got-r.taken.Load() > link.Unsaid:
				r.err = errors.New("more came at once than is taken")
			case got == r.size:
				last = f.Data
				continue
			default:
				select {
				case r.frames <- f.Data:
					continue
				case <-r.quit:
				}
			}
		}
		if r.err == nil {
			r.err = errors.New("given up")
		}
		return
	}
}
