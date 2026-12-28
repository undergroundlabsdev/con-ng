// SPDX-License-Identifier: GPL-2.0-only

package linkserver

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/refusal"
)

// How long a unit may take none of an image, and how long it has for its answer after the last
// byte: it reads back what it wrote. Variables so tests can shorten them.
var (
	imageStall = 3 * time.Minute
	imageLast  = 15 * time.Minute
)

// errUnitEnded: the unit closed an image's stream without a word.
var errUnitEnded = errors.New("the stream ended before the unit had taken the image")

// imageBusy is how long a unit that is still at the end of another image is asked again.
var imageBusy = 10 * time.Second

// SendImage sends one part of an update (link.Header, type image) that the unit has accepted, of
// size bytes from r: never more than link.Unsaid bytes that the unit has not confirmed, so that a
// slow unit is not flooded. progress is told the bytes confirmed. It returns once the unit has
// said that the part is there and right. A *link.RefusedError has the unit's reason for a no.
func (s *Server) SendImage(deviceID, job, kind string, r io.Reader, size int64, progress func(taken int64)) error {
	l, err := s.linkOf(deviceID)
	if err != nil {
		return err
	}
	l.mu.Lock()
	sess, can := l.sess, l.can[link.CanUpdate]
	l.mu.Unlock()
	if !can {
		return ErrNotOffered
	}
	var c net.Conn
	for by := time.Now().Add(imageBusy); ; time.Sleep(100 * time.Millisecond) {
		c, err = link.Open(sess, link.Header{Type: "image", Kind: kind, Job: job})
		var no *link.RefusedError
		if !errors.As(err, &no) || no.Reason != link.Busy || time.Now().After(by) {
			break
		}
	}
	if err != nil {
		return err
	}
	defer c.Close()

	// What the unit says, in order: bytes taken, then its end.
	type said struct {
		taken int64
		done  bool
		err   error
	}
	heard, quit := make(chan said, 8), make(chan struct{})
	defer close(quit)
	go func() {
		for {
			f, err := link.ReadFrame(c)
			var it said
			switch {
			case err != nil:
				it.err = errUnitEnded
				if ne := net.Error(nil); errors.As(err, &ne) {
					it.err = err
				}
			case f.Kind == link.FrameTaken && len(f.Data) == 4:
				it.taken = int64(binary.BigEndian.Uint32(f.Data))
			case f.Kind == link.FrameDone:
				it.done = true
			case f.Kind == link.FrameEnd:
				it.err = &link.RefusedError{Reason: refusal.Clip(string(f.Data))}
			default:
				it.err = fmt.Errorf("the unit answered an image with a frame of kind %d", f.Kind)
			}
			select {
			case heard <- it:
			case <-quit:
				return
			}
			if it.done || it.err != nil {
				return
			}
		}
	}()

	var sent, taken int64
	buf := make([]byte, link.MaxFrame)
	wait := time.NewTimer(imageStall)
	defer wait.Stop()
	finished := false // all is sent, its end too
	limit := false    // the time for what comes next is running
	dead := false     // a write failed: what the unit said, or the end of the stream, comes yet
	for {
		for !finished && !dead && sent-taken+int64(len(buf)) <= link.Unsaid {
			n := min(int64(len(buf)), size-sent)
			if n == 0 {
				c.SetWriteDeadline(time.Now().Add(imageStall))
				dead = link.WriteFrame(c, link.Frame{Kind: link.FrameDone}) != nil
				finished = !dead
				break
			}
			if _, err := io.ReadFull(r, buf[:n]); err != nil {
				return &link.RefusedError{Reason: "mothership cannot read the image: " + err.Error()}
			}
			c.SetWriteDeadline(time.Now().Add(imageStall))
			dead = link.WriteFrame(c, link.Frame{Kind: link.FrameData, Data: buf[:n]}) != nil
			sent += n
			limit = false
		}
		switch { // (a frame that says nothing was taken gives no more time)
		case limit:
		case finished:
			wait.Reset(imageLast)
		default:
			wait.Reset(imageStall)
		}
		limit = true
		select {
		case it := <-heard:
			switch {
			case it.err != nil:
				return it.err
			case it.done && (!finished || taken != size):
				return errors.New("the unit ended the image before it had it all")
			case it.done:
				return nil
			}
			limit = it.taken == 0
			if taken += it.taken; taken > sent {
				return errors.New("the unit says it has taken more of the image than was sent")
			}
			if progress != nil {
				progress(taken)
			}
		case <-wait.C:
			return errors.New("the unit took none of the image in time")
		}
	}
}
