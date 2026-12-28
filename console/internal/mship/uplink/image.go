// SPDX-License-Identifier: GPL-2.0-only

package uplink

import (
	"context"
	"io"
	"net"
	"time"

	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/refusal"
)

// imageStream hands an image of an update to the console service, and the service's frames back:
// this program looks at neither, and keeps none of it. The bytes go at the pace of the service,
// which says what it has taken.
func (u *uplink) imageStream(ctx context.Context, s net.Conn, h link.Header, refused logFunc) {
	defer s.Close()
	no := func(why string) {
		refused("an image (%s) refused: %s", refusal.Clip(h.Kind), refusal.Clip(why))
		link.Answer(s, why)
	}
	c, br, r, err := u.ask(ctx, socketRequest{Op: "update-image", Kind: h.Kind, Update: &link.Update{Job: h.Job}}, offersTimeout)
	if err != nil {
		u.logf("an image of an update: %v", err)
		no(notAnswering)
		return
	}
	defer c.Close()
	if !r.OK {
		no(r.Error)
		return
	}
	stop := context.AfterFunc(ctx, func() { c.Close(); s.Close() })
	defer stop()
	if link.Answer(s, "") != nil {
		return
	}
	over := make(chan struct{})
	go func() {
		defer close(over)
		io.CopyBuffer(struct{ io.Writer }{c}, struct{ io.Reader }{s}, make([]byte, relayBuffer))
		c.Close() // mothership has gone: the service gives the image up
	}()
	io.CopyBuffer(struct{ io.Writer }{s}, br, make([]byte, 1024))
	c.Close()
	s.SetReadDeadline(time.Now())
	<-over
}
