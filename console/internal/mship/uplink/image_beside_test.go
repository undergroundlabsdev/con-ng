// SPDX-License-Identifier: GPL-2.0-only

package uplink

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/mship/link"
)

// The largest image beside terminals: they do not wait for it, not even when the unit takes
// nothing of it for a while, and con-uplink holds none of it (the C one's memory is looked at).
func TestImageBesideTerminals(t *testing.T) {
	const size = 0xd40000
	d, err := os.MkdirTemp("", "beside")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	sock := filepath.Join(d, "m.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	hold, got := make(chan struct{}), make(chan int, 1)
	go func() { // the console service: an image taken once hold is closed, and ports that echo
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				line, _ := br.ReadString('\n')
				switch {
				case strings.Contains(line, `"op":"policy"`):
					io.WriteString(c, `{"ok":true,"policy":{"ports":"use","updates":"on"},"takes":"im42xx","take_updates":true}`+"\n")
				case strings.Contains(line, `"op":"attach"`):
					io.WriteString(c, `{"ok":true,"name":"a","access":"use"}`+"\n")
					io.Copy(c, br)
				case strings.Contains(line, `"op":"update-image"`):
					io.WriteString(c, "{\"ok\":true}\n")
					<-hold
					n := 0
					for {
						f, err := link.ReadFrame(br)
						if err != nil {
							return
						}
						if f.Kind == link.FrameDone {
							link.WriteFrame(c, link.Frame{Kind: link.FrameDone})
							got <- n
							return
						}
						n += len(f.Data)
						link.WriteFrame(c, link.Frame{Kind: link.FrameTaken, Data: binary.BigEndian.AppendUint32(nil, uint32(len(f.Data)))})
					}
				default:
					io.WriteString(c, "{\"ok\":true}\n")
				}
			}()
		}
	}()
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	f := e.fake()
	pointAt(t, dir, f.addr)
	r := startSet(t, dir, newClock(0), sock, func(c *config) { c.askPolicy = true })
	var fl *fakeLink
	select {
	case fl = <-f.links:
	case <-time.After(wait):
		t.Fatal("no link")
	}
	fl.msgs()
	open := func(h link.Header) net.Conn {
		c, err := link.Open(fl.sess, h)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(40 * time.Second))
		return c
	}
	var terms []net.Conn
	for i := range 3 {
		terms = append(terms, open(link.Header{Type: "port", PortHeader: link.PortHeader{Port: i + 1, User: "mary", Access: "use"}}))
	}
	echo := func(when string) {
		t.Helper()
		for i, c := range terms {
			want := fmt.Sprintf("%s %d", when, i)
			began := time.Now()
			if err := link.WriteFrame(c, link.Frame{Kind: link.FrameData, Data: []byte(want)}); err != nil {
				t.Fatal(err)
			}
			if f, err := link.ReadFrame(c); err != nil || string(f.Data) != want {
				t.Fatalf("%s: %q %v", when, f.Data, err)
			}
			if d := time.Since(began); d > 5*time.Second {
				t.Errorf("%s: terminal %d waited for %v", when, i, d)
			}
		}
	}
	echo("before")
	before := peakKB(r)
	c := open(link.Header{Type: "image", Kind: "image", Job: strings.Repeat("1", 32)})
	piece := make([]byte, link.MaxFrame)
	sent, taken := 0, 0
	more := func() {
		for sent < size && sent-taken+link.MaxFrame <= link.Unsaid {
			n := min(link.MaxFrame, size-sent)
			if err := link.WriteFrame(c, link.Frame{Kind: link.FrameData, Data: piece[:n]}); err != nil {
				t.Fatal(err)
			}
			if sent += n; sent == size {
				link.WriteFrame(c, link.Frame{Kind: link.FrameDone})
			}
		}
	}
	more()
	echo("while the unit takes nothing")
	close(hold)
	for n := 0; ; n++ {
		f, err := link.ReadFrame(c)
		if err != nil {
			t.Fatal(err)
		}
		if f.Kind == link.FrameDone {
			break
		}
		taken += int(binary.BigEndian.Uint32(f.Data))
		if n%200 == 0 {
			echo("while it comes")
		}
		more()
	}
	if n := <-got; n != size || taken != size {
		t.Errorf("%d and %d of %d bytes", n, taken, size)
	}
	if before > 0 {
		after := peakKB(r)
		t.Logf("con-uplink's peak: %d KB before the image, %d KB after it", before, after)
		if os.Getenv("CON_UPLINK_RIG_PLAIN") != "" && after-before > 512 {
			t.Errorf("%d KB more for an image", after-before)
		}
	}
}

// peakKB is the C program's largest resident size so far; 0 without it.
func peakKB(r *runner) int {
	if r.pid == 0 {
		return 0
	}
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", r.pid))
	n := 0
	if _, rest, ok := strings.Cut(string(b), "VmHWM:"); ok {
		fmt.Sscan(rest, &n)
	}
	return n
}
