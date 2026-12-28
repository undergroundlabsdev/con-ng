// SPDX-License-Identifier: GPL-2.0-only

package uplink

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/msock"
	"con-ng/console/internal/mupdate"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/sysupdate"
)

// twoBanks is the unit's helper: it keeps what it is given.
type twoBanks struct {
	mu  sync.Mutex
	st  sysupdate.State
	got map[string][]byte
}

func (b *twoBanks) State() sysupdate.State { b.mu.Lock(); defer b.mu.Unlock(); return b.st }
func (b *twoBanks) WriteJob(_ context.Context, kind, sum, with string, size int64, r io.Reader, progress func(int64)) (sysupdate.Reply, error) {
	var out bytes.Buffer
	for int64(out.Len()) < size {
		n, err := io.CopyN(&out, r, min(20000, size-int64(out.Len())))
		if n > 0 {
			progress(int64(out.Len()))
		}
		if err != nil {
			return sysupdate.Reply{}, err
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.got[kind] = out.Bytes()
	w := &sysupdate.Written{Bank: 1, SHA256: sum, With: with}
	if kind == "kernel" {
		b.st.Kernel, b.st.Rootfs, b.st.Ready = w, nil, false
	} else {
		b.st.Rootfs, b.st.Ready = w, true
	}
	return sysupdate.Reply{}, nil
}
func (b *twoBanks) RestartJob(context.Context, string, string, func(int) error) (sysupdate.Reply, error) {
	return sysupdate.Reply{}, errors.New("the settings are being restored")
}

// An update over the link and the console service's socket: the word in can and the family in the
// hello, the offer, the image, the states as they change and on a new link, a refusal.
func TestUpdateOverTheLink(t *testing.T) {
	d, err := os.MkdirTemp("", "msock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	os.WriteFile(filepath.Join(d, "mothership.json"), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(d, "mothership-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("ca")}), 0o600)
	os.MkdirAll(filepath.Join(d, "proc/sys/kernel/random"), 0o755)
	os.WriteFile(filepath.Join(d, "proc/sys/kernel/random/boot_id"), []byte("b1\n"), 0o644)
	os.WriteFile(filepath.Join(d, "proc/uptime"), []byte("5000.1 1\n"), 0o644)
	policy, place := filepath.Join(d, mpolicy.File), &sysupdate.Place{}
	mpolicy.Save(policy, mpolicy.Policy{Updates: "on"})
	banks := &twoBanks{st: sysupdate.State{Running: 2, Target: 1, Next: 2}, got: map[string][]byte{}}
	s := &msock.Server{Hubs: portset.New(nil), Policy: policy, Updates: &mupdate.Unit{Dir: d, Policy: policy, Root: d, Update: banks,
		Place: func() *sysupdate.Place { return place }, Busy: func() string { return "" }, People: func() int { return 0 }}}
	sock := filepath.Join(d, "m.sock")
	l, err := msock.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go s.Serve(l)

	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	f := e.fake()
	pointAt(t, dir, f.addr)
	startSet(t, dir, newClock(0), sock, func(c *config) { c.askPolicy = true })
	linked := func() *fakeLink {
		t.Helper()
		select {
		case l := <-f.links:
			return l
		case <-time.After(wait):
			t.Fatal("no link")
		}
		return nil
	}
	fl := linked()
	ms := fl.msgs()
	if h := fl.hello.Hello; h.Takes != "slc" || slices.Contains(h.Can, link.CanUpdate) {
		t.Fatalf("the hello: %+v", h)
	}
	if err := mpolicy.SaveUpdates(d, "on"); err != nil {
		t.Fatal(err)
	}
	if m := nextOp(t, ms, "can"); !slices.Contains(m.Can, link.CanUpdate) {
		t.Fatalf("%v", m.Can)
	}
	const job = "0123456789abcdef0123456789abcdef"
	ask := func(op string, up link.Update) link.Msg {
		t.Helper()
		m := link.Msg{ID: 7, Op: op, Update: &up}
		if op != "update-ask" {
			m.User, m.Level = "mary", "manage"
		}
		if err := link.WriteMsg(fl.ctl, m); err != nil {
			t.Fatal(err)
		}
		return nextOp(t, ms, op)
	}
	if m := ask("update-ask", link.Update{Job: job}); m.Error != mupdate.NoSuchJob {
		t.Fatalf("%+v", m)
	}
	kernel, rootfs := bytes.Repeat([]byte("k"), 300000), bytes.Repeat([]byte("r"), 500000)
	if m := ask("update", link.Update{Job: job, Label: "2.0", Parts: []link.UpdatePart{{Kind: "kernel", Size: 300000, SHA256: strings.Repeat("a", 64)},
		{Kind: "rootfs", Size: 500000, SHA256: strings.Repeat("b", 64)}}}); !m.OK {
		t.Fatalf("%+v", m)
	}
	if m := nextOp(t, ms, "update-state"); m.Update.State != link.UpdateTaking {
		t.Fatalf("%+v", m.Update)
	}
	send := func(id, kind string, image []byte) error {
		c, err := link.Open(fl.sess, link.Header{Type: "image", Kind: kind, Job: id})
		if err != nil {
			return err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(20 * time.Second))
		sent, taken := 0, 0
		for {
			for sent < len(image) && sent-taken+link.MaxFrame <= link.Unsaid {
				n := min(link.MaxFrame, len(image)-sent)
				if err := link.WriteFrame(c, link.Frame{Kind: link.FrameData, Data: image[sent : sent+n]}); err != nil {
					return err
				}
				if sent += n; sent == len(image) {
					link.WriteFrame(c, link.Frame{Kind: link.FrameDone})
				}
			}
			fr, err := link.ReadFrame(c)
			switch {
			case err != nil:
				return err
			case fr.Kind == link.FrameTaken:
				taken += int(binary.BigEndian.Uint32(fr.Data))
			case fr.Kind == link.FrameDone:
				return nil
			default:
				return errors.New(string(fr.Data))
			}
		}
	}
	if err := send(strings.Repeat("9", 32), "kernel", kernel); err == nil || !strings.Contains(err.Error(), mupdate.NoSuchJob) {
		t.Errorf("another job: %v", err)
	}
	// One that breaks off leaves the way free.
	var c net.Conn
	eventually(t, "a second image", func() (ok bool) { // (busy while it is at the first one's end)
		var err error
		c, err = link.Open(fl.sess, link.Header{Type: "image", Kind: "kernel", Job: job})
		if err != nil && !strings.Contains(err.Error(), link.Busy) {
			t.Fatal(err)
		}
		return err == nil
	})
	link.WriteFrame(c, link.Frame{Kind: link.FrameData, Data: kernel[:1000]})
	c.Close()
	eventually(t, "the place free again", func() bool { return !place.Get().Busy })
	for _, p := range []struct {
		kind  string
		image []byte
	}{{"kernel", kernel}, {"rootfs", rootfs}} {
		var err error
		eventually(t, "the "+p.kind, func() bool {
			err = send(job, p.kind, p.image)
			return err == nil || !strings.Contains(err.Error(), link.Busy)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(banks.got["kernel"], kernel) || !bytes.Equal(banks.got["rootfs"], rootfs) {
		t.Error("the image is another")
	}
	if m := nextOp(t, ms, "update-state"); m.Update.Job != job || m.Update.State != link.UpdateReady {
		t.Fatalf("%+v", m.Update)
	}
	if m := ask("update-start", link.Update{Job: job, Step: link.StepFinal}); m.OK || m.Error != "the settings are being restored" {
		t.Errorf("%+v", m)
	}
	// A new link is told where the unit is.
	fl.conn.Close()
	fl = linked()
	ms = fl.msgs()
	if m := nextOp(t, ms, "update-state"); m.Update.State != link.UpdateReady {
		t.Fatalf("%+v", m.Update)
	}
	if m := ask("update-drop", link.Update{Job: job}); !m.OK || m.Update == nil || m.Update.State != link.UpdateDropped {
		t.Errorf("%+v", m)
	}
}
