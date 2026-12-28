// SPDX-License-Identifier: GPL-2.0-only

package msock

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/attach"
	"con-ng/console/internal/audit"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mupdate"
	"con-ng/console/internal/sysupdate"
)

const theJob = "0123456789abcdef0123456789abcdef"

// bank is root's helper: it reads an image and keeps its SHA-256 alone.
type bank struct {
	mu       sync.Mutex
	st       sysupdate.State
	most     uint64 // of the heap, while an image came
	slow     chan struct{}
	restarts int
}

func (b *bank) State() sysupdate.State { b.mu.Lock(); defer b.mu.Unlock(); return b.st }

func (b *bank) WriteJob(_ context.Context, kind, sum, with string, size int64, r io.Reader, progress func(int64)) (sysupdate.Reply, error) {
	if b.slow != nil {
		<-b.slow
	}
	h, buf, n := sha256.New(), make([]byte, 64<<10), int64(0)
	for i := 0; n < size; i++ {
		m, err := r.Read(buf[:min(int64(len(buf)), size-n)])
		h.Write(buf[:m])
		n += int64(m)
		progress(n)
		if err != nil && n < size {
			return sysupdate.Reply{}, err
		}
		if i%200 == 100 {
			var ms runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&ms)
			b.most = max(b.most, ms.HeapAlloc)
		}
	}
	if hex.EncodeToString(h.Sum(nil)) != sum {
		return sysupdate.Reply{}, errors.New("another SHA-256")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	w := &sysupdate.Written{Bank: 1, SHA256: sum, With: with}
	if kind == "kernel" {
		b.st.Kernel, b.st.Rootfs, b.st.Ready = w, nil, false
	} else {
		b.st.Rootfs, b.st.Ready = w, true
	}
	return sysupdate.Reply{}, nil
}

func (b *bank) RestartJob(_ context.Context, _, _ string, commit func(int) error) (sysupdate.Reply, error) {
	if err := commit(1); err != nil {
		return sysupdate.Reply{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.restarts++
	b.st.Next = 1
	return sysupdate.Reply{}, nil
}

func updateRig(t *testing.T, value string) (*fixture, *bank) {
	t.Helper()
	b := &bank{st: sysupdate.State{Running: 2, Target: 1, Next: 2}}
	f := setupWith(t, func(s *Server) {
		dir, root := filepath.Dir(s.Policy), t.TempDir()
		s.Switches = dir
		os.WriteFile(filepath.Join(dir, "mothership.json"), []byte("{}"), 0o600)
		os.WriteFile(filepath.Join(dir, "mothership-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("ca")}), 0o600)
		mpolicy.SaveUpdates(dir, value)
		mpolicy.Save(s.Policy, mpolicy.Policy{Updates: "on"})
		os.MkdirAll(filepath.Join(root, "proc/sys/kernel/random"), 0o755)
		os.WriteFile(filepath.Join(root, "proc/sys/kernel/random/boot_id"), []byte("b1\n"), 0o644)
		os.WriteFile(filepath.Join(root, "proc/uptime"), []byte("5000.1 1\n"), 0o644)
		place := &sysupdate.Place{}
		s.Updates = &mupdate.Unit{Dir: dir, Policy: s.Policy, Root: root, Update: b, Place: func() *sysupdate.Place { return place },
			Busy: func() string { return "" }, People: (&attach.Server{Hubs: s.Hubs}).People, Record: s.RecordUpdate, Logf: t.Logf}
	})
	return f, b
}

func hexSum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func (f *fixture) offer(t *testing.T, kernel, rootfs []byte) Reply {
	t.Helper()
	return f.do(t, Request{Op: "update", User: "mary", Level: "manage", Update: &link.Update{Job: theJob, Label: "2.0", Parts: []link.UpdatePart{
		{Kind: "kernel", Size: int64(len(kernel)), SHA256: hexSum(kernel)}, {Kind: "rootfs", Size: int64(len(rootfs)), SHA256: hexSum(rootfs)}}}})
}

// send plays con-uplink and mothership: never more than link.Unsaid bytes on the way.
func (f *fixture) send(t *testing.T, kind string, image []byte) error {
	t.Helper()
	c, br, r := f.ask(t, Request{Op: "update-image", Kind: kind, Update: &link.Update{Job: theJob}})
	defer c.Close()
	if !r.OK {
		return errors.New(r.Error)
	}
	return pump(c, br, image)
}

func pump(c net.Conn, br *bufio.Reader, image []byte) error {
	c.SetDeadline(time.Now().Add(30 * time.Second))
	sent, taken := 0, 0
	for {
		for sent < len(image) && sent-taken+link.MaxFrame <= link.Unsaid {
			n := min(link.MaxFrame, len(image)-sent)
			if link.WriteFrame(c, link.Frame{Kind: link.FrameData, Data: image[sent : sent+n]}) != nil {
				break
			}
			if sent += n; sent == len(image) {
				link.WriteFrame(c, link.Frame{Kind: link.FrameDone})
			}
		}
		fr, err := link.ReadFrame(br)
		switch {
		case err != nil:
			return err
		case fr.Kind == link.FrameTaken:
			taken += int(binary.BigEndian.Uint32(fr.Data))
		case fr.Kind == link.FrameEnd:
			return errors.New(string(fr.Data))
		case fr.Kind == link.FrameDone:
			if taken != len(image) {
				return errors.New("done before all was taken")
			}
			return nil
		}
	}
}

func (f *fixture) update(t *testing.T, op string, up link.Update) Reply {
	t.Helper()
	req := Request{Op: op, User: "mary", Level: "manage", Update: &up}
	if op == "update-ask" {
		req.User, req.Level = "", ""
	}
	return f.do(t, req)
}

// A whole update over the socket, with an image of a real size: what the service holds does not
// grow with it.
func TestUpdateOverTheSocket(t *testing.T) {
	f, b := updateRig(t, "once")
	p := f.do(t, Request{Op: "policy"})
	if p.Takes != "slc" || !p.TakeUpdates || p.Update != nil {
		t.Errorf("policy: %+v", p)
	}
	kernel, rootfs := make([]byte, 9813784), make([]byte, 17162240)
	kernel[0], rootfs[0] = 1, 2
	if r := f.offer(t, kernel, rootfs); !r.OK {
		t.Fatal(r.Error)
	}
	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if err := f.send(t, "kernel", kernel); err != nil {
		t.Fatal(err)
	}
	if err := f.send(t, "rootfs", rootfs); err != nil {
		t.Fatal(err)
	}
	grown := int64(b.most) - int64(before.HeapAlloc)
	t.Logf("the heap grew by %d KB at most, for %d MB", grown/1024, (len(kernel)+len(rootfs))>>20)
	if grown > 512<<10 {
		t.Errorf("the heap grew by %d KB", grown/1024)
	}
	if r := f.do(t, Request{Op: "policy"}); r.Update == nil || r.Update.State != link.UpdateReady {
		t.Errorf("%+v", r.Update)
	}
	// Whoever is on a port counts, whatever way they came; nobody is named.
	c, _, _ := f.attach(t, "bob", "watch", 1)
	cl, err := f.hubs[1].Attach("ann", "ssh")
	if err != nil {
		t.Fatal(err)
	}
	if r := f.update(t, "update-start", link.Update{Job: theJob, Step: "final", Idle: true}); r.Error != "busy: 2 people" {
		t.Errorf("%+v", r)
	}
	c.Close()
	cl.Close()
	waitFor(t, "nobody on the ports", func() bool { return (&attach.Server{Hubs: f.srv.Hubs}).People() == 0 })
	if r := f.update(t, "update-start", link.Update{Job: theJob, Step: "final", Idle: true}); !r.OK || b.restarts != 1 {
		t.Errorf("%+v, %d", r, b.restarts)
	}
	// The setting is off now, and the job is still answered.
	if r := f.do(t, Request{Op: "policy"}); r.TakeUpdates || r.Update == nil || r.Update.State != link.UpdateAskedFinal {
		t.Errorf("%+v", r)
	}
	if r := f.update(t, "update-ask", link.Update{Job: theJob}); !r.OK || r.Update == nil || r.Update.State != link.UpdateAskedFinal {
		t.Errorf("%+v", r)
	}
	got, _ := audit.Tail(f.auditPath, 50, "")
	for _, want := range []string{"mary via mothership: an update to", "is written to bank 1", "a restart into the update", hexSum(kernel)} {
		if !strings.Contains(got, want) {
			t.Errorf("the record lacks %q:\n%s", want, got)
		}
	}
	if n := strings.Count(got, "\n"); n > 9 {
		t.Errorf("%d lines in the record", n)
	}
}

// A trickle does not hold the unit's place for an update, empty frames neither.
func TestImageTrickle(t *testing.T) {
	was := imageSilence
	imageSilence = 300 * time.Millisecond
	t.Cleanup(func() { imageSilence = was })
	f, _ := updateRig(t, "on")
	img := make([]byte, 100000)
	for _, n := range []int{1, 0} {
		if r := f.offer(t, img, append([]byte{1}, img...)); !r.OK {
			t.Fatal(r.Error)
		}
		conn, br, r := f.ask(t, Request{Op: "update-image", Kind: "kernel", Update: &link.Update{Job: theJob}})
		if !r.OK {
			t.Fatal(r.Error)
		}
		go func() {
			for link.WriteFrame(conn, link.Frame{Kind: link.FrameData, Data: make([]byte, n)}) == nil {
				time.Sleep(50 * time.Millisecond)
			}
		}()
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			fr, err := link.ReadFrame(br)
			if err != nil {
				t.Errorf("%d bytes a frame: %v", n, err)
				break
			}
			if fr.Kind == link.FrameTaken {
				continue
			}
			if fr.Kind != link.FrameEnd || !strings.Contains(string(fr.Data), "too slowly") {
				t.Errorf("%d bytes a frame: %d %q", n, fr.Kind, fr.Data)
			}
			break
		}
		conn.Close()
		waitFor(t, "the place free", func() bool { return f.offer(t, img, append([]byte{1}, img...)).OK })
	}
}

// Streams that are not as they should be: no bank is ready, and the next try works.
func TestBadImageStreams(t *testing.T) {
	was := imageSilence
	imageSilence = 200 * time.Millisecond
	t.Cleanup(func() { imageSilence = was })
	f, b := updateRig(t, "on")
	img := make([]byte, 100000)
	sys := append([]byte{1}, img...)
	if err := f.send(t, "kernel", img); err == nil || err.Error() != mupdate.NoSuchJob {
		t.Errorf("no job: %v", err)
	}
	data := func(n int) link.Frame { return link.Frame{Kind: link.FrameData, Data: make([]byte, n)} }
	done := link.Frame{Kind: link.FrameDone}
	for _, c := range []struct {
		name, want string
		frames     []link.Frame
		slow       bool
	}{
		{"silence", "nothing came for 2 minutes", []link.Frame{data(10)}, false},
		{"too few", "ended after", []link.Frame{data(10), done}, false},
		{"too few", "EOF", []link.Frame{done}, false},
		{"too much at once", "more came at once", []link.Frame{data(16384), data(16384), data(16384), data(16384), data(1)}, true},
		{"given up", "mothership gave it up", []link.Frame{{Kind: link.FrameEnd}}, false},
		{"another kind", "a frame of kind 1", []link.Frame{{Kind: link.FrameBreak}}, false},
	} {
		if r := f.offer(t, img, sys); !r.OK {
			t.Fatal(c.name, r.Error)
		}
		b.slow = nil
		if c.slow {
			b.slow = make(chan struct{})
		}
		conn, br, r := f.ask(t, Request{Op: "update-image", Kind: "kernel", Update: &link.Update{Job: theJob}})
		if !r.OK {
			t.Fatal(c.name, r.Error)
		}
		for _, fr := range c.frames {
			link.WriteFrame(conn, fr)
		}
		if c.slow {
			time.Sleep(50 * time.Millisecond)
			close(b.slow)
		}
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			fr, err := link.ReadFrame(br)
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			if fr.Kind == link.FrameTaken {
				continue
			}
			if fr.Kind != link.FrameEnd || c.want != "ended after" && !strings.Contains(string(fr.Data), c.want) {
				t.Errorf("%s: %d %q", c.name, fr.Kind, fr.Data)
			}
			break
		}
		conn.Close()
	}
	b.slow = nil
	f.offer(t, img, sys)
	if err := f.send(t, "rootfs", sys); err == nil || !strings.Contains(err.Error(), "kernel comes first") {
		t.Errorf("the order: %v", err)
	}
	if err := f.send(t, "kernel", sys); err == nil || !strings.Contains(err.Error(), "more came than was announced") {
		t.Errorf("a byte too many: %v", err)
	}
	f.offer(t, img, sys)
	wrong := append([]byte{9}, img[1:]...)
	if err := f.send(t, "kernel", wrong); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Errorf("another image: %v", err)
	}
	if b.State().Ready {
		t.Error("ready")
	}
	f.offer(t, img, sys)
	for _, err := range []error{f.send(t, "kernel", img), f.send(t, "rootfs", sys)} {
		if err != nil {
			t.Error(err)
		}
	}
	if !b.State().Ready {
		t.Error("not ready")
	}
}

// Who may, and no request changes the setting or the policy.
func TestUpdateRequests(t *testing.T) {
	f, b := updateRig(t, "off")
	dir := filepath.Dir(f.policy)
	kept := func() string {
		a, _ := os.ReadFile(filepath.Join(dir, mpolicy.UpdatesFile))
		p, _ := os.ReadFile(f.policy)
		return string(a) + string(p)
	}
	was := kept()
	src, err := os.ReadFile("msock.go")
	if err != nil {
		t.Fatal(err)
	}
	ops := []string{"update", "update-image", "update-start", "update-drop", "update-ask", "events", "event", "policy", "offers"}
	for _, l := range strings.Split(string(src), "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, `case "`) {
			for _, w := range strings.Split(strings.Trim(l, ":"), `"`) {
				if len(w) > 2 && !strings.ContainsAny(w, " ,:") && w != "case" {
					ops = append(ops, w)
				}
			}
		}
	}
	for _, op := range ops {
		for _, more := range []string{`"update":{"job":"` + theJob + `","state":"on","step":"final"}`, `"settings":{"take-updates":"on","updates":"on"}`, `"kind":"take-updates","text":"on"`} {
			c, _, r := f.ask(t, []byte(`{"op":"`+op+`","user":"mary","level":"manage",`+more+`}`+"\n"))
			c.Close()
			if strings.HasPrefix(op, "update") && r.OK {
				t.Errorf("%s %s: %+v", op, more, r)
			}
		}
	}
	if kept() != was || b.restarts != 0 {
		t.Errorf("%s, was %s", kept(), was)
	}
	mpolicy.SaveUpdates(dir, "on")
	for _, level := range []string{"watch", "use"} {
		for _, op := range []string{"update", "update-start", "update-drop"} {
			if r := f.do(t, Request{Op: op, User: "mary", Level: level, Update: &link.Update{Job: theJob}}); r.Error != updateByOnly {
				t.Errorf("%s %s: %+v", op, level, r)
			}
		}
	}
	if r := f.update(t, "update-ask", link.Update{Job: theJob}); r.Error != mupdate.NoSuchJob {
		t.Errorf("%+v", r)
	}
	b2, _ := json.Marshal(f.do(t, Request{Op: "offers"}))
	if strings.Contains(string(b2), "take") {
		t.Errorf("%s", b2)
	}
}
