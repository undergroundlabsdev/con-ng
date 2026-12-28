// SPDX-License-Identifier: GPL-2.0-only

package snapshot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
)

func init() { every = 5 * time.Millisecond }

// device is a port's far end. Whatever is sent to it fails the test.
type device struct {
	t    *testing.T
	h    *hub.Hub
	in   chan []byte
	left []byte
	stop func()
}

func newDevice(t *testing.T) *device {
	d := &device{t: t, in: make(chan []byte)}
	d.h = hub.New("dev", func() (port.Port, error) { return &line{d: d, closed: make(chan struct{})}, nil })
	d.h.RetryDelay = time.Millisecond
	var ctx context.Context
	ctx, d.stop = context.WithCancel(context.Background())
	t.Cleanup(d.stop)
	d.h.Logged(true)
	go d.h.Run(ctx)
	d.open()
	return d
}

func (d *device) open() {
	until(d.t, "open", func() bool { return d.h.State() == "open" })
}

// send returns once the hub has it.
func (d *device) send(s string) {
	d.t.Helper()
	to := d.h.Pos() + uint64(len(s))
	d.in <- []byte(s)
	until(d.t, "taken", func() bool { return d.h.Pos() >= to })
}

type line struct {
	d      *device
	closed chan struct{}
	once   sync.Once
}

func (l *line) Read(p []byte) (int, error) {
	if len(l.d.left) == 0 {
		select {
		case l.d.left = <-l.d.in:
			if l.d.left == nil {
				return 0, errors.New("gone")
			}
		case <-l.closed:
			return 0, io.EOF
		}
	}
	n := copy(p, l.d.left)
	l.d.left = l.d.left[n:]
	return n, nil
}
func (l *line) Write(p []byte) (int, error) {
	l.d.t.Errorf("sent to the device: %q", p)
	return len(p), nil
}
func (l *line) SendBreak() error                { l.d.t.Error("a break sent to the device"); return nil }
func (l *line) Close() error                    { l.once.Do(func() { close(l.closed) }); return nil }
func (l *line) Settings() port.Settings         { return port.Default }
func (l *line) SetSettings(port.Settings) error { return nil }
func (l *line) Lines() (bool, bool, error)      { return true, true, nil }

func until(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !f(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not within 20 s: %s", what)
		}
	}
}

// card is a storage that can hang and fail.
type card struct {
	folder
	mu   sync.Mutex
	hang chan struct{} // not nil: every call waits for it
	fail error
	ops  []string
}

func (c *card) at(op, name string) error {
	c.mu.Lock()
	hang := c.hang
	c.mu.Unlock()
	if hang != nil {
		<-hang
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ops = append(c.ops, op+" "+filepath.Ext(name))
	return c.fail
}
func (c *card) set(hang chan struct{}, fail error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hang, c.fail = hang, fail
}
func (c *card) List() ([]string, error) {
	if err := c.at("list", ""); err != nil {
		return nil, err
	}
	return c.folder.List()
}
func (c *card) Make(name string) error { return errors.Join(c.at("make", name), c.folder.Make(name)) }
func (c *card) Append(name string, b []byte) error {
	if err := c.at("append", name); err != nil {
		return err
	}
	return c.folder.Append(name, b)
}
func (c *card) ReadAt(name string, b []byte, at int64) (int, error) {
	if err := c.at("read", name); err != nil {
		return 0, err
	}
	return c.folder.ReadAt(name, b, at)
}
func (c *card) Rename(a, b string) error {
	return errors.Join(c.at("rename", b), c.folder.Rename(a, b))
}
func (c *card) Remove(name string) error {
	return errors.Join(c.at("remove", name), c.folder.Remove(name))
}
func (c *card) Sync() error { return c.at("sync", "") }

type rig struct {
	t      *testing.T
	k      *Keeper
	run    string
	card   *card
	mu     sync.Mutex
	clock  time.Duration
	wall   time.Time
	logged []string
}

// newRig is a keeper, not started yet, with a log storage (or none).
func newRig(t *testing.T, storage bool) *rig {
	r := &rig{t: t, run: t.TempDir(), clock: time.Hour, wall: time.Date(2026, 12, 25, 3, 41, 7, 0, time.UTC)}
	if storage {
		r.card = &card{folder: folder{t.TempDir(), true}}
	}
	r.again()
	return r
}

// again is the service started again, with the same folders.
func (r *rig) again() {
	r.k = New(r.run, Default, func(f string, a ...any) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.logged = append(r.logged, fmt.Sprintf(f, a...))
	})
	r.k.clock = func() time.Duration { r.mu.Lock(); defer r.mu.Unlock(); return r.clock }
	r.k.now = func() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return r.wall }
	if r.card != nil {
		r.k.storage(r.card)
	}
	k := r.k
	r.t.Cleanup(func() {
		if r.card != nil {
			r.card.mu.Lock()
			if r.card.hang != nil {
				close(r.card.hang)
				r.card.hang = nil
			}
			r.card.mu.Unlock()
		}
		<-k.End()
	})
}

func (r *rig) wait(d time.Duration) {
	r.mu.Lock()
	r.clock += d
	r.wall = r.wall.Add(d)
	r.mu.Unlock()
	r.k.mu.Lock()
	r.k.kick()
	r.k.mu.Unlock()
}

// settle waits until two rounds have looked at everything as it is now.
func (r *rig) settle() { time.Sleep(12 * every) }

func (r *rig) port(n int) *device {
	d := newDevice(r.t)
	r.k.Port(n, d.h, fmt.Sprintf("port %d (sw), 9600 8N1", n), Serial, false)
	return d
}

// alert has the device send a line that alerts.
func (r *rig) alert(n int, d *device, s string) {
	at := d.h.Pos()
	d.send(s + "\r\n")
	r.k.Alert(n, at, "the device sent: "+s)
}

func all(int) bool { return true }

func (r *rig) text(n int, id string) string {
	r.t.Helper()
	var b strings.Builder
	buf := make([]byte, 5000)
	for {
		m, err := r.k.Read(n, id, buf, int64(b.Len()))
		if err != nil {
			r.t.Fatalf("%s: %v", id, err)
		}
		if m == 0 {
			return b.String()
		}
		b.Write(buf[:m])
	}
}

// whole waits until port n's last alert has its snapshot, and that is whole.
func (r *rig) whole(n int) string {
	r.t.Helper()
	id := ""
	until(r.t, "a whole snapshot", func() bool {
		id, _ = r.k.Of(n)
		for _, i := range r.k.List(all) {
			if i.ID == id && !i.Running {
				return true
			}
		}
		return false
	})
	return r.text(n, id)
}

func has(t *testing.T, text string, parts ...string) {
	t.Helper()
	rest := text
	for _, p := range parts {
		_, after, ok := strings.Cut(rest, p)
		if !ok {
			t.Fatalf("%q is not there, in its turn, in:\n%.900s ... %s", p, text, text[max(0, len(text)-300):])
		}
		rest = after
	}
}

func hasNot(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if strings.Contains(text, p) {
			t.Fatalf("%q is in:\n%.3000s", p, text)
		}
	}
}

func (r *rig) names(dir string) []string {
	ents, _ := os.ReadDir(filepath.Join(dir, Folder))
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}
