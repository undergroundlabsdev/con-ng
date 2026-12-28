// SPDX-License-Identifier: GPL-2.0-only

package sysupdate

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ErrBusy: an update is being written, or the unit is about to restart.
var ErrBusy = errors.New("an update is under way already")

// helperWait is how long the helper may take to be there: console-sync's rounds.
const helperWait = 30 * time.Second

// Client asks the helper. One thing at a time (ErrBusy).
type Client struct {
	Root string // "" for "/"
	Run  string // "" for DefaultRun
	busy sync.Mutex
	look sync.Mutex    // held while Startable asks, which anything else waits for
	wait time.Duration // helperWait; the tests' own
}

func (c *Client) root() string {
	if c.Root == "" {
		return "/"
	}
	return c.Root
}

func (c *Client) run() string {
	if c.Run == "" {
		return DefaultRun
	}
	return c.Run
}

// State is what is running, what was written, and what the next start runs.
func (c *Client) State() State { return ReadState(c.root(), c.run()) }

// Write streams an image of size bytes with that SHA-256 to the bank not running; with is
// the SHA-256 of the other image, kernel or system, of the same update. progress
// (may be nil) is told the bytes passed on. ctx is for the wait for the helper; after that a
// reader that ends early ends the write, which leaves that bank, never the running one,
// without a usable image. It returns once con-update has ended, however that is.
func (c *Client) Write(ctx context.Context, kind, sha256, with string, size int64, image io.Reader, progress func(int64)) (Reply, error) {
	return c.ask(ctx, Request{Op: "write", Kind: kind, SHA256: sha256, With: with, Size: size}, image, progress)
}

// Restart has the next start run the bank that was written, and restarts the unit. A failure whose
// Reply says OneSocket is one that oneSocket, the second yes, overrides.
func (c *Client) Restart(ctx context.Context, oneSocket bool) (Reply, error) {
	return c.ask(ctx, Request{Op: "restart", OneSocket: oneSocket}, nil, nil)
}

// Back is Restart into the other bank as it is, with nothing written to it since the unit started.
// con-update decides whether that bank can be started.
func (c *Client) Back(ctx context.Context, oneSocket bool) (Reply, error) {
	return c.ask(ctx, Request{Op: "restart", OneSocket: oneSocket, Back: true}, nil, nil)
}

// Startable asks con-update whether the other bank can be started, nil if so. It never makes an
// update busy: one that begins meanwhile waits for the answer.
func (c *Client) Startable(ctx context.Context) error {
	if !c.look.TryLock() {
		return ErrBusy
	}
	defer c.look.Unlock()
	if !c.busy.TryLock() {
		return ErrBusy
	}
	c.busy.Unlock()
	_, err := c.talk(ctx, Request{Op: "startable"}, nil, nil)
	return err
}

// begin takes the helper for one thing.
func (c *Client) begin() error {
	if !c.busy.TryLock() {
		return ErrBusy
	}
	c.look.Lock() // (none begins while busy is held)
	c.look.Unlock()
	return nil
}

// WriteJob is Write for a mothership's update (Request.Job).
func (c *Client) WriteJob(ctx context.Context, kind, sha256, with string, size int64, image io.Reader, progress func(int64)) (Reply, error) {
	return c.ask(ctx, Request{Op: "write", Kind: kind, SHA256: sha256, With: with, Size: size, Job: true}, image, progress)
}

// NotSound is why a mothership's update is refused on a unit whose running system is not known to
// be good (State.Unsound).
const NotSound = "this unit's running system is not confirmed: the other bank may be its only good one"

// ErrNoWord: the helper was told to go on with a job's restart and has said nothing after that, so
// it is not known what was done.
var ErrNoWord = errors.New("the unit's update helper ended without an answer")

// RestartJob restarts into the update with these images, for a mothership's job. Once the helper
// has looked at everything, commit writes down what is about to be done; its error ends it, with
// nothing done, and so does every other error but ErrNoWord.
func (c *Client) RestartJob(ctx context.Context, kernel, rootfs string, commit func(bank int) error) (Reply, error) {
	if err := c.begin(); err != nil {
		return Reply{}, err
	}
	defer c.busy.Unlock()
	conn, err := c.connect(ctx)
	if err != nil {
		return Reply{}, err
	}
	defer conn.Close()
	line, _ := json.Marshal(Request{Op: "restart", SHA256: kernel, With: rootfs, Job: true})
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return Reply{}, fmt.Errorf("the unit's update helper: %w", err)
	}
	r := bufio.NewReader(io.LimitReader(conn, 64<<10))
	hear := func() (rep Reply, err error) {
		line, err := r.ReadBytes('\n')
		if err != nil || json.Unmarshal(line, &rep) != nil {
			return Reply{}, ErrNoWord
		}
		if rep.Error != "" {
			err = errors.New(rep.Error)
		}
		return rep, err
	}
	rep, err := hear()
	switch {
	case errors.Is(err, ErrNoWord):
		return rep, errors.New(ErrNoWord.Error()) // nothing was done: it was not told to
	case err != nil:
		return rep, err
	case !rep.Ready:
		return rep, errors.New("the unit's update helper is another version's: restart the unit")
	}
	if err := commit(rep.Bank); err != nil {
		return rep, err
	}
	if _, err := io.WriteString(conn, goLine); err != nil {
		return rep, fmt.Errorf("the unit's update helper: %w", err) // it waits for the whole line
	}
	return hear()
}

// connect asks for the helper and waits for it.
func (c *Client) connect(ctx context.Context) (net.Conn, error) {
	request, socket := filepath.Join(c.run(), RequestFile), filepath.Join(c.run(), SocketFile)
	wait := c.wait
	if wait == 0 {
		wait = helperWait
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	if err := os.WriteFile(request, nil, 0o600); err != nil {
		return nil, fmt.Errorf("the update could not be asked for: %w", err)
	}
	for {
		if conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket); err == nil {
			return conn, nil
		}
		select {
		case <-ctx.Done():
			os.Remove(request)
			return nil, errors.New("the unit's update helper did not start (see the unit's log)")
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func (c *Client) ask(ctx context.Context, req Request, image io.Reader, progress func(int64)) (Reply, error) {
	if err := c.begin(); err != nil {
		return Reply{}, err
	}
	defer c.busy.Unlock()
	return c.talk(ctx, req, image, progress)
}

func (c *Client) talk(ctx context.Context, req Request, image io.Reader, progress func(int64)) (Reply, error) {
	conn, err := c.connect(ctx)
	if err != nil {
		return Reply{}, err
	}
	defer conn.Close()
	line, _ := json.Marshal(req)
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return Reply{}, fmt.Errorf("the unit's update helper: %w", err)
	}
	// The answer may come before the image is through: con-update refuses what it can as
	// early as it can.
	type answer struct {
		r   Reply
		err error
	}
	answered := make(chan answer, 1)
	go func() {
		var a answer
		line, err := bufio.NewReader(io.LimitReader(conn, 64<<10)).ReadBytes('\n')
		if err != nil || json.Unmarshal(line, &a.r) != nil {
			a.err = errors.New("the unit's update helper ended without an answer")
		}
		conn.SetWriteDeadline(time.Now()) // nothing more is sent
		answered <- a
	}()
	var readErr error
	if image != nil {
		buf := make([]byte, 64<<10)
		var sent int64
		for sent < req.Size {
			n, err := image.Read(buf[:min(int64(len(buf)), req.Size-sent)])
			if n > 0 {
				if _, werr := conn.Write(buf[:n]); werr != nil {
					break // the answer says why
				}
				sent += int64(n)
				if progress != nil {
					progress(sent)
				}
			}
			if err != nil && sent < req.Size {
				readErr = fmt.Errorf("the image ended after %d of %d bytes: %w", sent, req.Size, err)
				break
			}
		}
		conn.(*net.UnixConn).CloseWrite()
	}
	a := <-answered
	switch {
	case readErr != nil:
		return a.r, readErr
	case a.err != nil:
		return a.r, a.err
	case a.r.Error != "":
		return a.r, errors.New(a.r.Error)
	}
	return a.r, nil
}
