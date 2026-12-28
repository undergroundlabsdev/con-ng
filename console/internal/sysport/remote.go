// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"con-ng/console/internal/systems"
)

// HostKeyChanged is Remote.Run's error when the server's host key is not the accepted one.
var HostKeyChanged = errors.New("the server's host key is not the accepted one")

// Remote runs the outbound client once, without a terminal, for a program of the unit's
// own that speaks with a server's command or subsystem (package offbox): the same pinned
// host key, algorithm lists and one-use askpass socket as the systems' connections.
type Remote struct {
	Client  string // the outbound client (Client if empty)
	Askpass string // the askpass helper (Askpass if empty)
	Dir     string // a folder only this account may enter, for the run's files
	Def     systems.Def
	Secret  systems.Secret // Password, and Key with KeyType: either, or both
}

// remoteCommand is the client's arguments: exactly one of subsystem and cmd is set.
func remoteCommand(d systems.Def, files clientFiles, key string, withPassword bool, subsystem, cmd string) ([]string, error) {
	args, err := command(d, files, key, withPassword)
	if err != nil {
		return nil, err
	}
	// command begins "-F /dev/null -tt -e none": no terminal here. The first value of an
	// option is the one the client takes: RSA keys of 2048 bits and more only.
	out := append([]string{"-F", "/dev/null", "-T", "-o", "RequiredRSASize=2048"}, args[5:]...)
	if subsystem != "" {
		host := out[len(out)-2:] // "--", HOST
		return append(append(out[:len(out)-2:len(out)-2], "-s"), append(host, subsystem)...), nil
	}
	return append(out, cmd), nil
}

// Run starts the client for a subsystem or a command, gives talk its two ends, and waits
// for it. The error is the client's own last line when it said why it ended, else talk's,
// else the command's.
func (r Remote) Run(ctx context.Context, subsystem, cmd string, talk func(in io.Writer, out io.Reader) error) error {
	if r.Client == "" {
		r.Client = Client
	}
	if r.Askpass == "" {
		r.Askpass = Askpass
	}
	tmp, err := os.MkdirTemp(r.Dir, "run-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	files := clientFiles{known: filepath.Join(tmp, "known"), key: filepath.Join(tmp, "key"), ask: filepath.Join(tmp, "ask")}
	keyType := ""
	if r.Secret.Key != "" {
		keyType = r.Secret.KeyType
	}
	args, err := remoteCommand(r.Def, files, keyType, r.Secret.Password != "", subsystem, cmd)
	if err != nil {
		return err
	}
	if err := writePrivate(files.known, alias(r.Def.N)+" "+r.Def.HostKey+"\n"); err != nil {
		return err
	}
	if keyType != "" {
		if err := writePrivate(files.key, r.Secret.Key); err != nil {
			return err
		}
	}
	var ask *askServer
	if r.Secret.Password != "" {
		if ask, err = listenAskpass(files.ask); err != nil {
			return err
		}
		defer ask.close()
	}
	c := exec.CommandContext(ctx, r.Client, args...)
	c.Env = environ(r.Askpass, files.ask)
	c.Dir = "/"
	c.WaitDelay = 2 * time.Second
	in, err := c.StdinPipe()
	if err != nil {
		return err
	}
	out, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	errPipe, err := c.StderrPipe()
	if err != nil {
		return err
	}
	if err := c.Start(); err != nil {
		return fmt.Errorf("the SSH client could not be started: %w", err)
	}
	if ask != nil {
		ask.serve(r.Secret.Password, c.Process.Pid)
	}
	said := &messages{}
	var reading sync.WaitGroup
	reading.Add(1)
	go func() {
		defer reading.Done()
		said.scan(errPipe)
	}()
	talkErr := talk(in, out)
	in.Close()
	if talkErr != nil {
		// Nothing more is wanted of it; the client may already have ended by itself, and
		// gets a moment to say why.
		t := time.AfterFunc(time.Second, func() { c.Process.Kill() })
		defer t.Stop()
	}
	io.Copy(io.Discard, out)
	reading.Wait()
	waitErr := c.Wait()
	if talkErr == nil && waitErr == nil {
		return nil
	}
	if ctx.Err() != nil {
		return errors.New("it took too long, and was given up")
	}
	last, changed := said.result()
	switch {
	case changed:
		return fmt.Errorf("%w%s", HostKeyChanged, said.typeNote())
	case last != "" && said.afterLogin():
		// Perhaps the server's own words: said as such, so that they pass for nothing else.
		return errors.New("said after the login: " + last)
	case last != "":
		return errors.New(last)
	case talkErr != nil:
		return talkErr
	}
	return fmt.Errorf("the server's command failed (%v)", waitErr)
}
