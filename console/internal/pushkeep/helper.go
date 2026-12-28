// SPDX-License-Identifier: GPL-2.0-only

package pushkeep

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"con-ng/console/internal/pushed"
	"con-ng/console/internal/refusal"
)

// DefaultHelper is con-uplink's program, whose first words pushed-new and pushed-open are the helper
// (package pushed). It runs under the service's own account.
const DefaultHelper = "/usr/bin/con-uplink"

// helperTime is how long the helper may take (a variable for tests).
var helperTime = 30 * time.Second

// ErrNotChecked: the helper gave no answer; the list may be a good one.
var ErrNotChecked = errors.New("not checked")

var errTooMuch = errors.New("it says too much")

// run runs the helper and gives what it wrote, at most most bytes: at the first more it is ended.
func run(path, word string, most int, question func(w io.Writer) error) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), helperTime)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, word)
	cmd.Env, cmd.Dir, cmd.WaitDelay = []string{}, "/", time.Second
	out, said := &kept{most: most, over: cancel}, &kept{most: 1024}
	cmd.Stdout, cmd.Stderr = out, said
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	if question != nil {
		question(in) //nolint:errcheck // a helper that does not read to the end has its reason, below
	}
	in.Close()
	err = cmd.Wait()
	switch {
	case out.more:
		return nil, errTooMuch
	case ctx.Err() != nil:
		return nil, fmt.Errorf("it did not end within %v", helperTime)
	case err != nil:
		return nil, fmt.Errorf("%w: %s", err, refusal.Clip(strings.TrimSpace(said.buf.String())))
	}
	return out.buf.Bytes(), nil
}

// kept keeps what is written to it up to a size. At the first byte more it calls over, or without
// one drops the rest.
type kept struct {
	buf  bytes.Buffer // not embedded: its ReadFrom would pass Write by
	most int
	more bool
	over func()
}

func (b *kept) Write(p []byte) (int, error) {
	room := b.most - b.buf.Len()
	if len(p) <= room {
		return b.buf.Write(p)
	}
	b.more = true
	if b.over != nil {
		b.over()
		return 0, errTooMuch
	}
	b.buf.Write(p[:room])
	return len(p), nil
}

// newPair has the helper make a pair.
func newPair(path string) (seed, public []byte, err error) {
	b, err := run(path, "pushed-new", pushed.SeedSize+pushed.PublicSize, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("the key pair could not be made: %w", err)
	}
	if len(b) != pushed.SeedSize+pushed.PublicSize {
		return nil, nil, errors.New("the key pair could not be made: its size is wrong")
	}
	return b[:pushed.SeedSize], b[pushed.SeedSize:], nil
}

// open has the helper check and decrypt a block. The error is ErrNotChecked, with why, or the
// helper's reason for a refusal.
func open(path string, cert, seed, block []byte, inUse *pushed.Header, most int) ([]byte, error) {
	b, err := run(path, "pushed-open", most+len("ok\n"), func(w io.Writer) error {
		return pushed.WriteQuestion(w, cert, seed, inUse, block)
	})
	if errors.Is(err, errTooMuch) {
		return nil, fmt.Errorf("the list has more than %d bytes, which is what this unit takes", most)
	} else if err != nil {
		return nil, fmt.Errorf("%w (%v)", ErrNotChecked, err)
	}
	if list, ok := bytes.CutPrefix(b, []byte("ok\n")); ok {
		return list, nil
	}
	line, ok := strings.CutPrefix(strings.TrimSuffix(string(b), "\n"), "refused: ")
	if !ok {
		return nil, fmt.Errorf("%w (no answer)", ErrNotChecked)
	}
	return nil, errors.New(refusal.Clip(line))
}
