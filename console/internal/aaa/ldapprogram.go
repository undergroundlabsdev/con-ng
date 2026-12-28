// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"
)

// LDAPProgram runs the program that talks to the directory (con-aaa-tls).
type LDAPProgram struct {
	Path  string
	Limit time.Duration // 0: a login 22 s, a round 6 minutes
}

// cutBuffer takes no more than its limit: a longer answer is none. (The buffer is no embedded one:
// its ReadFrom would go past Write.)
type cutBuffer struct {
	b    bytes.Buffer
	most int
}

func (b *cutBuffer) Write(p []byte) (int, error) {
	if b.b.Len()+len(p) > b.most {
		return 0, errors.New("too long an answer")
	}
	return b.b.Write(p)
}

// Ask puts one question. Any end but exit status 0 is an error, whatever was said before it.
func (p LDAPProgram) Ask(ctx context.Context, round bool, question []byte) ([]byte, error) {
	word, limit, most := "ldap-login", 22*time.Second, 64<<10
	if round {
		word, limit, most = "ldap-round", ldapRoundMax+time.Minute, 6<<20
	}
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(p.Limit, limit))
	defer cancel()
	out := &cutBuffer{most: most}
	cmd := exec.CommandContext(ctx, p.Path, word)
	cmd.Env = []string{}
	cmd.Stdin, cmd.Stdout = bytes.NewReader(question), out
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, fmt.Errorf("%s: %w", word, err)
	}
	return out.b.Bytes(), nil
}
