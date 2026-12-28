// SPDX-License-Identifier: GPL-2.0-only

package msock

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"

	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/pushed"
)

// The users that mothership gives the unit (docs/superpowers/specs/2026-12-25-pushed-users-design.md).
// con-uplink brings what it cannot read: the block goes on, whole, to who checks it.

// PushedUsers is package pushkeep's Keeper.
type PushedUsers interface {
	Key() link.Msg
	Begin() (end func(), ok bool)
	Take(ctx context.Context, block []byte) error
}

// MaxUsersLine is the longest line with a list, for the longest list this unit takes.
const MaxUsersLine = (pushed.MostList+pushed.Overhead+2)/3*4 + 64

// usersTime is how long con-uplink has to give the line (a variable for tests).
var usersTime = 30 * time.Second

func usersMark(m link.Msg) string {
	b, err := json.Marshal(m)
	if err != nil {
		return ""
	}
	h := sha512.Sum384(b)
	return hex.EncodeToString(h[:8])
}

func (s *Server) usersState() Reply {
	if s.PushedUsers == nil {
		return Reply{Error: "this unit takes no users from a mothership"}
	}
	m := s.PushedUsers.Key()
	return Reply{OK: true, UsersMark: usersMark(m), UsersKey: &m}
}

// takeUsers takes a list. There is room for one at work and one that waits: a further one is told
// busy before a byte of it is read.
func (s *Server) takeUsers(c net.Conn, br *bufio.Reader) {
	if s.PushedUsers == nil {
		s.refuse(c, "this unit takes no users from a mothership")
		return
	}
	end, ok := s.PushedUsers.Begin()
	if !ok {
		s.refuse(c, link.Busy)
		return
	}
	defer end()
	c.SetReadDeadline(time.Now().Add(usersTime))
	block, err := readUsers(br)
	c.SetReadDeadline(time.Time{})
	if err != nil {
		s.refuse(c, err.Error())
		return
	}
	// The link may end while the list waits for its turn: con-uplink then closes this connection.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		br.ReadByte() //nolint:errcheck // whatever it is, nothing more is to come
		cancel()
	}()
	if err := s.PushedUsers.Take(ctx, block); err != nil {
		s.refuse(c, err.Error())
		return
	}
	s.answer(c, Reply{OK: true})
}

func readUsers(br *bufio.Reader) ([]byte, error) {
	line, err := bufio.NewReader(io.LimitReader(br, MaxUsersLine+1)).ReadBytes('\n')
	if err != nil {
		if len(line) > MaxUsersLine {
			return nil, pushed.ErrLength
		}
		return nil, errors.New("no list")
	}
	const before, after = `{"users":"`, "\"}\n"
	b, ok := bytes.CutPrefix(line, []byte(before))
	if ok {
		b, ok = bytes.CutSuffix(b, []byte(after))
	}
	if !ok {
		return nil, pushed.ErrForm
	}
	n, err := base64.StdEncoding.Strict().Decode(b, b)
	if err != nil {
		return nil, pushed.ErrForm
	}
	return b[:n], nil
}
