// SPDX-License-Identifier: GPL-2.0-only

// Package telnet is the client's side of Telnet (RFC 854, 855) for a defined system: bytes in,
// data and answers out. It reads and writes nothing itself. console-c/src/telnet.c is the same
// in C; both are tested with console-c/tests/fixtures/telnet/vectors.txt.
//
// It asks for nothing (what is behind the port may be no Telnet at all) and answers only a
// change of an option's state, so that no two ends can keep each other busy; a device that
// goes on all the same is given MaxAnswers.
package telnet

import "errors"

const (
	iac  = 255
	dont = 254
	do   = 253
	wont = 252
	will = 251
	sb   = 250
	brk  = 243
	se   = 240

	binary = 0
	echo   = 1
	sga    = 3
	ttype  = 24
	naws   = 31
)

// MaxAnswers is how many answers a device gets in a session.
const MaxAnswers = 256

// Terminal is what the device is told the terminal is; its size is 80 by 24, as an SSH
// system's.
const Terminal = "xterm"

// maxSub is what is kept of a subnegotiation: the only one read is a terminal type's, 2 bytes.
const maxSub = 64

// ErrNegotiating ends the session of a device that does not stop negotiating.
var ErrNegotiating = errors.New("the system does not stop negotiating")

// Break is the break as Telnet has it.
var Break = []byte{iac, brk}

type state byte

const (
	inData    state = iota
	inCommand       // after IAC
	inOption        // after IAC and DO, DONT, WILL or WONT (verb)
	inSub           // in a subnegotiation
	inSubIAC        // after IAC in one
)

// Client is one session. The zero value is a new one.
type Client struct {
	state   state
	verb    byte
	cr      bool // the last byte of data was a CR
	us, him [32]bool
	sub     []byte
	long    bool // the subnegotiation was longer than what is kept
	answers int
}

// ours and theirs are the options taken on this side and on the device's.
func ours(o byte) bool   { return o == binary || o == sga || o == ttype || o == naws }
func theirs(o byte) bool { return o == binary || o == echo || o == sga }

// In takes what the device sent: what of it is for the people is appended to data, what it is
// to be answered to answer. After an error the session is over.
func (c *Client) In(data, answer, b []byte) (_, _ []byte, err error) {
	for _, x := range b {
		switch c.state {
		case inData:
			switch {
			case x == iac:
				c.state = inCommand
				continue
			case x == 0 && c.cr && !c.him[binary]:
			default:
				data = append(data, x)
			}
			c.cr = x == '\r'
			continue
		case inOption:
			c.state = inData
			answer, err = c.option(answer, c.verb, x)
		case inSub:
			switch {
			case x == iac:
				c.state = inSubIAC
			default:
				c.keep(x)
			}
			continue
		case inSubIAC:
			if x == iac {
				c.state = inSub
				c.keep(x)
				continue
			}
			if x == se {
				c.state = inData
				answer, err = c.subnegotiated(answer)
				break
			}
			data = c.command(data, x) // cut off by another command
		case inCommand:
			data = c.command(data, x)
		}
		if err != nil {
			return data, answer, err
		}
	}
	return data, answer, nil
}

func (c *Client) command(data []byte, x byte) []byte {
	c.state = inData
	switch x {
	case iac:
		data = append(data, x)
		c.cr = false
	case do, dont, will, wont:
		c.state, c.verb = inOption, x
	case sb:
		c.state, c.sub, c.long = inSub, c.sub[:0], false
	}
	return data
}

func (c *Client) keep(x byte) {
	if len(c.sub) == maxSub {
		c.long = true
		return
	}
	c.sub = append(c.sub, x)
}

// reply appends one answer, if the device has any left.
func (c *Client) reply(answer []byte, b ...byte) ([]byte, error) {
	if c.answers == MaxAnswers {
		return answer, ErrNegotiating
	}
	c.answers++
	return append(answer, b...), nil
}

func (c *Client) option(answer []byte, verb, o byte) ([]byte, error) {
	switch verb {
	case will, wont:
		if !theirs(o) {
			if verb == will {
				return c.reply(answer, iac, dont, o)
			}
			return answer, nil
		}
		if on := verb == will; c.him[o] != on {
			c.him[o] = on
			if on {
				return c.reply(answer, iac, do, o)
			}
			return c.reply(answer, iac, dont, o)
		}
	case do, dont:
		if !ours(o) {
			if verb == do {
				return c.reply(answer, iac, wont, o)
			}
			return answer, nil
		}
		if on := verb == do; c.us[o] != on {
			c.us[o] = on
			switch {
			case !on:
				return c.reply(answer, iac, wont, o)
			case o == naws:
				return c.reply(answer, iac, will, o, iac, sb, naws, 0, 80, 0, 24, iac, se)
			}
			return c.reply(answer, iac, will, o)
		}
	}
	return answer, nil
}

// subnegotiated answers a subnegotiation: the terminal's type, once it was agreed to tell it.
func (c *Client) subnegotiated(answer []byte) ([]byte, error) {
	if c.long || len(c.sub) != 2 || c.sub[0] != ttype || c.sub[1] != 1 || !c.us[ttype] {
		return answer, nil
	}
	return c.reply(answer, append(append([]byte{iac, sb, ttype, 0}, Terminal...), iac, se)...)
}

// Out appends to sent what goes to the device for b, typed by people: at most two bytes for
// each.
func (c *Client) Out(sent, b []byte) []byte {
	for i, x := range b {
		sent = append(sent, x)
		switch {
		case x == iac:
			sent = append(sent, iac)
		case x == '\r' && !c.us[binary] && (i+1 == len(b) || b[i+1] != '\n'):
			sent = append(sent, 0)
		}
	}
	return sent
}
