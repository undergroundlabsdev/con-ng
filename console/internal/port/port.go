// SPDX-License-Identifier: GPL-2.0-only

// Package port is what the console service knows of a serial port: bytes in and out,
// settings, two modem inputs and a break. Real ports and simulated ones both fit it.
package port

import (
	"errors"
	"fmt"
	"sort"
)

// Settings of a port's line.
type Settings struct {
	Baud     int    `json:"baud"`      // 300 ... 230400
	DataBits int    `json:"data_bits"` // 7 or 8
	Parity   string `json:"parity"`    // "N", "E", "O"
	StopBits int    `json:"stop_bits"` // 1 or 2
	RTSCTS   bool   `json:"rtscts"`
}

// Default is what a port has until it is told otherwise.
var Default = Settings{Baud: 9600, DataBits: 8, Parity: "N", StopBits: 1}

var bauds = map[int]bool{300: true, 600: true, 1200: true, 2400: true, 4800: true, 9600: true,
	19200: true, 38400: true, 57600: true, 115200: true, 230400: true}

// Bauds are the speeds a port can be set to, slowest first.
func Bauds() []int {
	out := make([]int, 0, len(bauds))
	for b := range bauds {
		out = append(out, b)
	}
	sort.Ints(out)
	return out
}

// Validate says whether the SLC16's ports can do these settings.
func (s Settings) Validate() error {
	if !bauds[s.Baud] {
		return fmt.Errorf("speed %d is not one the ports have", s.Baud)
	}
	if s.DataBits != 7 && s.DataBits != 8 {
		return errors.New("data bits must be 7 or 8")
	}
	if s.Parity != "N" && s.Parity != "E" && s.Parity != "O" {
		return errors.New("parity must be N, E or O")
	}
	if s.StopBits != 1 && s.StopBits != 2 {
		return errors.New("stop bits must be 1 or 2")
	}
	return nil
}

// String is the usual short form, "9600 8N1".
func (s Settings) String() string {
	out := fmt.Sprintf("%d %d%s%d", s.Baud, s.DataBits, s.Parity, s.StopBits)
	if s.RTSCTS {
		out += " RTS/CTS"
	}
	return out
}

// Port is one serial port, open.
type Port interface {
	// Read blocks until the device has sent something, and returns an error when the
	// port is closed or fails.
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Close() error
	Settings() Settings
	SetSettings(Settings) error
	// Lines reports the modem inputs: is the device asserting CTS, and DSR.
	Lines() (cts, dsr bool, err error)
	SendBreak() error
}

// Queuer is a port that can tell how many bytes it holds still to send (a serial port's
// output queue). A write to such a port returns only once all of it is queued, and the
// queue takes more only once it has nearly emptied (4 KiB on the SLC16's ports, over two
// minutes at 300 bit/s): its going down is how a slow port shows it is taking bytes.
type Queuer interface {
	Queued() (int, error)
}

// Emptier is a port that can tell whether everything written to it has left it, the bytes in
// the UART itself too (Queued does not count those) where its driver knows of them.
type Emptier interface {
	Empty() (bool, error)
}

// DTRDropper is a port with a DTR line, or one that may have it: DropDTR drops the line for
// DTRLength (ErrNoDTR: it has none after all), and calls dropped when it is down.
type DTRDropper interface {
	DropDTR(dropped func()) error
}

// ErrNoDTR is the answer of a port that has no DTR line.
var ErrNoDTR = errors.New("there is no DTR line on this port")

// Opener opens a port, and is called again to reopen it after a failure.
type Opener func() (Port, error)

// NoticeError is an error of a port's opener or reader whose text the people attached are
// told as it is, not as a "port error": a defined system's connection that closed, or a
// system that cannot be opened now, says why in its own words.
type NoticeError struct{ Text string }

func (e *NoticeError) Error() string { return e.Text }

// ErrGone is the answer to what was asked of a port that was closed meanwhile.
var ErrGone = errors.New("the port is closed")

// ErrNoAnswer is an adapter that did not do what it was asked within the limit: whoever says so
// has given the port up, and closes it.
var ErrNoAnswer = errors.New("no answer from the adapter")

// ErrNotYet is an opener's answer for a port that is there but cannot be opened yet: it is
// tried again, and nobody is told.
var ErrNotYet = errors.New("not open yet")
