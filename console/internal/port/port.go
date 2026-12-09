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

// Opener opens a port, and is called again to reopen it after a failure.
type Opener func() (Port, error)
