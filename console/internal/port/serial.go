// SPDX-License-Identifier: GPL-2.0-only

package port

import (
	"fmt"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// BreakLength is how long a break lasts.
const BreakLength = 300 * time.Millisecond

var speeds = map[int]uint32{300: unix.B300, 600: unix.B600, 1200: unix.B1200, 2400: unix.B2400,
	4800: unix.B4800, 9600: unix.B9600, 19200: unix.B19200, 38400: unix.B38400,
	57600: unix.B57600, 115200: unix.B115200, 230400: unix.B230400}

type serial struct {
	f  *os.File
	mu sync.Mutex // s, and one change of settings at a time
	s  Settings
}

// OpenSerial returns an Opener for a real serial port (on the SLC16, /dev/ttyM0 to
// /dev/ttyM15). Each open sets the line raw with settings s, and throws away whatever was
// waiting in either direction.
func OpenSerial(path string, s Settings) Opener {
	return func() (Port, error) {
		if err := s.Validate(); err != nil {
			return nil, err
		}
		// Not blocking, so that reads go through Go's poller and Close ends a waiting Read.
		fd, err := unix.Open(path, unix.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: path, Err: err}
		}
		p := &serial{f: os.NewFile(uintptr(fd), path)}
		if err := p.apply(s); err != nil {
			p.f.Close()
			return nil, err
		}
		p.s = s
		p.control(func(fd int) error { return unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIOFLUSH) })
		return p, nil
	}
}

func (p *serial) control(fn func(fd int) error) error {
	rc, err := p.f.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := rc.Control(func(fd uintptr) { ferr = fn(int(fd)) }); err != nil {
		return err
	}
	return ferr
}

// apply puts the line in raw mode with settings s. It does not wait for output to drain:
// with flow control holding the line, that could be forever.
func (p *serial) apply(s Settings) error {
	return p.control(func(fd int) error {
		tio, err := unix.IoctlGetTermios(fd, unix.TCGETS)
		if err != nil {
			return fmt.Errorf("%s: reading the line settings: %w", p.f.Name(), err)
		}
		tio = termiosFor(*tio, s)
		if err := unix.IoctlSetTermios(fd, unix.TCSETS, tio); err != nil {
			return fmt.Errorf("%s: setting %v: %w", p.f.Name(), s, err)
		}
		return nil
	})
}

// termiosFor is base made raw, with the line settings s.
func termiosFor(tio unix.Termios, s Settings) *unix.Termios {
	tio.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR |
		unix.ICRNL | unix.IXON | unix.IXOFF | unix.IXANY | unix.INPCK
	tio.Oflag &^= unix.OPOST
	tio.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	tio.Cflag &^= unix.CBAUD | unix.CSIZE | unix.PARENB | unix.PARODD | unix.CSTOPB | unix.CRTSCTS
	tio.Cflag |= unix.CREAD | unix.CLOCAL | speeds[s.Baud]
	if s.DataBits == 7 {
		tio.Cflag |= unix.CS7
	} else {
		tio.Cflag |= unix.CS8
	}
	switch s.Parity {
	case "E":
		tio.Cflag |= unix.PARENB
	case "O":
		tio.Cflag |= unix.PARENB | unix.PARODD
	}
	if s.StopBits == 2 {
		tio.Cflag |= unix.CSTOPB
	}
	if s.RTSCTS {
		tio.Cflag |= unix.CRTSCTS
	}
	tio.Cc[unix.VMIN], tio.Cc[unix.VTIME] = 1, 0
	return &tio
}

func (p *serial) Read(b []byte) (int, error)  { return p.f.Read(b) }
func (p *serial) Write(b []byte) (int, error) { return p.f.Write(b) }
func (p *serial) Close() error                { return p.f.Close() }

func (p *serial) Settings() Settings {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.s
}

func (p *serial) SetSettings(s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.apply(s); err != nil {
		return err
	}
	p.s = s
	return nil
}

func (p *serial) Lines() (cts, dsr bool, err error) {
	var bits int
	err = p.control(func(fd int) error {
		var e error
		bits, e = unix.IoctlGetInt(fd, unix.TIOCMGET)
		return e
	})
	if err != nil {
		return false, false, err
	}
	return bits&unix.TIOCM_CTS != 0, bits&unix.TIOCM_DSR != 0, nil
}

// Queued is how many bytes the port holds still to send (TIOCOUTQ).
func (p *serial) Queued() (int, error) {
	var n int
	err := p.control(func(fd int) error {
		var e error
		n, e = unix.IoctlGetInt(fd, unix.TIOCOUTQ)
		return e
	})
	return n, err
}

// SendBreak holds the line in break for BreakLength. It sets and clears the break itself
// rather than ask for a timed one, which would first wait for all output to be sent.
func (p *serial) SendBreak() error {
	if err := p.control(func(fd int) error { return unix.IoctlSetInt(fd, unix.TIOCSBRK, 0) }); err != nil {
		return err
	}
	time.Sleep(BreakLength)
	return p.control(func(fd int) error { return unix.IoctlSetInt(fd, unix.TIOCCBRK, 0) })
}
