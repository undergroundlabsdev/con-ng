// SPDX-License-Identifier: GPL-2.0-only

package port

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// BreakLength is how long a break lasts.
const BreakLength = 300 * time.Millisecond

// DTRLength is how long DTR stays down when it is dropped to hang up.
const DTRLength = time.Second

var speeds = map[int]uint32{300: unix.B300, 600: unix.B600, 1200: unix.B1200, 2400: unix.B2400,
	4800: unix.B4800, 9600: unix.B9600, 19200: unix.B19200, 38400: unix.B38400,
	57600: unix.B57600, 115200: unix.B115200, 230400: unix.B230400}

type serial struct {
	f       *os.File
	adapter bool       // a USB adapter's: what its driver made of the settings is looked at
	mu      sync.Mutex // s, and one change of settings at a time
	s       Settings
}

// OpenSerial returns an Opener for a real serial port (on the SLC16, /dev/ttyM0 to
// /dev/ttyM15). Each open sets the line raw with settings s, and throws away whatever was
// waiting in either direction.
func OpenSerial(path string, s Settings) Opener { return opener(path, s, false) }

// OpenAdapter is OpenSerial for a USB adapter: opened and set in the same way, but its
// driver may not take a setting, and says so only in the settings it then has.
func OpenAdapter(path string, s Settings) Opener { return opener(path, s, true) }

func opener(path string, s Settings, adapter bool) Opener {
	return func() (Port, error) {
		if err := s.Validate(); err != nil {
			return nil, err
		}
		// Not blocking, so that reads go through Go's poller and Close ends a waiting Read.
		fd, err := unix.Open(path, unix.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: path, Err: err}
		}
		p := &serial{f: os.NewFile(uintptr(fd), path), adapter: adapter}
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
		if !p.adapter {
			return nil
		}
		now, err := unix.IoctlGetTermios(fd, unix.TCGETS)
		if err != nil {
			return fmt.Errorf("%s: reading the line settings: %w", p.f.Name(), err)
		}
		mask := uint32(unix.CBAUD | unix.CSIZE | unix.PARENB | unix.CSTOPB | unix.CRTSCTS)
		if tio.Cflag&unix.PARENB != 0 {
			mask |= unix.PARODD
		}
		if (now.Cflag^tio.Cflag)&mask != 0 {
			return fmt.Errorf("the adapter does not take %v", s)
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

// Close closes the line. An adapter's output is thrown away first: the kernel waits for a
// device that takes nothing (flow control), a second in our kernels, 30 in others. A driver
// may keep its own queue all the same (usb-serial's do), so whoever closes an adapter lets
// nothing wait for it (usbport's guard).
func (p *serial) Close() error {
	if p.adapter {
		p.control(func(fd int) error { return unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCOFLUSH) })
	}
	return p.f.Close()
}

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
		if p.adapter {
			p.apply(p.s)
		}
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

// Empty is whether nothing is still to be sent, in the queue or, where the driver can tell
// (TIOCSERGETLSR), in the UART.
func (p *serial) Empty() (bool, error) {
	if n, err := p.Queued(); err != nil || n > 0 {
		return false, err
	}
	empty := true
	err := p.control(func(fd int) error {
		if lsr, e := unix.IoctlGetInt(fd, unix.TIOCSERGETLSR); e == nil {
			empty = lsr&serTEMT != 0
		}
		return nil
	})
	return empty, err
}

// serTEMT is TIOCSER_TEMT of linux/serial.h: the transmitter is empty.
const serTEMT = 1

// SendBreak holds the line in break for BreakLength. It sets and clears the break itself
// rather than ask for a timed one, which would first wait for all output to be sent.
func (p *serial) SendBreak() error {
	if err := p.control(func(fd int) error { return unix.IoctlSetInt(fd, unix.TIOCSBRK, 0) }); err != nil {
		return err
	}
	time.Sleep(BreakLength)
	return p.control(func(fd int) error { return unix.IoctlSetInt(fd, unix.TIOCCBRK, 0) })
}

// HasDTR says whether the serial device at path has a DTR line: a USB device's own console
// (CDC-ACM, ttyACMn) has only a message for it.
func HasDTR(path string) bool { return !strings.HasPrefix(filepath.Base(path), "ttyACM") }

// DropDTR takes DTR away for DTRLength: a device that looks at the line ends its session.
// (Should the program end meanwhile, it need not raise it: closing the port drops the line in
// any case, HUPCL being on, and the next open raises it.)
func (p *serial) DropDTR(dropped func()) error {
	if !HasDTR(p.f.Name()) {
		return ErrNoDTR
	}
	dtr := func(req uint) error {
		return p.control(func(fd int) error { return unix.IoctlSetPointerInt(fd, req, unix.TIOCM_DTR) })
	}
	if err := dtr(unix.TIOCMBIC); err != nil {
		return err
	}
	dropped()
	time.Sleep(DTRLength)
	return dtr(unix.TIOCMBIS)
}
