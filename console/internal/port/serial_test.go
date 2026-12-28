// SPDX-License-Identifier: GPL-2.0-only

package port

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// ptyPair makes a pseudo-terminal: the master end for the test, the slave's path for the
// code under test. It stands in for a serial port: termios settings stick to it.
func ptyPair(t *testing.T) (*os.File, string) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no pseudo-terminals here: %v", err)
	}
	t.Cleanup(func() { m.Close() })
	var n int
	err = withFd(m, func(fd int) error {
		if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
			return err
		}
		n, err = unix.IoctlGetInt(fd, unix.TIOCGPTN)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return m, fmt.Sprintf("/dev/pts/%d", n)
}

func withFd(f *os.File, fn func(fd int) error) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := rc.Control(func(fd uintptr) { ferr = fn(int(fd)) }); err != nil {
		return err
	}
	return ferr
}

// termiosOf reads the settings the line has now, through a second descriptor.
func termiosOf(t *testing.T, path string) *unix.Termios {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	tio, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	return tio
}

func readWithin(t *testing.T, f interface{ Read([]byte) (int, error) }, want string) {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		buf := make([]byte, 0, 64)
		one := make([]byte, 64)
		for len(buf) < len(want) {
			n, err := f.Read(one)
			if err != nil {
				break
			}
			buf = append(buf, one[:n]...)
		}
		got <- string(buf)
	}()
	select {
	case g := <-got:
		if g != want {
			t.Errorf("read %q, want %q", g, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("nothing read within 3 s (want %q)", want)
	}
}

func TestSerialData(t *testing.T) {
	m, slave := ptyPair(t)
	p, err := OpenSerial(slave, Default)()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	// Raw both ways: no line editing, no echo, no CR/LF changes.
	m.Write([]byte("show ver\r"))
	readWithin(t, p, "show ver\r")
	p.Write([]byte("a\nb"))
	readWithin(t, m, "a\nb")
}

// A serial port tells its output queue. A pseudo-terminal hands what is written straight
// to its other end, so its queue is always empty: this checks the ioctl, not a count.
func TestSerialQueued(t *testing.T) {
	m, slave := ptyPair(t)
	p, err := OpenSerial(slave, Default)()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	q, ok := p.(Queuer)
	if !ok {
		t.Fatal("a serial port does not tell its queue")
	}
	p.Write([]byte("hello"))
	if n, err := q.Queued(); err != nil || n != 0 {
		t.Fatalf("Queued() = %d, %v", n, err)
	}
	readWithin(t, m, "hello")
	p.Close()
	if _, err := q.Queued(); err == nil {
		t.Fatal("Queued() of a closed port gave no error")
	}
}

func TestSerialCloseEndsRead(t *testing.T) {
	_, slave := ptyPair(t)
	p, err := OpenSerial(slave, Default)()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := p.Read(make([]byte, 16))
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	p.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Error("Read after Close returned no error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not end a waiting Read")
	}
}

func TestSerialSettings(t *testing.T) {
	_, slave := ptyPair(t)
	p, err := OpenSerial(slave, Default)()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	cases := []struct {
		s     Settings
		speed uint32
	}{
		{Settings{Baud: 300, DataBits: 8, Parity: "N", StopBits: 1}, unix.B300},
		{Settings{Baud: 9600, DataBits: 8, Parity: "N", StopBits: 1}, unix.B9600},
		{Settings{Baud: 115200, DataBits: 8, Parity: "N", StopBits: 2}, unix.B115200},
		{Settings{Baud: 230400, DataBits: 8, Parity: "N", StopBits: 1, RTSCTS: true}, unix.B230400},
	}
	for _, c := range cases {
		if err := p.SetSettings(c.s); err != nil {
			t.Fatalf("%v: %v", c.s, err)
		}
		if p.Settings() != c.s {
			t.Errorf("Settings() = %v after setting %v", p.Settings(), c.s)
		}
		tio := termiosOf(t, slave)
		if tio.Cflag&unix.CBAUD != c.speed {
			t.Errorf("%v: speed bits %#o, want %#o", c.s, tio.Cflag&unix.CBAUD, c.speed)
		}
		if (tio.Cflag&unix.CSTOPB != 0) != (c.s.StopBits == 2) {
			t.Errorf("%v: stop bits wrong", c.s)
		}
		if (tio.Cflag&unix.CRTSCTS != 0) != c.s.RTSCTS {
			t.Errorf("%v: flow control bit wrong", c.s)
		}
		if tio.Cflag&(unix.CLOCAL|unix.CREAD) != unix.CLOCAL|unix.CREAD {
			t.Errorf("%v: CLOCAL and CREAD must be on", c.s)
		}
		if tio.Lflag&(unix.ICANON|unix.ECHO|unix.ISIG|unix.IEXTEN) != 0 || tio.Oflag&unix.OPOST != 0 ||
			tio.Iflag&(unix.ICRNL|unix.IXON|unix.ISTRIP|unix.INLCR|unix.IGNCR) != 0 {
			t.Errorf("%v: not raw (iflag %#o oflag %#o lflag %#o)", c.s, tio.Iflag, tio.Oflag, tio.Lflag)
		}
	}
	before := *termiosOf(t, slave)
	if err := p.SetSettings(Settings{Baud: 1234, DataBits: 8, Parity: "N", StopBits: 1}); err == nil {
		t.Error("a speed the ports do not have is accepted")
	}
	if after := *termiosOf(t, slave); after != before {
		t.Error("refused settings changed the line")
	}
}

// A pseudo-terminal always reads back 8 data bits and no parity (the kernel's pty driver
// forces them), so data bits and parity are checked on the settings computed for a line.
func TestTermiosFor(t *testing.T) {
	cases := []struct {
		s      Settings
		size   uint32
		parity uint32
	}{
		{Settings{Baud: 9600, DataBits: 7, Parity: "E", StopBits: 1}, unix.CS7, unix.PARENB},
		{Settings{Baud: 9600, DataBits: 8, Parity: "O", StopBits: 1}, unix.CS8, unix.PARENB | unix.PARODD},
		{Settings{Baud: 9600, DataBits: 8, Parity: "N", StopBits: 1}, unix.CS8, 0},
		{Settings{Baud: 9600, DataBits: 7, Parity: "O", StopBits: 2}, unix.CS7, unix.PARENB | unix.PARODD},
	}
	for _, c := range cases {
		// Start from a line with every bit this could leave set, so a missing clear shows.
		base := unix.Termios{Cflag: unix.CSIZE | unix.PARENB | unix.PARODD | unix.CSTOPB | unix.CRTSCTS | unix.CBAUD}
		tio := termiosFor(base, c.s)
		if tio.Cflag&unix.CSIZE != c.size || tio.Cflag&(unix.PARENB|unix.PARODD) != c.parity {
			t.Errorf("%v: cflag %#o", c.s, tio.Cflag)
		}
		if (tio.Cflag&unix.CSTOPB != 0) != (c.s.StopBits == 2) || tio.Cflag&unix.CRTSCTS != 0 || tio.Cflag&unix.CBAUD != unix.B9600 {
			t.Errorf("%v: stop, flow or speed bits wrong: cflag %#o", c.s, tio.Cflag)
		}
	}
}

func TestSerialLinesAndBreak(t *testing.T) {
	_, slave := ptyPair(t)
	p, err := OpenSerial(slave, Default)()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	// A pseudo-terminal has no modem lines: an error, not a guess.
	if _, _, err := p.Lines(); err == nil {
		t.Error("Lines on a pseudo-terminal gives no error")
	}
	start := time.Now()
	if err := p.SendBreak(); err != nil {
		t.Errorf("SendBreak: %v", err)
	}
	if d := time.Since(start); d < 200*time.Millisecond || d > 2*time.Second {
		t.Errorf("the break lasted %v; want about 300 ms", d)
	}
}

func TestSerialMissingAndBadSettings(t *testing.T) {
	if _, err := OpenSerial("/nonexistent/ttyM0", Default)(); err == nil {
		t.Error("opening a missing device gives no error")
	}
	_, slave := ptyPair(t)
	if _, err := OpenSerial(slave, Settings{Baud: 9600, DataBits: 6, Parity: "N", StopBits: 1})(); err == nil {
		t.Error("opening with settings the ports cannot do gives no error")
	}
}

func TestSimReopen(t *testing.T) {
	s := NewSim("dev")
	s.Close()
	buf := make([]byte, 256)
	for i := 0; ; i++ { // what was sent before the close, then the end
		if _, err := s.Read(buf); err != nil {
			break
		}
		if i > 10 {
			t.Fatal("a closed simulated port never ends")
		}
	}
	s.Reopen()
	s.Emit("hello")
	if n, err := s.Read(buf); err != nil || !strings.Contains(string(buf[:n]), "hello") {
		t.Errorf("after Reopen: %q, %v", buf[:n], err)
	}
}

// A pseudo-terminal keeps to 8 data bits without parity whatever it is told, as a USB
// adapter's driver may: an adapter's port says so and keeps what it had, a serial port's
// (whose driver is ours) does not look.
func TestAdapterSaysWhatTheDriverRefused(t *testing.T) {
	m, slave := ptyPair(t)
	p, err := OpenAdapter(slave, Default)()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	odd := Settings{Baud: 19200, DataBits: 7, Parity: "E", StopBits: 1}
	if err := p.SetSettings(odd); err == nil || err.Error() != "the adapter does not take 19200 7E1" {
		t.Errorf("%v", err)
	}
	if p.Settings() != Default || termiosOf(t, slave).Cflag&unix.CBAUD != unix.B9600 {
		t.Errorf("the old settings did not stay: %v", p.Settings())
	}
	fast := Settings{Baud: 115200, DataBits: 8, Parity: "N", StopBits: 2, RTSCTS: true}
	if err := p.SetSettings(fast); err != nil || p.Settings() != fast {
		t.Error(err, p.Settings())
	}
	m.Write([]byte("hi"))
	readWithin(t, p, "hi")
	if _, err := OpenAdapter(slave, odd)(); err == nil {
		t.Error("opened with settings the driver refused")
	}
	if s, err := OpenSerial(slave, odd)(); err != nil {
		t.Error(err)
	} else {
		s.Close()
	}
}

// A USB device's own console has no DTR line; a pseudo-terminal has no modem lines at all,
// and says so at once.
func TestDropDTR(t *testing.T) {
	for path, want := range map[string]bool{"/dev/ttyM0": true, "/dev/ttyS4": true, "/dev/ttyUSB0": true, "/dev/ttyACM0": false} {
		if HasDTR(path) != want {
			t.Errorf("HasDTR(%s) = %v", path, !want)
		}
	}
	_, slave := ptyPair(t)
	p, err := OpenSerial(slave, Default)()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	start := time.Now()
	if err := p.(DTRDropper).DropDTR(func() { t.Error("dropped") }); err == nil || time.Since(start) > DTRLength/2 {
		t.Errorf("a pseudo-terminal: %v after %v", err, time.Since(start))
	}
	s := p.(*serial)
	s.f = os.NewFile(s.f.Fd(), "/dev/ttyACM0")
	if err := s.DropDTR(nil); err != ErrNoDTR {
		t.Errorf("ttyACM0: %v", err)
	}
}

// A pseudo-terminal has no UART to ask: its queue alone counts.
func TestEmpty(t *testing.T) {
	master, slave := ptyPair(t)
	p, err := OpenSerial(slave, Default)()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if empty, err := p.(Emptier).Empty(); err != nil || !empty {
		t.Errorf("nothing written: %v, %v", empty, err)
	}
	if _, err := p.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 1)
	master.Read(b)
	if empty, err := p.(Emptier).Empty(); err != nil || !empty {
		t.Errorf("all taken: %v, %v", empty, err)
	}
}
