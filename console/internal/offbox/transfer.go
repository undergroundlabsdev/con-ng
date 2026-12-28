// SPDX-License-Identifier: GPL-2.0-only

package offbox

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// The two ways a copy goes to the server, each over one run of the SSH client: SFTP
// (version 3, the few requests needed here) and the older SCP protocol, for servers that
// have no SFTP.

// SFTP version 3's packets and answers used here.
const (
	fxInit    = 1
	fxVersion = 2
	fxOpen    = 3
	fxClose   = 4
	fxWrite   = 6
	fxRemove  = 13
	fxStat    = 17
	fxRename  = 18
	fxStatus  = 101
	fxHandle  = 102
	fxAttrs   = 105

	fxfWrite = 0x02
	fxfCreat = 0x08
	fxfExcl  = 0x20

	fxOK         = 0
	fxNoSuchFile = 2
)

// maxPacket is the largest answer read: the ones asked for are far smaller.
const maxPacket = 64 << 10

type sftp struct {
	in  io.Writer
	out io.Reader
	id  uint32
	// sure: the server has answered the last request, so what became of it is known
	sure bool
}

// errNoSuchFile: what is to be removed is not there.
var errNoSuchFile = errors.New("no such file")

func str(b []byte, s string) []byte {
	return append(binary.BigEndian.AppendUint32(b, uint32(len(s))), s...)
}

func (s *sftp) send(typ byte, body []byte) error {
	p := binary.BigEndian.AppendUint32(nil, uint32(len(body)+1))
	_, err := s.in.Write(append(append(p, typ), body...))
	return err
}

func (s *sftp) receive() (typ byte, body []byte, err error) {
	var head [4]byte
	if _, err := io.ReadFull(s.out, head[:]); err != nil {
		return 0, nil, errors.New("the server ended the SFTP session")
	}
	n := binary.BigEndian.Uint32(head[:])
	if n < 1 || n > maxPacket {
		return 0, nil, errors.New("the server does not speak SFTP")
	}
	body = make([]byte, n)
	if _, err := io.ReadFull(s.out, body); err != nil {
		return 0, nil, errors.New("the server ended the SFTP session")
	}
	return body[0], body[1:], nil
}

// request sends one request and gives its answer: a handle, or "" for a status of OK.
func (s *sftp) request(typ byte, body []byte) (string, error) {
	s.id++
	s.sure = false
	if err := s.send(typ, append(binary.BigEndian.AppendUint32(nil, s.id), body...)); err != nil {
		return "", errors.New("the server ended the SFTP session")
	}
	got, ans, err := s.receive()
	if err != nil {
		return "", err
	}
	bad := errors.New("the server's SFTP answer makes no sense")
	if len(ans) < 8 || binary.BigEndian.Uint32(ans) != s.id {
		return "", bad
	}
	ans = ans[4:]
	switch got {
	case fxHandle:
		n := binary.BigEndian.Uint32(ans)
		if n == 0 || n > 256 || uint64(n) != uint64(len(ans)-4) {
			return "", bad
		}
		return string(ans[4:]), nil
	case fxAttrs:
		if typ != fxStat {
			return "", bad
		}
		return "", nil
	case fxStatus:
		s.sure = true
		code := binary.BigEndian.Uint32(ans)
		if code == fxOK {
			return "", nil
		}
		if code == fxNoSuchFile {
			return "", errNoSuchFile
		}
		why := map[uint32]string{3: "permission denied", 4: "failure", 8: "not supported"}[code]
		if why == "" {
			why = fmt.Sprintf("error %d", code)
		}
		return "", errors.New(why)
	}
	return "", bad
}

func (s *sftp) start() error {
	if err := s.send(fxInit, binary.BigEndian.AppendUint32(nil, 3)); err != nil {
		return errors.New("the server ended the SFTP session")
	}
	typ, body, err := s.receive()
	if err != nil {
		return err
	}
	if typ != fxVersion || len(body) < 4 || binary.BigEndian.Uint32(body) < 3 {
		return errors.New("the server does not speak SFTP version 3")
	}
	return nil
}

// put writes a new file (mode 0600), never over one that is there.
func (s *sftp) put(path string, data []byte) error {
	b := str(nil, path)
	b = binary.BigEndian.AppendUint32(b, fxfWrite|fxfCreat|fxfExcl)
	b = binary.BigEndian.AppendUint32(b, 4) // attributes: the permissions alone
	b = binary.BigEndian.AppendUint32(b, 0o600)
	h, err := s.request(fxOpen, b)
	if err != nil {
		return fmt.Errorf("the file could not be made on the server: %w", err)
	}
	if h == "" {
		return errors.New("the server's SFTP answer makes no sense")
	}
	for at := 0; at < len(data); {
		n := min(len(data)-at, 32<<10)
		b := binary.BigEndian.AppendUint64(str(nil, h), uint64(at))
		if _, err := s.request(fxWrite, str(b, string(data[at:at+n]))); err != nil {
			return fmt.Errorf("the file could not be written on the server: %w", err)
		}
		at += n
	}
	if _, err := s.request(fxClose, str(nil, h)); err != nil {
		return fmt.Errorf("the file could not be written on the server: %w", err)
	}
	return nil
}

func (s *sftp) rename(from, to string) error {
	if _, err := s.request(fxRename, str(str(nil, from), to)); err != nil {
		return fmt.Errorf("the file could not be given its name on the server: %w", err)
	}
	return nil
}

// remove takes a file away; one that was not there is errNoSuchFile.
func (s *sftp) remove(path string) error {
	_, err := s.request(fxRemove, str(nil, path))
	return err
}

// exists says whether there is a file at path. A server that answers, but does not say, is taken to have it.
func (s *sftp) exists(path string) (bool, error) {
	_, err := s.request(fxStat, str(nil, path))
	if err == nil || s.sure {
		return !errors.Is(err, errNoSuchFile), nil
	}
	return false, err
}

// scpPut sends data as one file, mode 0600, to a server running "scp -t PATH".
func scpPut(in io.Writer, out io.Reader, name string, data []byte) error {
	r := bufio.NewReaderSize(out, 1024)
	answer := func() error {
		c, err := r.ReadByte()
		if err != nil {
			return errors.New("the server ended the SCP session")
		}
		if c == 0 {
			return nil
		}
		if c != 1 && c != 2 {
			return errors.New("the server does not speak SCP")
		}
		line, _ := r.ReadSlice('\n')
		return fmt.Errorf("the server said: %s", printable(string(line)))
	}
	if err := answer(); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(in, "C0600 %d %s\n", len(data), name); err != nil {
		return errors.New("the server ended the SCP session")
	}
	if err := answer(); err != nil {
		return err
	}
	if _, err := in.Write(append(data[:len(data):len(data)], 0)); err != nil {
		return errors.New("the server ended the SCP session")
	}
	return answer()
}

// printable is a server's text as one short line.
func printable(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?")))
	if len(s) > 200 {
		s = strings.ToValidUTF8(s[:200], "")
	}
	return s
}
