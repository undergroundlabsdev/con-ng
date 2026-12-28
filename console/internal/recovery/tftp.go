// SPDX-License-Identifier: GPL-2.0-only

package recovery

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Timing of the TFTP server.
const (
	// RetransmitNormal is how long a transfer waits for an answer before it sends its
	// last packet again.
	RetransmitNormal = time.Second
	// RetransmitSlow is RetransmitNormal in the slow clients mode.
	RetransmitSlow = 100 * time.Millisecond
	// SlowGap is the pause before each DATA in the slow clients mode, for boot loaders
	// that drop frames which come close together.
	SlowGap = 2 * time.Millisecond
	// GiveUp is how long a transfer lasts without progress.
	GiveUp = 15 * time.Second
	// FirstTries is how often the first packet of a transfer (DATA 1, or the ACK of a
	// WRQ) is sent at most: the request may not be the client's own (a forged source
	// address), and the unit must not send many large packets there for one small one. The
	// wait doubles each time, so that a client on a poor line, or one that is busy for some
	// seconds, still has its chances: with RetransmitNormal it goes out 4 times, at 0, 1, 3
	// and 7 s, and is waited for until GiveUp; in the slow clients mode 5 times, the last
	// at 1.5 s, and is waited for until 3.1 s. A client that sends its request again gets it at once,
	// beside those; AskedAgain apart at least, so that forged requests get few large packets.
	FirstTries = 5
	AskedAgain = time.Second
)

// The transfers there may be at once: each holds a socket, a goroutine and a buffer, and
// the unit has little memory. A request past either cap is answered with ERROR 0 (busy).
const (
	// MaxTransfers is the most in all.
	MaxTransfers = 16
	// MaxPerClient is the most from one client address (its ports aside).
	MaxPerClient = 4
)

// TFTP opcodes and error codes (RFC 1350).
const (
	opRRQ   = 1
	opWRQ   = 2
	opDATA  = 3
	opACK   = 4
	opERROR = 5

	errOther    = 0
	errNotFound = 1
	errAccess   = 2
	errFull     = 3
	errIllegal  = 4
	errTID      = 5

	blockSize = 512
)

// Files is where the TFTP server reads and writes; Store is one.
type Files interface {
	Open(name string) (*os.File, int64, error)
	Create(name string) (Uploader, error)
}

var _ Files = Store{}

// opening is a transfer's request, and its first packet while that is not answered.
type opening struct {
	req  []byte
	mu   sync.Mutex
	pkt  []byte // nil: not sent yet, or answered
	conn net.PacketConn
	last time.Time // when it was sent last
}

// sent notes that pkt went out by conn; nil: it is answered, or given up.
func (o *opening) sent(conn net.PacketConn, pkt []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.conn, o.pkt, o.last = conn, append([]byte(nil), pkt...), time.Now()
}

// again answers a request that peer has sent again. Another request from the same port gets nothing:
// the packet would be taken for its answer.
func (o *opening) again(peer net.Addr, req []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.pkt) > 0 && bytes.Equal(req, o.req) && time.Since(o.last) >= AskedAgain {
		o.last = time.Now()
		o.conn.WriteTo(o.pkt, peer)
	}
}

// Server is a TFTP server (RFC 1350, no options: 512-byte blocks, no OACK, which old boot
// loaders get wrong). The fields are not to be changed while it serves.
type Server struct {
	Files Files
	// Upload allows writes (WRQ).
	Upload bool
	// Slow is the slow clients mode: SlowGap before each DATA, RetransmitSlow.
	Slow bool
	// Log, if set, gets one line per finished or failed transfer.
	Log func(string)
	// Uploaded, if set, is called for each upload stored (committed), with the file's
	// name, the client's address and the bytes. It must not wait.
	Uploaded func(name, host string, n int64)

	giveUp  time.Duration // GiveUp if zero; tests shorten it
	maxAll  int           // MaxTransfers if zero; tests lower them
	maxHost int           // MaxPerClient if zero
	// confirm is sendConfirm if nil; tests watch it.
	confirm func(conn net.PacketConn, p []byte, to net.Addr) error

	mu      sync.Mutex
	active  map[string]*opening // the client addresses (with port) with a transfer running
	perHost map[string]int      // the transfers running for each client host
	running int                 // the transfers running in all
}

// caps is the most transfers at once in all and from one client host.
func (s *Server) caps() (all, host int) {
	all, host = s.maxAll, s.maxHost
	if all == 0 {
		all = MaxTransfers
	}
	if host == 0 {
		host = MaxPerClient
	}
	return all, host
}

// errBusy is the answer to a request past the caps.
var errBusy = &tftpError{errOther, "busy: too many transfers, try again later"}

// tftpError is a failure the client is told of with an ERROR packet.
type tftpError struct {
	code uint16
	msg  string
}

func (e *tftpError) Error() string { return e.msg }

var (
	errTimedOut = errors.New("timed out")
	errPeer     = errors.New("the client ended the transfer")
)

// Serve answers the requests that come to conn until conn is closed, when it returns nil.
// Each transfer runs on a socket of its own, on the address of conn and tied to the network
// interface it is tied to (ListenOn); transfers in flight
// when Serve returns finish on their own.
func (s *Server) Serve(conn net.PacketConn) error {
	buf := make([]byte, 2048)
	for {
		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if n < 2 {
			continue
		}
		if op := binary.BigEndian.Uint16(buf); op != opRRQ && op != opWRQ {
			continue // not a request: nothing to answer
		}
		key := peer.String()
		host, _, _ := net.SplitHostPort(key)
		all, perHost := s.caps()
		s.mu.Lock()
		if o := s.active[key]; o != nil {
			// A client that sent its request again before the first answer came:
			// the transfer running answers it.
			s.mu.Unlock()
			o.again(peer, buf[:n])
			continue
		}
		if s.running >= all || s.perHost[host] >= perHost {
			s.mu.Unlock()
			// Not logged: a flood of requests would flood the log too.
			sendError(conn, peer, errBusy)
			continue
		}
		if s.active == nil {
			s.active = make(map[string]*opening)
			s.perHost = make(map[string]int)
		}
		o := &opening{req: append([]byte(nil), buf[:n]...)}
		s.active[key] = o
		s.perHost[host]++
		s.running++
		s.mu.Unlock()
		go func() {
			defer func() {
				s.mu.Lock()
				delete(s.active, key)
				if s.perHost[host]--; s.perHost[host] <= 0 {
					delete(s.perHost, host)
				}
				s.running--
				s.mu.Unlock()
			}()
			s.transfer(conn, peer, o)
		}()
	}
}

// transfer serves one request.
func (s *Server) transfer(conn net.PacketConn, peer net.Addr, o *opening) {
	req := o.req
	op := binary.BigEndian.Uint16(req)
	verb, dir := "get", "to"
	if op == opWRQ {
		verb, dir = "put", "from"
	}
	host, _, _ := net.SplitHostPort(peer.String())
	fields := strings.Split(string(req[2:]), "\x00")
	shown := "?"
	if len(fields) > 0 {
		shown = fields[0]
	}
	if name, err := CleanName(shown); err == nil {
		shown = name
	} else {
		shown = strconv.Quote(shown[:min(len(shown), 64)])
	}
	logf := func(format string, a ...any) {
		if s.Log != nil {
			s.Log(fmt.Sprintf("tftp %s %s %s %s: ", verb, shown, dir, host) + fmt.Sprintf(format, a...))
		}
	}

	local, _, err := net.SplitHostPort(conn.LocalAddr().String())
	if err == nil {
		var dev string
		var tc net.PacketConn
		if dev, err = deviceOf(conn); err == nil {
			tc, err = ListenOn(dev, net.JoinHostPort(local, "0"))
		}
		if err == nil {
			defer tc.Close()
			conn = tc
		}
	}
	if err != nil {
		// Answered from the server's port, as there is no other: it is tied to its interface.
		sendError(conn, peer, &tftpError{errOther, "no socket for the transfer"})
		logf("%v", err)
		return
	}
	t := &xfer{conn: conn, peer: peer, retransmit: RetransmitNormal, giveUp: s.giveUp, firstTries: FirstTries, opening: o, confirm: s.confirm}
	if t.confirm == nil {
		t.confirm = sendConfirm
	}
	if s.Slow {
		t.retransmit, t.gap = RetransmitSlow, SlowGap
	}
	if t.giveUp == 0 {
		t.giveUp = GiveUp
	}

	n, err := s.run(t, op, fields, host)
	var te *tftpError
	switch {
	case errors.As(err, &te):
		t.write(errorPacket(te))
		logf("%s", te.msg)
	case err != nil:
		logf("%v", err)
	default:
		logf("%d bytes", n)
	}
}

// run checks the request and moves the file; an error to tell the client is a *tftpError.
func (s *Server) run(t *xfer, op uint16, fields []string, host string) (int64, error) {
	// A request is name, 0, mode, 0, and options in pairs that are ignored.
	if len(fields) < 3 || fields[len(fields)-1] != "" {
		return 0, &tftpError{errIllegal, "malformed request"}
	}
	switch strings.ToLower(fields[1]) {
	case "octet", "netascii": // netascii is sent as it is
	default:
		return 0, &tftpError{errIllegal, "transfer mode not supported"}
	}
	if op == opWRQ && !s.Upload {
		return 0, &tftpError{errAccess, "uploads are off"}
	}
	name, err := CleanName(fields[0])
	if err != nil {
		return 0, &tftpError{errAccess, "bad file name"}
	}
	if op == opRRQ {
		f, _, err := s.Files.Open(name)
		if errors.Is(err, os.ErrNotExist) {
			return 0, &tftpError{errNotFound, "file not found"}
		}
		if err != nil {
			return 0, &tftpError{errAccess, "access violation"}
		}
		defer f.Close()
		return t.send(f)
	}
	u, err := s.Files.Create(name)
	if err != nil {
		return 0, storeError(err)
	}
	n, err := t.receive(u, func(n int64) {
		if s.Uploaded != nil {
			s.Uploaded(name, host, n)
		}
	})
	if err != nil {
		u.Abort()
	}
	return n, err
}

// storeError is the ERROR for a failure of the store.
func storeError(err error) error {
	if errors.Is(err, ErrNoSpace) {
		return &tftpError{errFull, "disk full"}
	}
	return &tftpError{errOther, "cannot store the file"}
}

// xfer is one transfer's socket and peer.
type xfer struct {
	conn       net.PacketConn
	peer       net.Addr
	retransmit time.Duration
	gap        time.Duration // before each DATA
	giveUp     time.Duration
	firstTries int // the most sends of the first packet; 0 once it has been answered
	opening    *opening
	confirm    func(conn net.PacketConn, p []byte, to net.Addr) error
	// established is set once the peer has answered from its TID: from then on what
	// we send confirms it (MSG_CONFIRM). Not before: a request's source may be forged.
	established bool
	buf         [blockSize + 1 + 4]byte // one more than a DATA may have
}

// send sends r as DATA blocks and returns the bytes sent.
func (t *xfer) send(r io.Reader) (int64, error) {
	br := bufio.NewReaderSize(r, 4<<10) // small: many transfers may run at once
	pkt := make([]byte, 4+blockSize)
	binary.BigEndian.PutUint16(pkt, opDATA)
	var total int64
	for block := uint16(1); ; block++ { // wraps 65535 -> 0
		n, err := io.ReadFull(br, pkt[4:])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return total, &tftpError{errOther, "read error"}
		}
		binary.BigEndian.PutUint16(pkt[2:], block)
		err = t.exchange(pkt[:4+n], func(p []byte) (bool, error) {
			// An ACK of an earlier block is a late duplicate: answering it would
			// double every block after (the sorcerer's apprentice).
			return binary.BigEndian.Uint16(p) == opACK && len(p) >= 4 && binary.BigEndian.Uint16(p[2:]) == block, nil
		})
		if err != nil {
			return total, err
		}
		total += int64(n)
		if n < blockSize {
			return total, nil
		}
	}
}

// receive takes DATA blocks into u and commits it on the last; committed is told the bytes
// as soon as it is.
func (t *xfer) receive(u Uploader, committed func(int64)) (int64, error) {
	var total int64
	ack := []byte{0, opACK, 0, 0}
	for block := uint16(1); ; block++ { // wraps 65535 -> 0
		var last bool
		err := t.exchange(ack, func(p []byte) (bool, error) {
			if binary.BigEndian.Uint16(p) != opDATA || len(p) < 4 {
				return false, nil
			}
			// A repeated DATA gets no answer. A BSD client answers a repeated ACK
			// with its current block again, so answering here would double every
			// block after (the sorcerer's apprentice). If our ACK was lost, the
			// retransmit timer sends it again.
			if binary.BigEndian.Uint16(p[2:]) != block {
				return false, nil
			}
			data := p[4:]
			if len(data) > blockSize {
				return false, &tftpError{errIllegal, "block over 512 bytes"}
			}
			if _, err := u.Write(data); err != nil {
				return false, storeError(err)
			}
			total += int64(len(data))
			if len(data) < blockSize {
				if err := u.Commit(); err != nil {
					return false, storeError(err)
				}
				committed(total)
				last = true
			}
			return true, nil
		})
		if err != nil {
			return total, err
		}
		binary.BigEndian.PutUint16(ack[2:], block)
		if last {
			// The final ACK; if it is lost the client sends the block again,
			// which is answered while we wait one retransmit interval.
			if err := t.write(ack); err != nil {
				return total, err
			}
			t.dally(ack, block)
			return total, nil
		}
	}
}

// exchange sends pkt, and again each retransmit interval, until done says a packet from
// the peer is the answer, or GiveUp passes. An ERROR from the peer ends the transfer;
// a packet from any other address gets ERROR 5 and changes nothing.
// Only the transfer's first exchange is held to firstTries sends, with a wait that doubles.
func (t *xfer) exchange(pkt []byte, done func(p []byte) (bool, error)) error {
	start := time.Now()
	isData := binary.BigEndian.Uint16(pkt) == opDATA
	tries := t.firstTries
	t.firstTries = 0
	wait := t.retransmit
	if tries > 0 {
		defer t.opening.sent(nil, nil)
	}
	for sent := 1; ; sent++ {
		if isData && t.gap > 0 {
			time.Sleep(t.gap)
		}
		if err := t.write(pkt); err != nil {
			return err
		}
		deadline := time.Now().Add(wait)
		if tries > 0 {
			t.opening.sent(t.conn, pkt)
			wait *= 2
		}
		if end := start.Add(t.giveUp); end.Before(deadline) {
			deadline = end
		}
		for {
			p, err := t.read(deadline)
			if isTimeout(err) {
				break
			}
			if err != nil {
				return err
			}
			if p == nil {
				continue
			}
			ok, err := done(p)
			if ok || err != nil {
				// A packet we took, or one we answer with an ERROR: the peer's.
				t.established = true
				return err
			}
		}
		if time.Since(start) >= t.giveUp || tries > 0 && sent >= tries {
			return errTimedOut
		}
	}
}

// dally answers a resent final DATA for one retransmit interval.
func (t *xfer) dally(ack []byte, block uint16) {
	deadline := time.Now().Add(t.retransmit)
	for {
		p, err := t.read(deadline)
		if err != nil {
			return
		}
		if len(p) >= 4 && binary.BigEndian.Uint16(p) == opDATA && binary.BigEndian.Uint16(p[2:]) == block {
			t.write(ack)
		}
	}
}

// read returns the next packet from the peer before deadline: nil for one that is not
// (answered with ERROR 5) or too short, errPeer for an ERROR from it.
func (t *xfer) read(deadline time.Time) ([]byte, error) {
	if err := t.conn.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	n, from, err := t.conn.ReadFrom(t.buf[:])
	if err != nil {
		return nil, err
	}
	if from.String() != t.peer.String() {
		sendError(t.conn, from, &tftpError{errTID, "unknown transfer ID"})
		return nil, nil
	}
	if n < 4 {
		return nil, nil
	}
	if binary.BigEndian.Uint16(t.buf[:]) == opERROR {
		return nil, errPeer
	}
	return t.buf[:n], nil
}

// write sends p to the peer, confirming it in an established transfer. Where the flag is
// refused, the packet goes without.
func (t *xfer) write(p []byte) error {
	if t.established {
		err := t.confirm(t.conn, p, t.peer)
		if !errors.Is(err, unix.EINVAL) && !errors.Is(err, errors.ErrUnsupported) {
			return err // EOPNOTSUPP is an ErrUnsupported
		}
	}
	_, err := t.conn.WriteTo(p, t.peer)
	return err
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// sendError sends an ERROR packet; it is not resent.
func sendError(conn net.PacketConn, to net.Addr, e *tftpError) {
	conn.WriteTo(errorPacket(e), to)
}

func errorPacket(e *tftpError) []byte {
	p := binary.BigEndian.AppendUint16(nil, opERROR)
	p = binary.BigEndian.AppendUint16(p, e.code)
	return append(append(p, e.msg...), 0)
}
