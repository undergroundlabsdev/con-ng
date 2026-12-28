// SPDX-License-Identifier: GPL-2.0-only

package main

// The service itself, without any rights: one loop over the sockets.

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"syscall"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/neigh"
)

const (
	perSecond  = 20 // frames taken from a socket in a second; past that it waits, and the kernel drops
	writeEvery = 2  // seconds between two writes of the status file, at least
)

type sock struct {
	fd   int
	port string
	left int // frames it may still give in this second
}

type service struct {
	o     options
	ports []port
	socks []*sock
	table *neigh.Table
	stop  int
	buf   [readMost]byte

	wrote, sentLLDP, sentCDP int64 // when, in seconds of the unit's uptime; 0: never
}

// uptime is the clock everything here runs on: no one can set it.
func uptime() (sec int64, ms int) {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil {
		return 1, 0
	}
	return int64(ts.Sec) + 1, int(ts.Nsec / 1e6) // from 1: 0 is "never"
}

func (s *service) loop() error {
	fds := make([]unix.PollFd, 0, len(s.socks)+1)
	which := make([]*sock, 0, len(s.socks))
	var second int64
	news := true // the first file, empty, says that the program runs
	for {
		now, ms := uptime()
		if now != second {
			second = now
			for _, k := range s.socks {
				k.left = perSecond
			}
		}
		gone, next := s.table.Expire(now)
		news = news || gone
		if (news && now-s.wrote >= writeEvery) || now-s.wrote >= neigh.Beat || s.wrote == 0 {
			if err := write(s.table.JSON(now - 1)); err != nil {
				return errors.New("the status file: " + err.Error())
			}
			news, s.wrote = false, now
		}
		s.send(now, false)

		// When to wake with no frame: the next to go, the next write, the next to send.
		wake := s.wrote + neigh.Beat
		if news {
			wake = s.wrote + writeEvery
		}
		if next != 0 {
			wake = min(wake, next)
		}
		if len(s.o.lldp) > 0 {
			wake = min(wake, s.sentLLDP+neigh.LLDPEvery)
		}
		if len(s.o.cdp) > 0 {
			wake = min(wake, s.sentCDP+neigh.CDPEvery)
		}
		fds = append(fds[:0], unix.PollFd{Fd: int32(s.stop), Events: unix.POLLIN})
		which = which[:0]
		for _, k := range s.socks {
			if k.left <= 0 {
				wake = now + 1
				continue
			}
			fds = append(fds, unix.PollFd{Fd: int32(k.fd), Events: unix.POLLIN})
			which = append(which, k)
		}
		if _, err := unix.Poll(fds, max(int(wake-now)*1000-ms, 1)); err != nil && err != unix.EINTR {
			return err
		}
		if fds[0].Revents != 0 {
			s.send(now, true)
			unix.Unlink("/" + statusFile)
			return nil
		}
		for i, k := range which {
			if fds[i+1].Revents != 0 && s.take(k) {
				news = true
			}
		}
	}
}

// take reads one frame of k, and says whether it was a neighbour's. An error counts as a frame
// (the port went down, say: told once), so that none can keep the loop busy.
func (s *service) take(k *sock) bool {
	k.left--
	n, err := unix.Read(k.fd, s.buf[:])
	if err != nil || n <= 0 {
		return false
	}
	heard, err := neigh.Parse(s.buf[:n])
	if err != nil {
		return false
	}
	now, _ := uptime()
	s.table.Hear(k.port, heard, now-1)
	return true
}

// send sends what is due (going: that the unit goes, on every port that sends). A port that
// is down takes nothing: tried again at its next time.
func (s *service) send(now int64, going bool) {
	lldp := len(s.o.lldp) > 0 && (going || s.sentLLDP == 0 || now-s.sentLLDP >= neigh.LLDPEvery)
	cdp := len(s.o.cdp) > 0 && (going || s.sentCDP == 0 || now-s.sentCDP >= neigh.CDPEvery)
	if !lldp && !cdp {
		return
	}
	var uts unix.Utsname
	unix.Uname(&uts)
	host := unix.ByteSliceToString(uts.Nodename[:])
	for _, p := range s.ports {
		me := neigh.Self{MAC: p.mac, Port: p.name, Name: host, Model: s.o.model, Version: s.o.version, Addrs: addresses(p.at)}
		if lldp && p.lldp {
			unix.Write(p.fdLLDP, me.LLDPFrame(going))
		}
		if cdp && p.cdp {
			unix.Write(p.fdCDP, me.CDPFrame(going))
		}
	}
	if lldp {
		s.sentLLDP = now
	}
	if cdp {
		s.sentCDP = now
	}
}

// addresses are a port's addresses as they are now (addressesIn).
func addresses(index int) []netip.Addr {
	rib, err := syscall.NetlinkRIB(syscall.RTM_GETADDR, syscall.AF_UNSPEC)
	if err != nil {
		return nil
	}
	msgs, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return nil
	}
	return addressesIn(msgs, index)
}

// addressesIn are the addresses of the port with that index, of the kernel's list: none that
// only holds on the link or the unit, and never another port's: they would tell one network of
// the other.
func addressesIn(msgs []syscall.NetlinkMessage, index int) []netip.Addr {
	var own []netip.Addr
	for i := range msgs {
		if msgs[i].Header.Type != syscall.RTM_NEWADDR || len(msgs[i].Data) < syscall.SizeofIfAddrmsg {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&msgs[i])
		if err != nil {
			continue
		}
		var a netip.Addr
		for _, t := range attrs {
			// IFA_LOCAL is an IPv4 address of ours, where IFA_ADDRESS may be the other end's.
			if t.Attr.Type == syscall.IFA_LOCAL || t.Attr.Type == syscall.IFA_ADDRESS && !a.IsValid() {
				a, _ = netip.AddrFromSlice(t.Value)
			}
		}
		if !a.IsGlobalUnicast() {
			continue
		}
		if at := binary.NativeEndian.Uint32(msgs[i].Data[4:8]); int(at) == index {
			own = append(own, a)
		}
	}
	return own
}

// write puts the status file in place whole.
func write(data []byte) error {
	const tmp = "/." + statusFile
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, "/"+statusFile)
}
