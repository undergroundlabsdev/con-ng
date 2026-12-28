# A break and other signals over SSH

Order (owner, 2026-12-25): a break over a port's SSH session, "and any other common signals". Until now only
the web terminal could send one.

## What happens today (OpenSSH 10.6p2, read in the source)

The client's `~B` is a channel request `break` (RFC 4335). `session_break_req` in session.c calls
`tcsendbreak` on the pty's master. A pty has no `break_ctl`, so Linux answers 0 and does nothing: the server
**says yes and the break is lost**. Without a pty it says no. The `signal` request (RFC 4254) is refused for a
forced command, which every port session is. A command given (`ssh -p 3003 unit WORDS`) is replaced by the
forced one; con-attach never looked at it and opened the terminal.

## The way of a break

    client ~B -> sshd-session (the user's own, unprivileged) -> SIGUSR1 -> con-attach
              -> a second connection to attach.sock: "BREAK 3" -> the service -> hub

- **sshd to con-attach: SIGUSR1** (patch 0003, session.c only), to the session's process group, and only when the
  server's ForceCommand is con-attach: a shell on port 22 is never signalled. The process after login has the
  user's id, so nothing privileged is added. SIGUSR1 is set to "ignore" before the fork, so one that comes
  before con-attach is ready does no harm.
  Rejected: a pipe (another descriptor through the shell and more code in sshd), marks in the typed bytes (any
  byte may be typed).
- **Who else could send it:** a process with the same user id, or root. It can ask the service itself just as
  well. The client's `signal` request stays refused.
- **Thousands of requests:** a pending signal is one signal. con-attach has one request at a time under way and
  waits for its answer, which comes when the break has ended; so at most one break is under way and one waits.
- **con-attach to the service:** new first lines on the attach socket, beside `ATTACH`:

      BREAK <port> [FROM]             OK sent [LABEL] | ERR <reason>
      SYSRQ <port> <letter> [FROM]
      DTR <port> [FROM]

  FROM, the client's address or `-`, marks a command given to the login; con-attach leaves it out for `~B`.

  The service names the peer by its uid and checks as for ATTACH, then that the user may *use* the port. At
  most 4 of these for a port at once.
- **Order:** while con-attach waits for the answer, it forwards nothing typed: a letter typed after `~B`
  comes after the break. A break typed in the middle of a long paste goes between what the
  service has taken and the rest, as one sent from the page goes between the lines of a slow paste.

- **What this order does not cover:** sshd signals at once, but writes typed bytes to the terminal a little later.
  Bytes sent in the same moment as `~B` (a script writing Enter, `~B` and a letter in one go) can land on the wrong
  side of the break; as stock OpenSSH's own break on a real line would. Fingers are too slow for it, and
  `sysrq LETTER` is for scripts. Go's con-attach gives the signal 10 ms before it passes typing on, since its
  runtime hands signals over late (in the test the letter was otherwise first 19 times of 20).

## Commands

`ssh -p 3003 USER@UNIT break`, `sysrq LETTER`, `dtr`. sshd hands the words in `SSH_ORIGINAL_COMMAND`. Exit 0
when sent, 1 when not (the reason on standard error), 2 with the help text for anything else. Nothing of it
goes to the device as text. When sent, standard error says what and where ("sent to port 3, core-switch: SysRq b"),
so that a wrong port number is seen; standard output stays empty. Empty or blank: the terminal, as before. **Changed:** other words used to be
ignored and opened the terminal; the order asks for help and an exit code instead.

`sysrq` holds the port's typing from the break to the letter. It first waits (10 s at most) until what was typed
before has left: a stray byte between the two would be taken as the SysRq letter. "Left" is the kernel's queue
(TIOCOUTQ) and then the UART's own buffer (TIOCSERGETLSR), where the driver tells: x15-serial and the 8250 do,
most USB adapters do not and count as empty.

**Given up is not sent.** Without a terminal sshd sends con-attach no signal when the client goes, so con-attach
watches its standard output and ends when nobody holds the other end; the service drops what waits when that
connection ends, and looks for its end once more before it sends (after a stall it may not have read it yet).
Before it sends, the user, the restore lock, the port (the same one, not another at its number) and the right to use
it are checked again.

## DTR

Dropped for 1 s, then raised. Offered where the hardware has the line:

| port | driver | the line |
|---|---|---|
| SLC device ports | x15-serial, modem register bit 1 | yes: DSR followed DTR through the plug (docs/phase4-result.md, S5) |
| IM4200 device ports | 8250_exar, MCR | yes by the driver and the maker's manual (X2: pin 7, DTR, output); not measured |
| USB, ttyUSB (cp210x, ftdi_sio, pl2303, ch341) | each sets it | yes; whether a cable carries it is the cable's matter |
| USB, ttyACM (the device's own USB console) | a message, no line | **not offered** |
| systems (SSH, Telnet) | none | **not offered** |

**Ruling:** when the service ends within that second, it does not raise DTR first. It would change nothing: the ports
keep HUPCL (the kernel's default, which we never clear), so closing a port drops DTR in any case, on every port, and
opening it at the next start raises it. In C and in Go the same.

In the web terminal: Keys, under Break, asked first (it ends the login on the device). Not in mothership's terminal:
its link has no frame for it, and an older unit ends a session at an unknown frame.

## Rights, messages, records

As the page's break: *use* or *manage*. Told in words: "you may only watch this port", "this port is turned
off", "the port is not open", "the device does not take what is sent (flow control?)", "a system has no break"
(SSH systems), "there is no DTR line on this port". Telnet systems get Telnet's break.

**In the activity record:** every `break`, `sysrq` and `dtr` given as a command, since no session is recorded for
them: `bob 192.0.2.7 SysRq b sent to port 3 by SSH`. Not `~B` and not the page's keys: their session is recorded.
**Rulings:** the address is what con-attach takes from SSH_CONNECTION; the service only sees that it is an address.
Whoever could run con-attach by hand could give another or leave it out (a BREAK then counts as `~B`; a SYSRQ or DTR
is recorded in any case), but the name is the kernel's. A port's own SSH gives nobody that chance: con-attach is
its forced command. Recorded is what was sent; a refused or given-up command is not.

**At the port**, everybody attached sees `[SysRq b sent by bob]` and `[DTR dropped by bob]`, also for the page's *Hang up*.
In the port's log it is an event of the unit's, as "port error" is, not the device's text. **Ruling:** not for a break,
nor for a SysRq made of a break and a typed letter (the page's keys, `~B` then `h`): the service sees only
a break and typing there.

## Memory

No new process stays. While a break or command is under way: one connection. A command's con-attach is the
one a terminal would have had. sshd: a few dozen bytes of code. console-c (x86, -Os): con-attach 3 kB of code and
4 kB of buffer more, con-consoled 6 kB and 4 kB. The checks, records and notices added after the review: 88 bytes
in each connection to the attach socket (x86-64); code: con-consoled 1.7 kB, con-attach 0.6 kB.
