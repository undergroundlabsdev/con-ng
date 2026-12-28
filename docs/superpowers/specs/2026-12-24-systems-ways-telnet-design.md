# Defined systems: the protocol, its presentation, and Telnet

2026-12-24. Extends `2026-12-13-defined-systems-design.md` (Telnet was a non-goal there; it is
no longer). For both makes: the Go service (SLC, SLB) and the C service (Opengear), one API,
one page, the same texts. The first draft had several "ways" per system with a default one;
the owner replaced that the same day by one protocol per system and a section "Presentation"
that depends on it.

## What is built

1. A system has one **protocol**: SSH, as before, or Telnet.
2. **Presentation**, by the protocol. For both: the terminal in the browser, always, and
   optionally a port on this unit, on which a person comes in with their own SSH program.
   With Telnet that is the same: SSH from the person to con-ng, by con-ng's own login and
   rights; only the stretch from con-ng to the device is Telnet.
3. Telnet: a small client of our own.
4. The form in sub-tabs, the connection's test above them.

Not built, not shown, only given room in the format: the protocols TLS, old SSL/TLS and TCP,
with "HTTP server" and Pop-out link / Passthrough port / Both. con-ng handles no HTTP, now or
later.

A device with both SSH and Telnet is two systems, each with its number, log and rights: "may
use the unencrypted one" is then a right of its own.

## The file

`systems.json` stays the only file of definitions. One member is new:

    "protocol": "telnet"

- Without it (every file until now) the protocol is SSH. An SSH system is written exactly as
  before, byte for byte.
- All else keeps its place: `host` and `tcp_port` are the device's, `ssh_off` and `ssh_port`
  are the port on this unit. A later protocol is another word here, and its presentation one
  or two more optional members beside it (a new member needs no change of format: every
  version so far ignores those it does not know). Its own port on this unit is the member
  there is.
- A protocol this version does not know (a later one wrote it) is kept with the system, is
  listed, and does not connect: "needs a newer con-ng". It can be removed, or made SSH or
  Telnet. Members that this version does not know are lost if it writes the file; a later
  version has to choose their defaults so that this harms nothing.

Rejected: a list of ways with a default (one protocol per system needs neither), and a second
file (an older version's reset, restore or change of `systems.json` would leave it behind,
stale, beside other systems under the same numbers).

## An older con-ng and the new file

Both services ignore members they do not know when they load `systems.json`, and drop them
when they write it. An invalid definition makes an older version refuse the whole file. So a
Telnet system is written as a definition that an older version takes as valid and can do
nothing with:

- `username` is the marker `telnet(no-login)`. An SSH system may not have that user name.
- no `host_key`: an older version never connects a system without an accepted host key.
- no `key`, no `algorithms`, no saved password.

An older version (the other bank or image) then shows an SSH system NET-x with its name,
address, log, alerts and rights, that says its host key is not accepted. It sends nothing to
the device by itself. If it writes the file (any change to any system), `protocol` is lost; the
marker is not, and this version reads a definition with the marker as Telnet again, leaving
out a host key, key or password that an administrator gave it there. If an administrator
there changes the user name, it has become an SSH system by that act.

Restoring an older backup needs nothing: no `protocol` is SSH. Restoring a backup of this version
on an older one gives what is said above.

## A change of the protocol

- SSH to Telnet: host key, key, algorithms and saved password go. The activity log says so.
- Telnet to SSH: a user name is needed, then a host key is accepted as for a new system.
- It counts as a change of the connection: the session ends. For a restore the protocol is part of
  what device it is: a right given for one is not taken over for the other.

## API

`GET /api/systems`: each system has `protocol`, SSH's too. A Telnet system's `username` is
empty. `POST` and `PUT` take `"protocol":"telnet"`; without it, SSH, as every caller so far
means. `tcp_port` 0 or left out is 22 for SSH and 23 for Telnet. A password, a host key,
connect and the login test are refused for a Telnet system: "this system is reached by Telnet:
people log in by hand, and nothing is saved for it".

`GET /api/ports`: a system that is not reached by SSH has `protocol`, so that the page can mark
the tile without the systems' list. A mothership that is let see the systems gets `protocol` too (since the mothership round, `2026-12-24-mothership-round-design.md`).

The word `telnet` among the page's offers says that the unit has the client.

## The page

The form, from the top: Port and Name; Address; Protocol and Its port; the connection;
Presentation; one row of sub-tabs; Save, Cancel, Remove.

- **The connection**: its state in one line (works, when tested; host key not accepted; failed
  and why) and one button, First connection or Test connection. The steps, the fetched host
  key and Accept open right there. With changes in the form the button says that it saves
  ("Save and test connection"), and the line says that its words are of the saved system.
  Nothing is tested when the save is refused. The time of a test is this page's own: the unit
  keeps none.
- **Presentation**: "HTML5 terminal in con-ng (always)", ticked and grey, and "Port on this
  unit"; an empty field means none. It is `ssh_off` and `ssh_port`, unchanged.
- **Sub-tabs**: Login, Host key, Key exchange, Ciphers, MACs, Log and alerts. One with a legacy
  choice ticked says so ("1 legacy"). A refusal opens the sub-tab it is about. What is on a
  hidden sub-tab is saved.
- **With Telnet** there is no connection line and no sub-tab of host keys and algorithms, and
  Login has the idle limit alone. A caution stands under the protocol. There is no "does the
  port answer" check: opening the terminal is that check.
- The keys above the list are shut, with their count.
- The list: Port, Name, Protocol, Presentation, State. The login, what is saved for it and the
  host key are in the state's tooltip.
- The tile of a Telnet system is marked "Telnet"; its title says "not encrypted".
- The terminal shows a notice at every opening of a Telnet connection, to everyone attached and
  before the device's first byte (who was there when the system was still SSH is told too), and
  to each who attaches later. It belongs to the connection, not to the definition. CAN and ESC[0m stand
  before it, so that nothing the session before left on the terminal hides it.
- A system of a protocol this version does not know is sent back with that word: the unit refuses
  it, and the form says why. It is never made SSH in silence.

## The Telnet client

The parser is a pure state machine: bytes in, data and answers out. It has no input or output
of its own. The same code shape in Go (`internal/telnet`) and C (`src/telnet.c`), and one file
of vectors for both.

| Option | Ours (WILL) | Theirs (DO) |
|---|---|---|
| BINARY (0) | yes | yes |
| ECHO (1) | no | yes |
| SUPPRESS GO AHEAD (3) | yes | yes |
| TERMINAL TYPE (24) | yes: `xterm` | no |
| WINDOW SIZE (31) | yes: 80 x 24, as the SSH client's | no |
| everything else, NEW-ENVIRON (39) too | no | no |

- We ask for nothing at the start: some old devices are not Telnet but a plain TCP port. We
  answer.
- No loops: an answer is given only to a change of an option's state (RFC 1143's rule, without
  its queue, since we ask for nothing). A refused request is answered each time it is a
  request to enable, and a request to disable what is off is not answered. Answers are bounded
  by the input: at most as many bytes as came in, but for the terminal type (one per
  subnegotiation) and the window size (once per DO). A server that sends requests without end gets
  at most 256 answers in a session; then the session ends with "the system does not stop negotiating".
- A subnegotiation is kept up to 64 bytes; more is counted and thrown away until IAC SE.
- Input is data after unescaping IAC IAC. In text mode, CR NUL is CR. GA, NOP and other
  commands are dropped.
- Output: IAC is doubled. In text mode a CR typed is sent as CR NUL; CR LF stays CR LF. In
  binary mode bytes are as they are.
- Break: IAC BRK. A Telnet system has a break; an SSH system still has none.
- Connect: 15 s in all, over the addresses the name has. TCP keepalive: 60 s, then 4 probes 15 s apart.

**Rights.** Go: in the service's process, as the SSH client runs under the service's account.
A panic in it ends that session, gives its place back and is in
the unit's log. The parser is memory-safe code, and a second Go process for each session would cost several
MiB. C: a child process, the same binary started again as `con-consoled telnet HOST PORT` on
the pty that the SSH client would get, with the same limits: a fault in the parser ends that
session, not the service. The break is a signal to it. It says on its standard error when it has connected: then the activity
log has "connected by Telnet: not encrypted", and a break is taken; before, it is refused, as in Go.
Both clients, Telnet's and SSH's, run at nice 5: a device that floods must not keep the service from
the serial ports.

**What the device's text is.** As with SSH: written to the terminals and the port log, never
interpreted by con-ng.

## Leaving it out

C: `make TELNET=0` builds without the client: the module is not compiled in, the offers lack
`telnet`, the form does not show the choice, and a request for it is refused: "Telnet is left
out of this unit's software: too little memory". A definition that comes in by a restore or
from another image is kept and says the same when opened.

## Where this meets the branch master-key

The sealed passwords bind number, host, TCP port, user name and host key. None of them changes
its meaning. Telnet systems have no password. Code that meets: `Store.set` (dropping the
secret, there also the "login lost" mark), `View`, `system.open`/`ready()`, the page's form.

## Tests

Shared vectors (`console-c/tests/fixtures/telnet/vectors.txt`, read by both), Go fuzzing, a C
fuzzer over the same parser with sanitizers, cut at every byte; the store's round trip, the
previous version's code over the new file; end to end on the build VM with a made-up device.
