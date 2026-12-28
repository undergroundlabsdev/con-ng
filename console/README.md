# The SLC's console service

The part of the con-ng project that people use: a web UI with a terminal on each device
port, and the door through which an SSH login to a port joins the same session.

It runs on the Lantronix SLC (web UI on port 443, `ssh -p 3001` and up for the device
ports) and, for development, on a workstation against 16 simulated devices. Design:
`docs/superpowers/specs/2026-12-03-slc16-console-service-design.md`.

The Opengear has its own console service, in C (`../console-c`), with the same web pages and the
same behaviour: the pages in `internal/web` and `internal/webterm` serve both. Mothership, the central
server, is here too (`cmd/mothership`). How to use all of it is in `../docs/user-guide.md`.

## On the unit

A unit with no users starts with the default administrator: user `admin`, password
`admin`. The first web login with it goes straight to a page that changes the password, and
nothing else can be done until it is changed. Any user can change their own password from
the ports page.

Administrators manage the users in the web UI (Users), or with commands over the unit's own SSH (port 22):

    con-users passwd NAME           # make a user, or set a new password
    con-users keys NAME < key.pub   # the user's SSH keys (ssh-ed25519 only)
    con-users role NAME admin       # or user
    con-users deluser NAME          # the last administrator is kept

New users made this way are ordinary users until given the role admin. A user logs in to the web UI with the password,
and to a device port with a key: `ssh -p 3001 NAME@UNIT` is device port 1.

## Try it

From the repository root:

    make console-passwd     # once: choose the administrator's password
    make console-run        # then open https://localhost:8443

The browser will warn about the certificate: the service makes its own, and nothing has
told your browser to trust it. Log in as `admin`. Open a port; the simulated device
answers `help`, `show version` and `flood N`.

To join the same session the way an SSH login will, in another terminal while the service
runs:

    make console-attach PORT=1

That works only if your own login name is also a user of the service
(`make console-passwd NAME=yourname`), because the service asks the kernel who is at the
other end of its socket. To leave, close the terminal window: every key goes to the
device, as it will under SSH, where `Enter ~ .` ends the connection.

## What is in here

| Path | What it is |
|---|---|
| `cmd/con-consoled` | the service |
| `cmd/con-attach` | joins a port's session through the service's local socket |
| `cmd/con-askpass` | gives a defined system's password to the outbound SSH client (its SSH_ASKPASS) |
| `internal/hub` | the shared session on a port: scrollback, who is attached |
| `internal/port` | what a port is to the service; the simulated devices |
| `internal/web` | the pages, the WebSocket, the static files |
| `internal/auth` | passwords (SHA-512 crypt), users, web sessions, the login limit |
| `internal/attach` | the local socket and its small protocol |
| `internal/sysacct` | writes the users out as the system accounts OpenSSH reads |
| `internal/sysport` | a defined system as a port: the outbound SSH client on a pseudo-terminal, opened on demand |
| `internal/usbport` | USB serial adapters as ports |
| `internal/portlog`, `internal/portsyslog` | the port logs, and a port's output to syslog |
| `internal/aaa` | RADIUS and TACACS+ |
| `internal/netcfg`, `internal/cryptocfg` | the network and the crypto settings |
| `cmd/con-neighbours`, `internal/neigh` | LLDP and CDP: a program of its own, without rights, that listens on the Ethernet ports |
| `internal/lowram` | whether the unit has the memory for a feature that needs 128 MB |
| `internal/recovery` | the recovery store's TFTP server |
| `internal/offbox` | copies of the settings on a server |
| `internal/snmptrap` | SNMPv3 traps |
| `internal/audit` | the activity record |
| `internal/mship`, `cmd/mothership` | mothership and the unit's link to it |
| `vendor/` | the Go libraries this uses, pinned by `go.sum` (`golang.org/x/crypto` only in tests: their SSH servers) |

Tests: `make console-test` (or `go test -race ./...` here).

## Security notes

- TLS 1.3; TLS 1.2 only if an administrator turns it on. The program is built in Go's FIPS 140 mode, which leaves AES-GCM and takes
  ChaCha20 away; a test checks it with `openssl`. It is built with the certified module
  (`GOFIPS140=v1.0.0`): the newer one's entropy source holds 32 MB on the unit.
- On the unit the service gives up root as soon as its web port is open.
- The pages load nothing from anywhere else (a Content-Security-Policy enforces it); the
  terminal component is in `internal/webterm/term/vendor/` with its hashes.
- Forms and the WebSocket are accepted only from the service's own pages.
- Passwords are stored as SHA-512 crypt hashes in `users.json` in the state directory,
  which must be private (mode 0700).
