# con-consoled and con-attach: the contracts the C port keeps

Extracted from the Go code and the SLC image (2026-12-12) for the Opengear port. Where this note and the code differ, the code is right: fix the note.

Abbreviations: `console/` = repo `console/`, `OV` = `br-external/board/con-ng/rootfs-overlay`, `STATE` = `/var/lib/con-ng/console`, `RUN` = `/run/con-ng`. Cited functions are Go unless marked otherwise.

---

## 1. Processes and startup

**Programs**
- `/usr/sbin/con-consoled`, `/usr/bin/con-attach` and `/usr/bin/con-uplink` (ignored here) are built by `br-external/package/con-ng-console/con-ng-console.mk`.
- The package also creates the accounts `consoled` (uid 101, home `-`, shell `*`, supplementary group `dialout`) and group `console` (gid 102). The `.mk` line is `consoled 101 console 102 * - - dialout con-ng console service`.
- The package comment says sshd's uids are 100 and 101.

**Supervision** (`OV/etc/init.d/S70console`, shell)
- Runs only if `/usr/sbin/con-consoled` is executable and `/dev/con-ng-root-mode` contains `card`.
- Start order:
  1. Start the front-panel loop (only if `/dev/x15-panel` exists): `con-consoled -panel-dev /dev/x15-panel panel` in a `while :; sleep 5` loop, logged with `logger -t panel`.
  2. Mount the state filesystem with `/usr/lib/con-ng/console-state`. If that fails, nothing else starts.
  3. `install -d -o consoled -g console -m 0700 $STATE`, then `chown consoled:console` on every plain file in `$STATE`.
  4. `install -d -m 0755 $RUN $RUN/accounts`, remove `$RUN/console.stopped`, and `install -d -o consoled -g console -m 0750 $RUN/console`.
  5. Run `con-consoled -state $STATE -accounts-out $RUN/accounts accounts` as root, then bind-mount `$RUN/accounts` over `/etc/accounts` if `$RUN/accounts/shadow` is non-empty.
  6. Run `net-import`, then `console-sync boot`, then `con-logcard mount`.
  7. Start the service in a background `while :; do ... ; sleep 5; done` loop. Output goes through `logger -t consoled`, and the pid goes to `$RUN/console.pid`.
  8. Start `console-sync` (root's half) in the background.
  9. Run `con-consoled -state $STATE -ports /dev/ttyM%d listeners $RUN/inetd.conf $RUN/ssh-ports`. If `$RUN/inetd.conf` ends up empty, copy `/etc/inetd.conf`.
  10. Start con-uplink if the unit is enrolled (ignored).
  11. Run `inetd -R 600 $RUN/inetd.conf`.
- Stop: touch `$RUN/console.stopped`, send TERM to the pids found in the pid files and to any process whose cmdline matches `con-consoled -state * -listen *`, wait up to 25 s (the Opengear 30 s), then `killall inetd`.
- The service command line is:
  ```
  con-consoled -state /var/lib/con-ng/console -ports /dev/ttyM%d -listen :443 \
    -attach-socket /run/con-ng/console/attach.sock \
    -mothership-socket /run/con-ng/console/mothership.sock -user consoled [-logs /mnt/con-ng-logs]
  ```
- `-logs /mnt/con-ng-logs` is added only if `/mnt` is a mountpoint.
- `CON_NG_START_REASON` is passed in the environment for the first run only.

**Flags** (`console/cmd/con-consoled/main.go`)

| Flag | Default |
|---|---|
| `-state` | required; the directory must exist and be mode 0700 or stricter (`checkState` error: "... must be 0700") |
| `-ports PATTERN` | none; must contain exactly one `%d` |
| `-sim` | false; gives 16 simulated ports; exactly one of `-ports` / `-sim` is required |
| `-listen` | `:443` |
| `-attach-socket` | `<state>/attach.sock` |
| `-mothership-socket` | `msock.DefaultSocket` (ignored area) |
| `-pam-socket` | `<state>/pam.sock` (not set by S70console, so it is `/var/lib/con-ng/console/pam.sock`) |
| `-user` | none |
| `-accounts-base` | `/usr/share/con-ng/accounts-base` |
| `-accounts-out` | none |
| `-root-hash` | `/var/lib/con-ng/root.hash` |
| `-group` | `console` |
| `-net-trial` | `/run/con-ng/net-trial` |
| `-net-good` | `/var/lib/con-ng/network.good.json` |
| `-logs` | none (no port logging) |
| `-logs-max` | 512 (MB) |
| `-panel-dev` | `/dev/x15-panel` |
| `-reset` | `/usr/sbin/con-reset` |

**Subcommands** (positional args after the flags)
- Users: `passwd USER`, `keys USER` (stdin), `role USER admin|user`, `deluser USER`, `accounts`.
- Other: `listeners CONF GATEPORTS`, `notice-copy OUT`, `settings-backup OUT`, `settings-restore FILE`, `net ...`, `network-files`, `cert ...`, `crypto ...`, `crypto-sshd`, `policy`, `panel`.
- Command-line helpers `/usr/sbin/con-users` and the other `con-*` scripts wrap these. For example `con-users` runs `con-consoled -state /var/lib/con-ng/console -accounts-out /run/con-ng/accounts "$@"`.

**Deliberate differences in the C port** (`console-c/src/consoled.c`, `main.c`):
- The flags are Go's `flag` package's (same parsing, texts and exit codes), but only these: `-state`, `-ports`, `-first N` (new: the device number of port 1; default 0; device numbers are computed in 64 bits), `-attach-socket`, `-pam-socket`, `-user`, `-logs`, `-logs-max`, `-accounts-base`, `-accounts-out`, `-root-hash`, `-group`, `-root-is-user` (new: the Opengear's store, `root` a user with uid 0; **on by default**, ruling R22; `-root-is-user=false` is the SLC's store, used only by the tests against the Go code). Any other Go flag is `flag provided but not defined`.
- With `-root-is-user=false`, a `users.json` holding a user `root` is refused at load (`PATH: user "root" is not a valid entry: root is the system's own account (a user only with -root-is-user)`), never renumbered nor saved back. The Go store reads such an entry as one from before uids and gives it the next uid (which, on an Opengear store, would turn root into an ordinary user and get round R13).
- The usage's first line names the C service's flags (`-root-is-user` left out: it is on), and the panel line is gone; the second line is Go's. `unknown command ...` lists only `passwd USER, keys USER, role USER admin|user, deluser USER, accounts` (Go's list, less net, cert, crypto and policy).
- Commands: `passwd`, `keys`, `role`, `deluser`, `accounts`, `notice-copy`, `listeners`. With no command the C program is the service (`console-c/src/service.c`).
- The service (`service.h`) keeps Go's startup order without the web UI, the TLS pair, the mothership socket, the event ring, the temperature watcher and `-sim`: state check, users and the default administrator (`root`/`default` on the Opengear's store), `become()` (setgroups, setgid, setuid, `PR_SET_NO_NEW_PRIVS`, before any thread starts), the notice, the ports (from `-first`), their settings, the hubs, the port logs (`portlog_set_off` for each `log_off` port), the attach socket, the activity line `- - the service started: N ports on PATTERN`, the PAM socket. SIGTERM or SIGINT: the PAM and attach sockets close (sessions end), the hubs' log hooks come off, the port logs are written out (lines in progress ended), exit 0.
- Its texts that differ from Go's, because Go names what the C program does not have: `say which ports: -ports PATTERN (the serial ports)` (Go adds `or -sim (simulated ones), one of them`); `-ports "P": the pattern needs one %d for the port number` (Go adds `, 0 to 15`); `no serial ports (none at DEV)` (Go adds `: see /run/slc-fpga.status`); and the log line `attach socket PATH, PAM socket PATH, N ports on PATTERN` in place of Go's `web UI on https://..., attach socket ..., mothership socket ..., ...`. The log is Go's `log` format (`con-consoled: YYYY/MM/DD HH:MM:SS TEXT`, local time), one locked write a line (the port-log writer thread logs its trims).
- `-ports PATTERN`: the one `%d` is replaced by the device number; nothing else in the pattern is a format (Go's `fmt.Sprintf` would format other verbs).
- `passwd`: a password holding a NUL byte is refused (`the password holds a NUL byte`; Go hashes it). With `-root-is-user`, a new `root` is an administrator even when other users exist.
- `deluser root` and `role root user` with `-root-is-user` (users.c): `root is the system's superuser (uid 0) and is kept` / `... and stays an administrator` (ruling R13; Go has no such user).
- With `-root-is-user` and `root` (uid 0) in the store, root's hash file (`-root-hash`) is neither read nor made: root's shadow line takes the store's hash (accounts.c, below).
- Root's hash file over 64 KiB cannot be used (`... cannot be used (PATH is over 65536 bytes): root takes no password`), and is left alone; Go reads up to 16 MiB. A hash file holding a NUL byte holds no hash: it is replaced by a new random hash (Go's pattern would accept the NUL).
- `listeners`: `write_listeners` itself refuses more than 48 ports and a TCP port outside 1..65535, 22 or 443 (ruling R15), even for settings never validated.

**Trust (the Opengear).** con-consoled is root-equivalent by design: it owns `users.json`, which supplies root's SSH keys and shadow hash to the accounts, and `pam_slc` asks it about port-22 passwords. It is the trust boundary and must stay off the network: the web plan puts lighttpd, as its own account, in front of it with only a Unix socket between them. `con-uplink`, which calls out to mothership, has an account of its own too (`uplink`, 104, in no other group): it reaches con-consoled through the mothership socket and nothing else, and con-consoled alone holds the policy (docs/superpowers/specs/2026-12-23-opengear-mothership-link-design.md). See the design spec §5.7, with the phase-2 note that S70console `stop` and `con-reset` end every consoled process before touching the state.

**Startup order inside `run()`**
1. Check the state directory, then open `<state>/users.json`.
2. If there are no users, create the default administrator `admin` / `admin` with `must_change=true`. It logs `no users: made the default administrator admin/admin, whose password must be changed at the first login`.
3. `net.Listen("tcp", ":443")` as root, then `become()` the `-user` account.
   - `become()` calls setgroups, then setgid, then setuid, then `prctl(PR_SET_NO_NEW_PRIVS)` on all threads.
   - After this everything runs as consoled (101). That covers port devices, sockets, users file and logs.
4. Create or load the TLS pair, write the default `notice.txt` if missing, then count ports.
   - Real mode counts `/dev/ttyM0, 1, ...` until one is missing, at most 48.
   - Sim mode gives 16.
   - Load `ports.json`, create the hubs, start the log manager if `-logs` is an existing directory, and start the hub run loops.
5. Listen on the attach socket and open `audit.log` (128 KiB cap). Write the audit line `- - the service started: N ports on /dev/ttyM%d` and start the event ring (2000 entries) and the temperature watcher.
6. Listen on the mothership socket, start the PAM socket and the web UI (TLS 1.3 only).
   - TLS key: P-256 ECDSA, 10-year self-signed, key file mode 0600, cert 0644.
   - Web connection limits: 64 total and 16 per source (an IPv4 address or IPv6 /64), and a new one takes the place of an old one on which nobody has logged in; `GOMEMLIMIT` 48 MiB; HTTP idle timeout 60 s; max header 8 KiB.
7. SIGTERM/SIGINT cause a 2 s HTTP shutdown. Port logs are flushed by the deferred `portSet.Close()`.

**Sockets**

| Path | Mode | Who may connect | Source |
|---|---|---|---|
| `/run/con-ng/console/attach.sock` | 0660 (umask set around bind) | dir is `consoled:console` 0750; the peer uid must map to a store user | `attach.Listen` -> `unixsock.Listen` |
| `/var/lib/con-ng/console/pam.sock` | 0600 (umask 0177) | peer uid must be 0, checked with SO_PEERCRED | `aaa.ListenPAM`, `PAMServer.answer` |
| `/run/con-ng/console/mothership.sock` | 0600 | the service's own account only (the Opengear: `/run/con-ng/mothership/mothership.sock`, 0666 in a folder `consoled:uplink` 0750, peer uid `uplink` only) | ignored area |
| TCP `:443` | n/a | web UI | n/a |

- `unixsock.Listen` rules:
  - The path must be at most 107 bytes.
  - An existing non-socket at the path is an error.
  - A live socket (connectable within 1 s) is an error: "is in use: is the service already running?".
  - A stale socket file is removed and replaced.
- `ListenPAM` removes any existing socket without the liveness test.
- inetd has no per-port TCP listener inside con-consoled. The SSH listeners are inetd's, see section 2.

---

## 2. Attach protocol (`console/internal/attach/attach.go`, `console/cmd/con-attach/main.go`)

**Wire protocol** on the Unix stream socket `DefaultSocket = /run/con-ng/console/attach.sock`:
1. The client sends `ATTACH <port>\n`.
   - `<port>` is decimal, 1-based.
   - The server reads one byte at a time up to `\n`, so nothing past the line is consumed.
   - Max line is 64 bytes before the LF; a longer line gives `ERR bad request`.
   - First-line timeout is 5 s; a timeout or EOF gives `ERR no request`.
   - Fields are split on a single space and must be exactly `["ATTACH", n]`, or one of the signals below; otherwise `ERR bad request`.
2. The server replies with exactly one line, `OK <port name>\n` or `ERR <reason>\n`.
   - `<port name>` is the hub name: `port-NN` (two digits, from 1) for real ports and `sim-NN` in sim mode. It is **not** the configured port name from `ports.json`.
   - On `ERR` the server writes with a 2 s write deadline and closes the connection.
3. After `OK`, the connection is a raw byte stream in both directions until either side closes. There is no framing and no escape or control sequence.
4. Client side (`Dial`):
   - 5 s dial timeout.
   - 10 s read deadline for the answer.
   - The answer line is read byte by byte and limited to 256 bytes.
   - A reply that is not `OK ` or `ERR ` gives the error "the console service's answer makes no sense".

**Signals** (`internal/attach/signal.go`; `attachd.h`, `attachcli.h`), each a connection of its own in place of a session:
- `BREAK <port>`, `SYSRQ <port> <letter>` (a break and then the letter, one of `hwtmlfsueiboc`, nothing between), `DTR <port>` (dropped for 1 s). One more field, the client's IP address (no zone) or `-`, marks a command given to an SSH login; anything else there is `bad request`.
- `OK sent`, or `OK sent <label>` when the port has a name of its own (serial: the configured name; a system or USB console: its name), comes when it has been sent. The checks and reasons are `ATTACH`'s up to the user's level, then: `you may only watch this port`, `there is no DTR line on this port`, `a system has no break`, `this port is turned off`, `other signals to this port are being sent: try again` (4 in hand), `the port is not open`, `the device does not take what is sent (flow control?)` (10 s).
- A SYSRQ waits until TIOCOUTQ is 0 and, where TIOCSERGETLSR answers, TIOCSER_TEMT is set. When the connection ends it is given up. Just before sending, the connection, user, restore lock, port (the same hub) and right are checked again.
- Recorded in the activity record, with the address: `SysRq b sent to port 3 by SSH`, `DTR dropped on port 3 by SSH`, and, only with the extra field, `break sent to port 3 by SSH`. A break from within a session is not recorded, as a web break is not.
- Everybody attached gets the notice `[SysRq b sent by NAME]` or `[DTR dropped by NAME]` (also for the page's `dtr`); an event in the port's log.
- con-attach says `sent to port 3, LABEL: SysRq b` (`break`, `DTR dropped`) on standard error, and gives up when the other end of its standard output closes.
- con-attach asks for them: for a command in `SSH_ORIGINAL_COMMAND` (`break`, `sysrq LETTER`, `dtr`; anything else exits 2 with a help text), and for SIGUSR1 in a session, which our sshd (openssh-lean's patch 0003) sends for the client's break request. Typing waits until that break has been sent.

**Identity**
- Identity is the SO_PEERCRED uid of the connecting process (`unixsock.PeerUID`).
- The uid is mapped to an account name with `os/user.LookupId`, which reads the passwd file (`/etc/passwd` -> `/etc/accounts/passwd`, which `console-sync` writes from `users.json`).
- The name must exist in `users.json` (`Store.Lookup`).
- Nothing the client sends, and no environment variable, identifies the user.
- sshd runs the forced command as the logged-in user, so SSH users connect with their own uid (2000 and up).

**`ERR` reasons, in check order**
1. `no request`
2. `bad request`
3. `not allowed` (uid has no passwd entry, or the name is not in the store)
4. `no such port` (n < 1 or n > number of hubs)
5. `not allowed on this port` (user's access level is below Watch)
6. The C port only: `the unit already has 16 sessions attached` (deliberate difference, below)
7. Hub attach failure texts:
   - `this port is turned off` (`ErrOff`)
   - `the port already has 8 people attached` (`ErrFull`)

**Read-write vs watch-only**
- `watching := !u.MayUse(n)`. A user with only watch access on the port gets watch-only.
- Via string recorded for the session: `ssh`, or `ssh, watching`.
- For watch-only the server sends, right after the `OK` line: `"\r\n[watching only: what you type is not sent]\r\n"`.
- Input from a watch-only client is read and discarded; no error is sent.
- For read-write sessions, input is written to the device in chunks of up to 4096 bytes.
  - A write error `ErrNotOpen` (port not open) is ignored.
  - Any other write error ends the session.

**Scrollback replay**
- On attach, the client's queue is pre-filled with the hub scrollback (up to 64 KiB of device output), then live output follows, with nothing missing and nothing duplicated. See section 4.

**Server messages in the stream**, each formatted as `"\r\n[<text>]\r\n"` (written with a 2 s write deadline, then the connection closes):

| Cause | Text |
|---|---|
| Disconnected by a manager | `disconnected by <manager>` (`Hub.Disconnect` -> `Client.end(ErrDisconnected, ...)`) |
| Idle timeout | `disconnected: no typing for <duration>` (e.g. `10m0s`, Go `Duration.String()`) |
| Port turned off | `port turned off by <user>` (if given), followed by `this port is turned off` |
| Slow reader | `dropped: not reading the device's output fast enough` |
| User removed (10 s recheck) | `this user was removed` |
| Rights dropped (10 s recheck) | `you may no longer use this port` |
| Rights downgraded (10 s recheck) | `you may now only watch this port: attach again` |
| Port settings changed | `port settings: <line>, by <user>` (sent to the stream but not kept in scrollback) |
| Port error | `port error: <err>` |
| Port recovered | `port reopened` |
| Speed probe | `finding the port's speed (by X): what follows may be garbled`, then one of `speed found: N (not saved yet), back to <line>`, `no speed gave readable text; back to <line>`, `finding the speed stopped (...); back to ...`, `the port did not take its settings back (...): set them again` |

- For `ErrDisconnected` and `ErrIdle` the text is already in the stream, so con-attach does not repeat it.
- For other errors except `ErrClosed`/`ErrDisconnected`/`ErrIdle`, the server also writes `"\r\n[<err>]\r\n"`.
- The 10 s recheck period is `Server.Recheck`.

**Disconnect**
- Administrators and port managers trigger disconnects through the web API.
- The call is `POST /api/ports/{n}/sessions/{id}/disconnect`, handled by `portops.Disconnect` -> `Hub.Disconnect(id, by)`.
- The session id is the per-hub counter `Presence.ID`, assigned from 1 at each Attach.
- Attached sessions are listed in the web API as `portops.Attached{id, user, via, since (RFC 3339 UTC), idle_s}`.
- SSH users get no "who is on" display. The data is exposed only through `GET /api/ports` (`attached` array) and the port JSON.
- Presence record: `ID`, `User`, `Via` (`web`, `web, watching`, `ssh`, `ssh, watching`), `Since`, `Idle` (time since last typing, or since attach).

**Audit lines written by the attach server**
- `<user> - ssh session on port N` when the session starts, and `... ssh session on port N ended` when it ends.
- Hub events go to the port log (section 5).

**con-attach client behaviour**
- Invocations: `con-attach [-socket PATH] PORT`, or `con-attach [-socket PATH] -ssh`.
- Usage on bad args goes to stderr as `usage: con-attach [-socket PATH] PORT` / `       con-attach [-socket PATH] -ssh`, exit 2.
- With `-ssh` the port comes from `SSH_CONNECTION` (`"client-addr client-port server-addr server-port"`, four fields).
  - Port = `server-port` - 3000, valid only for server port 3001-3048.
  - Errors:
    - `con-attach: not an SSH connection to a port (SSH_CONNECTION is "...")`
    - `con-attach: TCP port X is not one of the device ports' (3001 to 3048)`, exit 1.
- Connect failure prints `con-attach: port N: <reason>` to stderr, exit 1. Examples:
  - `cannot reach the console service: ...`
  - `no answer from the console service: ...`
  - `not allowed on this port`
- If stdin is a tty (ioctl TCGETS succeeds), con-attach prints to stderr `[port N: <name>. To leave, close the connection (with ssh: Enter, then ~.)]\r\n` and puts the terminal in raw mode.
  - Raw mode clears IGNBRK, BRKINT, PARMRK, ISTRIP, INLCR, IGNCR, ICRNL, IXON in iflag, and OPOST in oflag.
  - It clears ECHO, ECHONL, ICANON, ISIG, IEXTEN in lflag, and CSIZE and PARENB in cflag, then sets CS8.
  - VMIN=1, VTIME=0.
  - The terminal is restored on every exit.
- Signals: SIGHUP, SIGTERM and SIGINT restore the terminal and exit 0.
- Two copy loops (socket -> stdout, stdin -> socket). Whichever finishes first ends the program.
- There is no break key or escape sequence in con-attach itself: SIGUSR1 has it ask for a break (Signals, above).

**How SSH reaches a port**
- The unit's own SSH on port 22 uses `br-external/package/openssh-lean/sshd_config`; it is not the port gateway.
- `OV/etc/inetd.conf` (image default, used only if `$RUN/inetd.conf` cannot be made) has 16 lines of the form `300N<TAB>stream<TAB>tcp6<TAB>nowait<TAB>root<TAB>/usr/lib/con-ng/ssh-gate<TAB>ssh-gate N`, for 3001..3016 and N=1..16.
- Normally `$RUN/inetd.conf` is generated by `con-consoled listeners` (`listeners()` in `main.go`):
  - A header comment, `# SSH to the device ports: made by con-consoled listeners from the port settings.`
  - One line per port whose SSH is on, `<tcp>\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate <n>`, where `<tcp>` is `SSHAt(n)` (default `3000+n`, or `ssh_port` from `ports.json`).
  - A second file `$RUN/ssh-ports` holds the same TCP ports in uppercase hex, `%04X\n` per line (the format of `/proc/net/tcp`).
  - Both files are written atomically (temp file plus rename), mode 0644.
- `console-sync` (root) regenerates these when `ports.json` changes and sends `killall -HUP inetd`.
- `ssh-gate` (`OV/usr/lib/con-ng/ssh-gate`, shell) per connection:
  - Requires a numeric argument N; otherwise logs and exits 1.
  - Keeps a record of each connection on its way, `$RUN/ssh-wait/PID` (`INODE ADDRESS in|waits`; the SSH server keeps the gate's PID), under a lock (`$RUN/ssh-wait.lock`). A record whose process is titled `sshd-session: NAME [postauth]` is a session (while its connection is established in `/proc/net/tcp` or `tcp6`); the others have not logged in.
  - Sessions plus those on their way from its own address (IPv6: its /64) are at most **32**, this one included (`CON_NG_SSH_MAX`). Past that it logs `refused a connection to the device ports' SSH: $n open, at most $max` (tag `ssh-gate`) and exits 0. The connection is closed with **no message sent to the client**. So too with 48 others on their way, or less than 12288 kB of memory available.
  - Of those not logged in, SSH is started for at most 8 of an address and 16 in all, the last 8 only for addresses that have none, and while there is memory for the logins of its own address; the others wait their turn (at most 600 s).
  - Otherwise it reads `$RUN/accounts/ssh-passwords`. If it is `yes`, SSH is started with `-o PasswordAuthentication=yes`, else `=no`.
  - Then `exec /usr/sbin/sshd -i -f /etc/ssh/sshd_config_ports -o <pw> -o "ForceCommand /usr/bin/con-attach <N>"`.
  - The device port N is therefore passed explicitly, so a custom `ssh_port` still maps to the right port. The `-ssh` form (derive from `SSH_CONNECTION`) works only for the default 3001-3048 ports.
- `OV/etc/ssh/sshd_config_ports` (per-connection `sshd -i`):

  | Directive | Value |
  |---|---|
  | `HostKey` | `/etc/ssh/ssh_host_ed25519_key` |
  | `AuthorizedKeysFile` | `/run/con-ng/accounts/keys/%u` |
  | `AllowGroups` | `console` |
  | `PermitRootLogin` | `no` |
  | `PasswordAuthentication` | `yes` (overridden by ssh-gate's `-o`) |
  | `PermitEmptyPasswords` | `no` |
  | `KbdInteractiveAuthentication` | `no` |
  | `UsePAM` | `yes` |
  | `PubkeyAcceptedAlgorithms` | `ssh-ed25519` |
  | `HostKeyAlgorithms` | `ssh-ed25519` |
  | `Include` | `/run/con-ng/sshd-crypto.conf` |
  | `KexAlgorithms` | `mlkem768x25519-sha256,curve25519-sha256` |
  | `Ciphers` | `aes256-ctr` |
  | `MACs` | `hmac-sha2-256-etm@openssh.com` |
  | `DisableForwarding` | `yes` |
  | `PermitTunnel` | `no` |
  | `PermitUserRC` | `no` |
  | `PermitUserEnvironment` | `no` |
  | `MaxSessions` | `1` |
  | `MaxAuthTries` | `3` |
  | `LoginGraceTime` | `120` (the Opengear: `45`) |
  | `ForceCommand` | `/usr/bin/con-attach -ssh` (overridden on the command line by ssh-gate) |
  | `Banner` | `/run/con-ng/notice` |
  | `PrintMotd` | `no` |

- There is no `Match` block.
- The user's login shell is `ports-shell` (`OV/usr/lib/con-ng/ports-shell`), because sshd runs ForceCommand through the shell as `-c "<command>"`.
  - It accepts exactly `-c "/usr/bin/con-attach -ssh"`, or `-c "/usr/bin/con-attach N"` with N in 1-99, and execs `/usr/bin/con-attach` (override `CON_NG_ATTACH`).
  - Anything else prints `This account is for the device ports only: SSH to a port, or the web UI.` to stderr and exits 1.
- Administrators who are not `must_change` get `/bin/sh` and the group `wheel` instead (section 6). The ForceCommand still applies on the ports' sshd.
- PAM stack `OV/etc/pam.d/sshd`: `pam_slc.so` for auth, account, session and password.

**Deliberate differences in the C port** (`console-c/src/attachd.c`, `attachcli.c`, `unixsock.c`):
- **The write deadline is a stall timer.** Go gives each chunk written to the socket 30 s. The C server, which never waits for the socket, ends a session when its socket has taken nothing for 30 s while output waits. A slow reader that keeps taking something is kept until the hub's 256 KiB queue limit drops it.
- **The 10 s recheck is one timer for all sessions**, so a session's first check comes 0 to 10 s after it attached, not exactly 10 s. The messages are Go's.
- **The first line's port number is Go's `int` on the SLC (32 bits).** `ATTACH 99999999999` is `bad request`, as on the SLC; a 64-bit Go would say `no such port`.
- **The liveness test of an existing socket does not wait.** A connection that is taken, or that would wait because the backlog is full (`EAGAIN`), both mean live. Go's one-second dial would have removed a live socket whose backlog was full.
- **The store's user must have the peer's uid** (root's is 0 on the Opengear), at the attach and at each recheck. Go checks the name only. A user removed and made again under the same name has a new uid, so the old session ends with `this user was removed`. A mismatch at the attach is `not allowed`.
- **At most 16 attach sessions at once, all ports together** (`ATTACH_MAX_SESSIONS`; Go has no such cap). A request that passes the user's own checks (up to `not allowed on this port`) while 16 sessions hold a hub's client is refused with `ERR the unit already has 16 sessions attached`, before the hub's own refusals. A session holds its place until its client has left the hub (for a session the hub ended, once the end is sent). Each session may queue up to 256 KiB of output (the hub's per-client limit), so the cap bounds the attach server's memory on a 64 MB unit (section 10, the memory table). ssh-gate's 8 already bound the SSH sessions; the 16 also covers con-attach run by root or an administrator from port 22.
- **A person who leaves while their typing waits for the device is seen gone.** The socket is watched for `POLLRDHUP` meanwhile, and the session ends, which frees its place among the port's 8. Go's reader stays blocked in the hub's write until the device takes the bytes.
- **The Opengear's ssh-gate** (`br-external/board/opengear-im42xx/rootfs-overlay/usr/lib/con-ng/ssh-gate`) does the same with **8** sessions (`CON_NG_SSH_MAX`, the owner's), and SSH started for at most 2 of an address and 6 in all that have not logged in, the last 4 only for addresses that have none; on a refusal writes `con-ng: at most 8 SSH sessions to the ports at once\r\n` to the connection (its standard output under inetd) before it logs and exits. Its `sshd_config_ports` has `PermitRootLogin yes` and `AllowGroups console root` (root is the Opengear's administrator); port 22's `sshd_config` has `PermitRootLogin yes`, `MaxStartups 5`, `PerSourceMaxStartups 1` and `LoginGraceTime 45` (at most 5 connections not yet logged in, one for an address, each for at most 45 s).
- **con-attach is not killed by `SIGPIPE`.** A write to a closed stdout ends the copy, the terminal is put back and it exits 0; Go dies of the signal. Its terminal signal handlers are installed before raw mode is set, not after, so there is no moment in raw mode without them.

---

## 3. Ports

**Devices**
- `/dev/ttyM%d` with %d = 0..N-1, so `/dev/ttyM0` is port 1. Count is found at start by stat, at most 48. The FPGA is loaded first (S60fpga).
- Hub name is `port-NN`.

**Opening** (`console/internal/port/serial.go`, `OpenSerial`)
- `open(O_RDWR|O_NOCTTY|O_NONBLOCK|O_CLOEXEC)`.
- Apply termios, then `TCFLSH(TCIOFLUSH)` to discard both queues.
- On open failure the hub retries every `RetryDelay` = 5 s; the first failure is announced once (`port error: ...`) and the recovery as `port reopened`.
- A read error closes and reopens, unless the close was caused by Configure.

**termios** (`termiosFor`)
- iflag cleared: IGNBRK, BRKINT, PARMRK, ISTRIP, INLCR, IGNCR, ICRNL, IXON, IXOFF, IXANY, INPCK.
- oflag cleared: OPOST.
- lflag cleared: ECHO, ECHONL, ICANON, ISIG, IEXTEN.
- cflag: clear CBAUD, CSIZE, PARENB, PARODD, CSTOPB, CRTSCTS; set CREAD | CLOCAL | speed.
  - Data bits: CS7 if 7, else CS8.
  - Parity: `E` -> PARENB, `O` -> PARENB|PARODD, `N` -> none.
  - Stop bits: 2 -> CSTOPB.
  - RTSCTS -> CRTSCTS.
- VMIN=1, VTIME=0.
- Settings are applied with TCSETS (no drain, because flow control could block it forever).
- Software flow control (XON/XOFF) is never enabled.

**Line settings** (`port.Settings`, JSON keys)

| JSON key | Type | Allowed | Default |
|---|---|---|---|
| `baud` | int | 300, 600, 1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400 | 9600 |
| `data_bits` | int | 7 or 8 | 8 |
| `parity` | string | `"N"`, `"E"`, `"O"` | `"N"` |
| `stop_bits` | int | 1 or 2 | 1 |
| `rtscts` | bool | true/false | false |

- Validation messages:
  - `speed %d is not one the ports have`
  - `data bits must be 7 or 8`
  - `parity must be N, E or O`
  - `stop bits must be 1 or 2`
- Short form is `"9600 8N1"`, with ` RTS/CTS` appended when `rtscts` is true.

**Per-port config** (`portcfg.Config`, `console/internal/portcfg/portcfg.go`)

| JSON key | Meaning | Default / rule |
|---|---|---|
| `name` (omitempty) | label | empty, shown as `port N`; regex `^[A-Za-z0-9._-]{0,32}$`; error `the name %q: at most 32 letters, digits, '.', '-' and '_'` |
| `off` (omitempty) | port turned off, not opened, nobody may attach | false |
| `line` | `port.Settings` object | 9600 8N1 |
| `ssh_off` (omitempty) | SSH listener off | false |
| `ssh_port` (omitempty) | TCP port; 0 = 3000+N | 0; range 0..65535; 22 refused (`TCP port 22 is the unit's own SSH`); 443 refused (`TCP port 443 is the web UI`); otherwise `TCP port %d: a TCP port is 1 to 65535` |
| `log_off` (omitempty) | port not logged | false |
| `alerts` (omitempty) | strings; a case-insensitive substring in a device line raises an alert | at most 16 texts, each 1-64 characters, no control characters |
| `idle_min` (omitempty) | minutes without typing before a session ends, 0 = never | 0; range 0..1440 |
| `device` (omitempty) | device-type key from the `devices` package, "" if not said | must be a known key or empty; error `unknown device type %q` |

- `CheckUnique` errors:
  - `SSH to ports %d and %d would both be on TCP port %d`
  - `ports %d and %d are both named %q`
  - Names are compared exactly (case-sensitive). Empty names are not compared.

**File** `<state>/ports.json` (`Save`/`Load`)
- Format: `{"ports":[{"n":1,"name":"...","line":{...},...}, ...]}`.
  - Written indented with 2 spaces, plus a trailing newline.
  - One entry per port (`n` starts at 1).
- Writing: temp file `.ports-*` in the same directory, chmod 0600, write, fsync, rename (`safefile.Rename`).
- Reading: a missing file gives defaults.
  - A file with mode `& 0077 != 0` is an error: `... can be read by others (mode %04o); want 0600`.
  - A non-regular file or a symlink is refused (`safefile.Read`).
  - Invalid JSON, `n < 1`, a failing `Validate()`, or a uniqueness failure is an error, never a silent reset.
  - Entries for ports beyond the detected count are kept and rewritten on every save. Ports missing from the file get defaults.

**Setting changes at runtime** (`Manager.Set`, `Hub.Configure`)
- The new config is validated and `CheckUnique` is run over all ports, including those beyond the detected count.
- If the config equals the old one (`Equal`), nothing happens.
- A line change reaches an open port with TCSETS **without closing the port**. If the port refuses it, nothing is saved. If saving fails, the old line is restored.
- Notice to attached sessions (not kept in scrollback, written to the stream as `\r\n[...]\r\n`):
  - `port settings: <line>, by <user>` when the line changed on a port that stays on.
  - `port turned off by <user>` when the port is turned off.
- Turning a port off:
  - Every attached session gets the notice and ends with the "this port is turned off" message.
  - Each session is logged as `left: user (via)` in the port log.
  - The device is closed in a goroutine, because the drain can take up to 30 s.
  - Turning it on again wakes the open loop.
- Idle time is applied immediately to all sessions. The reaper runs every 15 s.
- Log on/off is applied immediately. The alert watch is replaced when the alert texts or the name change.
- The service log line is: `port %d set by %s: name %q, %v, on|off, SSH off|SSH on %d`.
- The audit line from the web path is `port N settings: name "X", 9600 8N1, on|off, SSH <tcp>, log off false, idle 0 min, device "", 0 alert texts` (`portops.SettingsRecord`).
- Note that `SettingsRecord` prints `SSH %d` with `SSHAt(n)`, which is 0 when SSH is off.
- SSH listener changes (`ssh_off` / `ssh_port`) take effect through `console-sync` (polls about every 2 s), which regenerates the inetd list and sends SIGHUP. Existing SSH connections are not closed.
- Settings are also applied again each time the hub reopens the port.

**Break**
- `Hub.SendBreak()` -> `serial.SendBreak`: `TIOCSBRK`, sleep `BreakLength` = 300 ms, `TIOCCBRK`.
  - It does not use `tcsendbreak`, which would wait for output to drain.
  - Writes are serialised by a mutex.
  - `ErrNotOpen` ("the port is not open") if the port is closed.
- The triggers are the attach socket's `BREAK` and `SYSRQ` (section 2) and the web terminal: websocket text frame `break` (`GET /ws/port/{n}`).
  - Binary frames are device bytes, with a 64 KiB read limit.
  - Text frame `dtr`: `Hub.DropDTR` by the login's user, `TIOCMBIC` and after 1 s `TIOCMBIS` of `TIOCM_DTR`; not on systems nor on ttyACM adapters.
- Modem inputs: `TIOCMGET` is read for CTS and DSR, shown in the port JSON as `cts` and `dsr`.

**Find speed** (`Hub.FindSpeed`, `portops.FindSpeed`)
- It tries 9600, 115200, 19200, 38400, 57600, 4800, 2400 in that order.
- At each speed it sets the line, waits `wait/4`, sends `\r`, waits `wait` (default 1 s) and scores the bytes received.
- "Readable" counts the share of printable ASCII, CR, LF, TAB, BS and ESC. The best speed needs at least 2 bytes and at least 90% readable.
- At most 4096 tap bytes are kept per speed.
- During a probe the device output is shown to the attached sessions but is not logged or kept in scrollback, and typed bytes are swallowed.
- The old settings are restored afterwards.
- The result is `portops.Found{best, probes[{baud, bytes, readable, sample(40 chars, non-printable as '.')}], line}`.
- Concurrent use returns `the port's speed is being found already` (`ErrBusy`).

---

## 4. Sessions and fan-out (`console/internal/hub/hub.go`)

- One read loop per port (`Hub.Run`) uses a 32 KiB read buffer and **never waits for a client**. Every read goes to `deliver(data, keep=true)` under the hub mutex.
- Constants:

  | Name | Value |
  |---|---|
  | `ScrollbackSize` | 64 KiB (65536) |
  | `QueueSize` per client | 256 KiB (262144) |
  | `MaxClients` per port | 8 |
  | `MaxTap` | 4096 |

- Scrollback is a byte slice of the last 64 KiB of device output. Notices are not stored in it.
- Each Client has an unbounded-looking `buf` guarded by a mutex and a condition variable. `push` appends, and the consumer `Recv()` takes the whole buffer at once.
- On `Attach`, the client's `buf` starts as a copy of the scrollback, so replay is atomic with joining the live stream.
- **Slow reader**: if `len(buf)+len(data) > QueueSize`, the client gets `err = ErrTooSlow` and is dropped from the hub. It is not blocked, and other clients are unaffected.
  - Whatever was still queued is delivered, then the reason message (`dropped: not reading the device's output fast enough`).
- The attach server writes to the socket with a 30 s write deadline per chunk. On timeout or error it closes the connection and detaches the client.
- Input path: every client write goes to `Hub.write` under `wmu`, one write at a time and whole. The bytes are counted into `bytesOut`. Typing resets the client's idle time (not the device's data).
- If the port is not open: `Client.Write` returns `ErrNotOpen`, and the attach server ignores that error.
- Fan-out is symmetric: all attached clients (web and SSH) see all device bytes. Typed input is **not** echoed to other clients except by the device.
- Hub counters (`Info`): `BytesIn` and `BytesOut` since start, `LastIn` (time of last device data), `State` (`not open yet`, `open`, `error: <err>`, `off`, `stopped`), `CTS`, `DSR`.
- Idle reaper: every 15 s (started by `Run`). It ends sessions whose idle >= the port's idle time. Port log event `idle: user (via), no typing for <dur>`.

**Deliberate differences in the C port** (`console-c/src/hub.c`, `serial.c`):
- **A device write error is a port failure.** The C hub writes to the device without blocking, from a queue, so a failed write has no single client to return the error to. It closes the port, tells `port error: write DEV: <err>` (for example `port error: write /dev/ttyM0: input/output error`), and reopens after 5 s. Go returns the error to the one client that wrote, whose session then ends, and the read side then shows the failure as `port error: EOF`.
- **Closing a port throws away its unsent output.** `serial_close` sends `TCFLSH TCOFLUSH` before `close`, on a thread of its own as Go's `go p.Close()`. Typing that had not gone out when a port is turned off or fails is lost; Go's background close would have sent it.
  - The port is opened again only after that close has returned.
  - At open, `TIOCSSERIAL closing_wait = ASYNC_CLOSING_WAIT_NONE` is tried; without `CAP_SYS_ADMIN` the kernel refuses it, which is ignored.

---

## 5. Port logs (`console/internal/portlog`)

- Enabled only when `-logs DIR` names an existing directory. S70console passes `/mnt/con-ng-logs` if `/mnt` is a mountpoint (the log card).
  - Otherwise the service logs `no log storage at <dir>: the ports are not logged` to its own log.
  - The web API reports `enabled` and `storage` in the days listing.
- **Layout**: `DIR/port-NN/YYYY-MM-DD.log` (NN is the 1-based port number with two digits, the date is UTC).
  - Directory mode 0750, file mode 0640.
  - The directory is created with `mkdir` (single level).
  - The port directory must be a real directory (`Lstat`); a symlink is refused. Files are opened with `O_WRONLY|O_CREATE|O_APPEND|O_NOFOLLOW`.
- **Record format**: text, with a UTC time prefix at the start of each line.
  - Device data: `HH:MM:SS ` (15:04:05 UTC, plus one space), then the line content. `\r` bytes are dropped; `\n` ends the line and the next byte starts a new stamped line. All other bytes, including non-UTF-8 ones, are written raw.
  - Events: `HH:MM:SS [<text>]\n`. If a data line is in progress it is first ended with `\n`.
  - Event texts:
    - `attached: <user> (<via>)`
    - `left: <user> (<via>)`
    - `disconnected: <user> (<via>), by <who>`
    - `idle: <user> (<via>), no typing for <dur>`
    - `port error: <err>`
    - `port reopened`
    - `the log could not keep up: N bytes dropped`
    - plus the notice texts (`port settings: ...`, `port turned off by ...`, etc.)
  - A line in progress at day rollover or at close is ended with `\n`.
  - Probe bytes are not logged. Nothing is logged for a port with `log_off`.
- **Write path**:
  - A writer goroutine per port with a channel of 256 items (`Data` copies the bytes).
  - If the channel is full, the data is dropped and counted, and a later event reports `the log could not keep up: N bytes dropped` (event drops are silent).
  - Writes go through a 16 KiB `bufio.Writer`.
  - The buffer is **flushed to the file whenever the channel is empty** (`len(l.ch)==0`). There is **no fsync**.
  - If the flush fails, the file is closed and writing retries 1 minute later. If the storage directory is missing or the open fails, the same 1-minute wait applies.
  - The day file is switched when the UTC date changes.
  - At service stop the log is flushed and closed (S70console waits up to 25 s for this, the Opengear's 30 s).
- **Retention** (`keepLogsSmall` + `portlog.Trim`):
  - At start and every 10 minutes, delete the oldest day files across all ports (sorted by date, ties in directory order) until the total is <= `-logs-max` (default 512 MB = 512<<20 bytes).
  - Files dated today (UTC) are never removed.
  - Logged as `port logs: removed the N oldest day files to stay under M MB`.
  - There is no age-based retention and no per-file size cap.
  - The Opengear (phase 1): its S70console passes `-logs-max 2` while the logs are in RAM (`/var/lib/con-ng/logs`); phase 2 raises it once they are on the internal flash. Today's files are still never removed, so a talkative port grows its day's file in RAM until then.
- **Reader (web API)**:
  - `GET /api/ports/{n}/logs` -> `{"enabled": bool, "storage": bool, "days": [{"day":"YYYY-MM-DD","bytes":N}, ...]}`, newest first.
  - `GET /api/ports/{n}/logs/{day}[?q=text]` -> `text/plain`.
    - `day` must match `YYYY-MM-DD`, otherwise the error `"<day>" is not a day (YYYY-MM-DD)`.
    - Missing data gives 404 with `no log of port N on <day>`, or `the unit has no log storage`.
    - Without `q`: the last 1 MiB (`maxLogRead = 1<<20`) of the file, cut forward to a whole line when the read started mid-file.
    - With `q`: case-insensitive substring match; lines are read in pieces of up to 64 KiB; at most 2000 matching lines (`MaxMatches`) and until 1 MiB is collected. A matching line is truncated at 4096 bytes, with `...` appended.
  - Access: any user who may at least watch the port (`mayWatch`). Files are opened with `O_NOFOLLOW|O_NONBLOCK` and must be regular.

---

## 6. Users and access

**User store**: `<state>/users.json` (`console/internal/auth/store.go`)
- Mode 0600. A larger mode is an error: `... can be read by others (mode %04o): it holds password hashes; want 0600`.
- Rewritten whole on every change: temp file `.users-*` in the same directory, chmod 0600, chown to the directory owner when root, write, fsync, rename.
- Other processes (root's commands) write the same file. The service re-reads when the file's inode, size or mtime changes (`refresh()` on every lookup).
- JSON is indented with 2 spaces, plus a newline:
  ```
  {"users":[{...}], "next_uid":N, "no_ssh_passwords":true?}
  ```

| Field (JSON key) | Notes |
|---|---|
| `name` | regex `^[a-z_][a-z0-9_-]{0,31}$`; reserved: root, daemon, bin, sys, sync, mail, www-data, operator, nobody, sshd, consoled |
| `hash` | `$6$rounds=2500$<16-char salt>$<86 chars>` SHA-512 crypt; must not be empty |
| `role` | `"admin"` or `"user"` |
| `uid` (omitempty) | system account uid, from 2000 up, unique; assigned `next_uid` (>= 2000) |
| `keys` (omitempty) | list of `ssh-ed25519 <base64> [comment]` lines |
| `must_change` (omitempty) | true = password is a default or admin-set one; the web UI forces a change |
| `ports` | list of port numbers (1..48) the user may **use**; **JSON `null`/absent means all ports**; `[]` means none; sorted, no duplicates |
| `watch` (omitempty) | ports the user may only watch |
| `manage` (omitempty) | ports the user manages |

- Top-level `next_uid` (omitempty) and `no_ssh_passwords` (omitempty bool; default is that SSH passwords are on).
- A file from before uids were stored gets uids assigned in file order starting at the next free number.
- Validation errors at load include `user %q is not a valid entry`, `user %q is there twice`, `user %q has uid %d, below 2000`, `users %q and %q have the same uid`, `there is no port %d`, `port %d is there twice`.

**Roles and access levels**
- `Access(n)`:
  - `Manage` if `role == admin` or n is in `manage`.
  - Else `Use` if `ports == nil` or n is in `ports`.
  - Else `Watch` if n is in `watch`.
  - Else `None`.
- Manage includes use, which includes watch (`Level`: none < watch < use < manage).
- Manage lets a user change port settings, disconnect sessions, find the speed, acknowledge alerts and set tags.
- Administrators can use all ports and manage all ports, and use the whole web admin API (users, network, notice, backup, crypto, AAA, audit...).
- Max port number for per-port lists is `auth.MaxPorts` = 48.
- Constraints:
  - The last administrator cannot be deleted or demoted: `<name> is the last administrator and is kept` / `... and stays one`.
  - New users made in the web UI get `must_change=true` (the administrator sets the first password).
  - Default administrator on first start: `admin` / `admin`, `must_change`, uid 2000.
  - Password minimum in the web UI is `MinPassword` = 8 characters; the hasher limit is 128 bytes (`the password is too long`). An empty password is refused (`the password is empty`).

**Forced password change**
- `must_change` blocks the web UI until the password is changed. Any new password clears it.
- `must_change` also makes the user's `shadow` field `*`, so no password logs in over SSH. The user's SSH keys still work.
- In PAM (`PAMServer.answer`), a correct password is **refused** while `must_change` is set; the audit text is `the password must be changed in the web UI first`.
- Admin-set passwords set `must_change`. A user's own change through the web UI requires: both new passwords identical, length >= 8, not equal to the current one, and the current one correct.
  - Error strings: `The two new passwords are not the same.`, `The new password is too short.`, `The new password must not be the current one.`, `The current password is wrong.`.

**Password hashing** (`console/internal/auth/crypt.go`)
- Algorithm: SHA-512 crypt (`$6$`, Drepper spec), implemented by hand.
- New hashes: `$6$rounds=2500$` + 16 random salt characters from `./0-9A-Za-z`. Rounds are clamped to 1000..999999999; default when none is given is 5000. Salt is truncated to 16 characters.
- Verify:
  - The password must be non-empty and <= 128 bytes.
  - The hash must have 4 or 5 `$`-separated parts, with `6` as the id and the last part exactly 86 characters.
  - Comparison is constant time.
- An unknown user triggers a decoy-hash verification, to even out timing.

**Login rate limit** (`auth.Limiter`)
- Keys are `name+addr` and `addr` alone. `addr` is the source (`srckey.Of`): an IPv4 address, also when mapped into IPv6; any other IPv6 address as its /64; a link-local one as its /64 with the interface (`fe80::/64%eth0`); anything else as given. The counter starts at each try (`Try` counts as a failure until `Success`).
- 5 failures within 1 minute cause a 30 s lock (`limitFails=5`, `limitWindow=1m`, `limitLock=30s`, `limitKeys=4096` entries).
- The web message is `Too many attempts. Wait half a minute.` (HTTP 429), and the PAM path reports `held off: too many wrong tries`.

**PAM module** (`br-external/package/con-ng-pam/src/pam_slc.c`)
- Installed as `/usr/lib/security/pam_slc.so` and referenced from `OV/etc/pam.d/sshd` for auth, account, session and password.
- Default socket `/var/lib/con-ng/console/pam.sock`; it can be overridden with the module arg `socket=PATH`.
- On the account line, `recovery=PATH`: a login of the recovery store's device account is checked against that file (`src/recovery.h`).
- Request: one write of `USER\0PASSWORD\0RHOST\0` (three NUL-terminated strings). Each field is at most 400 bytes; if any is longer the module returns "no" (0) without contacting the service.
- Reply: `OK\n` or `NO\n`.
- Socket timeouts: 5 s send, 90 s receive (longer than any check of the servers, below). The server gives the client 5 s to deliver the three fields and 5 s to write the answer, and allows up to 1200 bytes.
- Server side (`aaa.PAMServer`):
  - It accepts only a peer with uid 0 (SO_PEERCRED); others are closed without an answer.
  - The `Limiter` is consulted; if the user is allowed, `Checker.Login` runs. Its check of the servers has a time of its own, apart from the caller's: (servers + 1) x 2 x the setting's timeout + 2 s, at most 82 s; over TLS always 82 s, for the unit's own handshake work does not depend on the setting. It is less than the module's 90 s, and that less than `LoginGraceTime` (120 s); a test ties the numbers together. Of that, one server is waited for once the setting's timeout, for connecting and answering together (its own TLS work is not counted), and 1.5 s are kept for each server still to come (`share`).
    - With AAA mode `off`: the unit's own `Store.Check` (SHA-512 crypt).
    - With TACACS+ or RADIUS: the outside server's answer is final if a server was reached, else it falls back to the unit's own password. A check cut short, or one the unit lacked descriptors or memory for, is neither: the login is refused.
    - `aaa.json` there but not usable: the setting last read since the start holds. With none read since the start, a file that cannot be read refuses every password; a damaged one leaves the unit's own passwords, so that it can be set again.
  - A `must_change` user is refused.
- Return codes in the module:
  - Connection or write failure (`-1`), with an outside check set: the module tries again every 0.25 s, for 10 s in all over the tries of one connection, then refuses and logs it. "Set" is what it reads itself in `aaa.json` beside the socket: everything but a plain file (no link, at most 64 KiB) that surely says `off`, or no file while `users.json` is there. So a damaged file is refused here, though a running service that found it so at its start takes the unit's own passwords.
  - Connection or write failure with no check set, or for the recovery store's device account (uid 1990): the module logs `the console service did not answer: <user>'s own password decides` and uses a local check with `getspnam` plus `crypt()` against the account's shadow hash (it must start with `$`; constant-time compare).
  - Connected but no reply: `0` (a "no", not the fallback).
  - `OK\n`: PAM_SUCCESS; anything else: PAM_AUTH_ERR.
- `account`, `session` and `setcred` return PAM_SUCCESS. `chauthtok` returns PAM_AUTHTOK_ERR (passwords can only be changed in the web UI).
- Audit line: `<user or ?> - SSH password from <rhost> accepted|refused (<how>)`.
  - `<how>` is `the unit's own password`, `TACACS+ server <addr>`, `RADIUS server <addr>`, `the unit's own password (no <mode> server answered)`, `no such user`, `held off: too many wrong tries`, or `the password must be changed in the web UI first`.
  - Unknown names are recorded as `?`.
- **The serial console's login** tells the same socket what happened (it asks nothing: `pam_con_console.so`, both makes): `"\0" EVENT "\0" NAME "\0"`, EVENT one of `console-accepted`, `console-refused`, `console-logout`; answered `OK\n` once recorded. The limiter is not asked.
  - Audit lines, WHO the user or `?`, FROM `-`: `password at the serial console accepted (the unit's own password)` (a login), `password at the serial console refused (the unit's own password|no such user|the account is for the device ports only)` (a refused login, source `serial console`), `logout at the serial console` (an event). The third reason is an accepted password of a user who is no administrator (the shell turns it away); no logout follows.
  - At most 5 refused lines in an hour from the first; then `- -` `<n> more refused logins at the serial console in the last hour, not listed`, at the hour's end or the service's stop.

**Deliberate differences in the C port** (`console-c/src/pamd.c`, `limiter.c`, `crypt6.c`):
- `aaa.json` follows the rules above. So do the TLS files on both units: those that worked last since the start hold when the ones there now cannot be used (con-consoled keeps their bytes in memory and gives them to the helper with the question); with none, damaged or missing ones leave the unit's own passwords, unreadable ones refuse. A server whose certificate has expired, or does not check out in another way, is no fault of the setting on either unit: it counts as a server that did not answer, so the next one is asked, and with none left the unit's own password decides (`no RADIUS server answered`).
- **The passwords are checked on one worker thread, one at a time.** The event loop looks the user up and hands the hash (or the decoy) and the password to the worker, which calls only `crypt6_check`; the result comes back through `loop_wake`. Go checks each request on a goroutine of its own, all at once.
  - Requests that come while the worker is busy wait on the loop's side, in order, at most 16 (`PAM_QUEUE_MAX`). One more is answered `NO` at once and recorded with `<how>` `too many password checks waiting`, a text Go does not have. It is not counted against the limiter.
  - A waiting request is looked up when its turn comes, not when it arrived.
- **A field over 400 bytes is answered `NO` at once**: no check, no limiter, no activity line. Go reads up to about 1200 bytes and checks whatever it got. `pam_slc.so` never sends such a field.
- **A hash with `rounds=` above 100000 is refused** (`crypt6_check` returns 0 without computing). Go takes up to 999999999, which would hold the one worker for hours at 166 MHz. Only a hand-edited `users.json` can hold such a hash.
- **The limiter's clock is the loop's monotonic clock, in whole seconds**, so a lock lasts 29 to 30 s. Go's `time.Now` is monotonic too, at nanosecond precision.
- **The limiter never holds more than 4096 keys.** When every key is locked, the one whose lock ends first gives way; Go's map grows. When a failure is recorded, its other key is never dropped to make room. Go's second prune pass can drop the name's key just after recording it.

**System accounts** (`console/internal/sysacct/sysacct.go`)
- `con-consoled -accounts-out DIR accounts` writes, from the base files in `/usr/share/con-ng/accounts-base/{passwd,group,shadow}` (copied from the image by `post-fakeroot.sh`) plus the users:
  - `DIR/passwd`: each user as `name:x:UID:GID:console user:/var/empty:SHELL`. GID is the `console` group's gid read from the base `group` file.
    - SHELL is `/usr/lib/con-ng/ports-shell`, or `/bin/sh` for an administrator whose `must_change` is false.
  - `DIR/shadow`: each user as `name:HASH::0:99999:7:::DAY` (HASH = the SHA-512 crypt string, or `*` when `must_change`; DAY = the day since 1970 from which the password has expired, rounded up, empty when it does not expire: only `pam_slc` reads it, while the service is away; the Opengear's root line has it too).
    - Root's line gets the hash from `-root-hash` (default `/var/lib/con-ng/root.hash`), if there is one.
  - `DIR/group`: the base file, with the names of such administrators appended to the `wheel` line. A single `wheel` line with 4 fields must exist in the base.
  - `DIR/keys/<name>`: one authorized_keys line per key, mode 0644, one file per user that has keys. Stale files are removed.
  - `DIR/ssh-passwords`: `yes\n` or `no\n`, mode 0644, from `!no_ssh_passwords`.
  - Modes: shadow 0600, the others 0644. Each file is written through a temp file and renamed.
- Everything is validated first. Failures include a name colliding with a base account, a uid below 2000 or already used, or a hash containing `:` or a newline.
- Because the content of `RUN/accounts` is bind-mounted over `/etc/accounts`, `/etc/passwd`, `/etc/group` and `/etc/shadow` are symlinks into `/etc/accounts/`.
- `console-sync`:
  - Polls `users.json` every 2 s. When it changes (by checksum), it re-runs the accounts write.
  - It then kills (SIGKILL) all processes owned by users who were removed, or who were admins and no longer are, logging `<name> <uid>: N of their processes ended`.
  - SSH connections of removed users end this way. The attach server's own 10 s recheck also disconnects them with the message in section 2.
- Serial console login (`OV/etc/pam.d/login`): `pam_securetty` then `pam_unix`. The SLC's `/etc/securetty` allows no terminal, so root cannot log in there. The Opengear's names `ttyAM0` (owner, 2026-12-24): root logs in with its own password, never with the factory one, because root's shadow line is `*` then (below).
- `doas.conf`: `permit :wheel`, plus `nopass` entries for `con-cert install` and `con-cert show` (and `slc-cert`).
- SSH keys: only `ssh-ed25519` is accepted (`CleanKey`). The line is single-spaced, has no options and no control characters, and the blob must decode to a 51-byte ed25519 public key.
- SSH password switch (`no_ssh_passwords`) is set from the web UI via `PUT /api/ssh` and recorded as `passwords for SSH to the ports: <state>`.

**The Opengear's root in the accounts** (`console-c/src/accounts.c`; the plan's rule, no Go equivalent): when the users hold `root` with uid 0 (`-root-is-user`) and the base `passwd` has root with uid 0, root gets no passwd or shadow line of its own; root's existing shadow line takes the store's hash (`*` while `must_change`, and whenever the hash is the factory password's or cannot be checked for that, which is said on stderr) in place of the `-root-hash` file's; `root` is added to `wheel` (in the users' order) unless the base wheel line already names it, whatever root's role; `keys/root` holds root's keys. Root's hash is checked as every user's. Otherwise a user `root` is checked as any other, and refused (the base has root). The expected files are hand-made (`console-c/tests/fixtures/accounts/opengear-root.txt`).
- When `users.json` cannot be read, the accounts are written with no users (as Go) and root's line takes the `-root-hash` file's hash, a new random one if there is none: this fails closed. Root's password login is locked until `users.json` is put right, at the serial console too; the ways in are root's SSH key and the factory reset.

---

## 7. Login notice

- Stored in `<state>/notice.txt` (mode 0600, written through a temp file `.notice-*` and rename). It is created with the default text at first start (`notice.Ensure`).
- Limits (`notice.Check`):
  - At most `MaxLen` = 2048 bytes and `MaxLines` = 20 lines.
  - Only printable ASCII (0x20-0x7e), TAB and LF are allowed; CRLF is converted to LF.
  - Trailing spaces and tabs on each line, and trailing blank lines, are removed. The text ends with exactly one `\n`. An all-blank text is stored empty (no notice).
  - Error strings: `the notice is %d bytes, at most 2048`, `the notice has %d lines, at most 20`, `the notice may hold only plain letters, digits, punctuation and spaces (ASCII), tabs and line breaks`.
- Default text (`notice.Default`):
  ```
  NOTICE: This is a private system, for the use of authorized users only.
  Activity on this system is monitored and recorded. By logging in you consent
  to this monitoring. Unauthorized access or use is prohibited and may lead to
  disciplinary action and to civil and criminal penalties.
  ```
- If the file is missing, the default text is used. If it is unreadable or fails the check, the notice is empty.
- Web API: `GET /api/notice` and `PUT /api/notice` (administrators only). The audit line is `login notice changed`.
- Shown in:
  - The web login page, above the form.
  - SSH `Banner /run/con-ng/notice`, before authentication, on both the device-port sshd (`sshd_config_ports`) and the unit's port-22 sshd (`openssh-lean/sshd_config`). `PrintMotd no` is set on both.
  - The serial console's getty shows it before the login prompt (`-f /run/con-ng/issue`), and nothing shows it after the login (there is no `/etc/motd`).
- `console-sync` `login_notice()` (root) runs `con-consoled -state $STATE notice-copy $RUN/notice`.
  - It re-checks the text with `notice.Check`, reading `notice.txt` with `safefile.ReadAlone`, which refuses links, including hard links to other files.
  - The copy is written to `$RUN/notice` (mode 0644, temp file plus rename). If the file cannot be read or fails the check, the copy is empty.
  - It re-copies when `ls -lni` of `notice.txt` differs from `$RUN/notice.stamp`, or a copy is missing.
  - With each copy `console-sync` writes `$RUN/issue` (new file, then `mv`): the notice with `\` and `%` doubled, which BusyBox getty would otherwise read as its own codes.

---

## 8. Activity (audit) log (`console/internal/audit/audit.go`)

- File `<state>/audit.log`, mode 0600, append-only.
  - It is opened and closed on every record; there is no fsync.
  - Rotation: before a write, if the current size plus the new line is greater than 128 KiB (`audit.New(..., audit.Size)`), the file is renamed to `audit.log.1`, replacing the previous `.1`.
  - A second file, `audit.log.keep` (then `audit.log.keep.1`), 128 KiB each, has the lines that sessions and alerts must not push out, once more: logins, and changes to users, rights and settings. `audit.log` has every line. The four files take at most 512 KiB.
  - Each line in the second file is of a kind. Each kind has a share for each 24 h that all users together do not pass (a week of everything at its limit leaves a week of administrators' changes), and a quarter of it is only for the first line of each user. Past a limit lines are counted.
  - The count is one line at the first such line, then after 1, 2, 4 and 8 h more if it grew (`logins not kept one by one so far, in 3 h: 412, the last by bob from 192.0.2.7`), and one for the 24 h at their end or at the stop (`logins not kept one by one in the last 24 h: 900 by bob`).

    | Kind | Share a day | For one |
    |---|---|---|
    | Refused logins | 1.5 KiB | counted by source |
    | Logins of those who are no administrators | 3 KiB | user: 24, those after 16 only from sources without a line that day |
    | Administrators' logins | 2 KiB | the same |
    | Port changes (settings, tags) by one who is no administrator | 1.5 KiB | user and port: 8 |
    | A user's changes of the own password | 0.5 KiB | user: 5 |
    | A defined system's log stopped for the day | 2 KiB | system: 2 (one before midnight, one after) |
    | Anything else | 1 KiB | user: 12 |
    | Changes by an administrator, a reset, a restore | none | none |

    A source is an IPv4 address or an IPv6 /64.
  - No field is longer than 128 bytes (WHO), 256 (FROM) or 1536 (WHAT): it is cut and ends in `...`.
- Line format: `YYYY-MM-DD HH:MM:SS WHO FROM WHAT\n` (UTC).
  - WHO is a user name, or `-` when empty.
  - FROM is an address, or `-` when empty.
  - WHAT is free text.
  - Every field is cleaned: invalid UTF-8 becomes U+FFFD, control characters (< 0x20 and 0x7f) become spaces, runs of whitespace (Go's `unicode.IsSpace`, so U+0085 and U+00A0 too) become one space, and fields are trimmed. A field is therefore one line, but WHO and FROM can hold single inner spaces (`eve root` from `"eve\nroot"`): a reader cannot split the line on spaces alone.
- `Record` also sends the line to the event ring (2000 events, used for mothership). `RecordOnly` skips that.
- Reader (`GET /api/audit[?q=text]`, administrators only): the last 2000 lines (the lines of the second file that `audit.log` no longer has, then `audit.log.1` and `audit.log`), optionally only those containing `q` (case-insensitive), as text/plain.

**Deliberate difference in the C port** (`console-c/src/audit.c`): a symbolic link at the log's path is not followed, and anything but a plain file is not written to (Go's `os.OpenFile` follows links). Rotation and the line are Go's.

**Recorded events** (WHO / WHAT):

| Source | Text |
|---|---|
| service start | `- -` `the service started: N ports on <pattern>` / `N simulated ports` / `no serial ports (none at <path>: see /run/slc-fpga.status)` |
| SSH session (`attach.go`) | `<user> -` `ssh session on port N` and `ssh session on port N ended` |
| SSH password (PAM) | `<user\|?> -` `SSH password from <rhost> accepted\|refused (<how>)` |
| serial console | `<user\|?> -` `password at the serial console accepted\|refused (<how>)`; `logout at the serial console` |
| web login | `<user> <ip>` `web login (<how>)`; refused: `<user\|?>` `web login refused` |
| password change | `changed their password` |
| web terminal | `terminal on port N` |
| port settings | `port N settings: name "X", 9600 8N1, on, SSH 3001, log off false, idle 0 min, device "", 0 alert texts` |
| disconnect | `disconnected <user> (<via>) from port N` |
| find speed | `found port N's speed: B (0: none)` |
| alert ack | `acknowledged K alerts on port N` (recorded without ring copy); the manager also logs `alerts on port N acknowledged by <user> (K)` |
| alert | `- -` `ALERT port N (<label>): <text>` (no ring copy) |
| users | `user NAME created: ROLE, ports all\|[..], watch [..], manage [..], K keys`, `user NAME changed: ...`, `user NAME removed`, `passwords for SSH to the ports: <state>`, `login notice changed` |
| settings | `settings backup downloaded`, `settings restored (N files); the service starts again` |
| network | `network change applied with rollback ...`, `network change <id> confirmed` |
| crypto / AAA | `crypto: ...`, `outside password check: ...` (several wordings) |
| mothership (ignored) | `joined mothership ...`, `left mothership`, `mothership policy: ...`; remote actions as `<user> via mothership` |

---

## 9. Settings layout on disk

**State directory `/var/lib/con-ng/console`** (ext4 on the SD card; owner consoled:console, mode 0700; mounted `sync,dirsync,noatime,nodev,nosuid,noexec` by `console-state`)
- Device layouts (`console-state`, `card-layout`):
  - The new layout uses `/dev/sda2`, mounted at `/var/lib/con-ng`.
  - The old layout uses a loop device over `/dev/sda5` at byte offset 41943040, size 30700 KiB.
  - Filesystem label `con-ng-state` (old labels `slc-ng-state`, `slc16-state` are relabelled).
  - A damaged or foreign state filesystem is never replaced, and the service does not start.
- Files:

| File | Format | Notes |
|---|---|---|
| `users.json` | JSON, see section 6 | 0600 |
| `ports.json` | JSON, see section 3 | 0600 |
| `network.json` | JSON (netcfg, ignored) | 0600; in backups |
| `notice.txt` | text | 0600 |
| `tls-key.pem` | PKCS#8 PEM `PRIVATE KEY` | 0600; created `O_EXCL`; `tls-key.pem.prev` and `tls-cert.pem.prev` hold the pair before the last install |
| `tls-cert.pem` | PEM | 0644 |
| `crypto.json` | JSON (cryptocfg) | in backups |
| `aaa.json` | JSON | root-only secret; modes: `mode` (`off`/`tacacs`/`radius`), `servers` (1-3 `host:port`), `transport` (`""` classic / `tls`), `secret` (1-128 characters), `server_name`, `timeout_s` (0-10, 0 = 3), `ma_optional` |
| `aaa-ca.pem`, `aaa-client.pem` | PEM | in backups |
| `mothership-policy.json` | JSON (mpolicy, ignored) | in backups |
| `audit.log`, `audit.log.1`, `audit.log.keep`, `audit.log.keep.1` | text | not in backups |
| `start-reason` | text | written before a self-restart (`after a settings restore`), read and deleted at the next start |
| `attach.sock`, `pam.sock`, `mothership.sock` | sockets | only when the sockets are not given explicit paths (S70console moves attach and mothership to `$RUN/console/`; `pam.sock` stays here) |
| `mothership.json` | enrolment (ignored) | its presence decides whether con-uplink runs; on the Opengear in `/var/lib/con-ng/uplink`, with the unit's key, certificate and CA |

- Writers use temp file, fsync (where shown above) and rename (`safefile.Rename`). Readers use `safefile.Read` (refuses symlinks and non-regular files, max 16 MiB).
- JSON files for users, ports and AAA are indented with 2 spaces and end with a newline.

**Elsewhere**
- `/run/con-ng/accounts/{passwd,group,shadow,ssh-passwords,keys/<user>}` (generated, bind-mounted over `/etc/accounts`).
- `/run/con-ng/notice` (generated).
- `/run/con-ng/inetd.conf`, `/run/con-ng/ssh-ports` (generated).
- `/run/con-ng/console/{attach.sock,mothership.sock,uplink.json}`; on the Opengear `/run/con-ng/mothership/mothership.sock` and `/run/con-ng/uplink/uplink.json`.
- `/run/con-ng/net-trial`, `/run/con-ng/console.pid`, `/run/con-ng/console-sync.pid`, `/run/con-ng/console.stopped`.
- `/var/lib/con-ng/root.hash`, `/var/lib/con-ng/network.good.json`: root's own files.
- Log card `/mnt/con-ng-logs/port-NN/*.log` and `/mnt/con-ng-settings/settings-YYYYMMDD-HHMMSS.tar.gz`.
  - `console-sync` copies the settings to the card as `settings-<date>.tar.gz` after they have been unchanged for 60 s (`CON_NG_SETTLE`), keeping the newest 20.
  - The settings copy includes `mothership-policy.json`.

**Backup archive** (`console/internal/settings/settings.go`)
- gzip-compressed tar (`archive/tar` regular files, mode 0600, mtime = backup time).
- First entry `con-ng-SETTINGS`:
  ```
  con-ng settings 1
  host <hostname>
  made <RFC3339 UTC time>
  ```
  A reader checks that the content starts with `con-ng settings 1`.
- Then, in this fixed order, each file that exists: `users.json`, `ports.json`, `network.json`, `notice.txt`, `tls-key.pem`, `tls-cert.pem`, `crypto.json`, `aaa.json`, `aaa-ca.pem`, `aaa-client.pem`, `mothership-policy.json`.
- Restore reading (`Read`):
  - Compressed input is limited to 1 MiB (`MaxArchive`), and the tar stream to 4 MiB.
  - A single file may be at most 256 KiB (`MaxFile`).
  - Only regular entries are accepted, only the known names, each at most once.
  - Errors: `not a settings backup (not gzip)`, `... (no manifest)`, `... (empty)`, `"<name>" is not one of the settings`, `"<name>" in the backup is too big`, `"<name>" is in the backup twice`, `"<name>" in the backup is not a plain file`.
- `Prepare` validates every file as the service would load it, before anything is written.
  - Users must load; ports must load for this unit's port count; the notice must pass `Check`; and so on.
  - The certificate and its key must both be present or both absent, and must match.
  - `network.json` gets a fresh random trial id (8 random bytes in hex) so that it is applied on trial and rolled back unless confirmed.
- Web download (`GET /api/settings/backup`, administrators only): `Content-Type: application/gzip`, name `con-ng-settings-<hostname>-<YYYYMMDD-HHMMSS>.tar.gz`.
- Web restore (`POST /api/settings/restore`): body is the archive; response `{"restored": N, "restart": true}`.
  - Each file is written to the state directory with mode 0600 (temp file `.new-*`, rename).
  - After 1 s the service SIGTERMs itself, after writing `start-reason`; S70console starts it again.
- Root-side equivalents: `con-consoled settings-backup OUT` and `settings-restore FILE`.
- **Across makes (SLC and Opengear): a decision first.** The two stores are not the same file: an Opengear `users.json` holds `root` with uid 0 (`-root-is-user`), which the Go store does not load as such (it reads it as an entry from before uids and renumbers it, an ordinary user; the C store with `-root-is-user=false` refuses it), and the C `ports.json` loader refuses a port above 48 (`PATH: port N`, ruling R14), where Go keeps it. A backup made on one make and restored on the other therefore needs rules (what root becomes, which ports are kept) decided by the owner before backup/restore is offered across makes (phase 4).

---

## 10. Limits and constants

| Item | Value |
|---|---|
| Ports (max detected) | 48 (`maxPorts`); sim = 16; per-user lists accept 1..48 |
| Serial devices | `/dev/ttyM0..` counted until the first missing |
| SSH TCP ports by default | 3000 + N (3001..3016 for the 16-port unit; `con-attach -ssh` accepts 3001..3048) |
| Clients per port | 8 (`ErrFull`: `the port already has 8 people attached`) |
| Attach sessions in all (C port only) | 16 (`the unit already has 16 sessions attached`) |
| SSH sessions to the device ports at once | 32 (counted in ssh-gate; a connection beyond that is closed silently); 16 more that have not logged in, 8 for an address, others wait |
| Scrollback | 64 KiB per port |
| Per-client queue | 256 KiB |
| Attach socket write deadline | 30 s; handshake line 64 bytes, read timeout 5 s |
| Attach recheck | 10 s |
| Idle reaper tick | 15 s; idle limit 0 (never) .. 1440 min |
| Break | 300 ms |
| Port log channel | 256 items; bufio 16 KiB; retry after write failure 1 min |
| Port logs total | 512 MB (`-logs-max`), trimmed every 10 min |
| Log read | 1 MiB tail; search 2000 lines; line cut at 4096 bytes |
| Audit log | 128 KiB per file, 4 files; viewer 2000 lines |
| Event ring | 2000 events |
| Users | no explicit count limit; uids 2000 and up; name <= 32 characters |
| User password | 8..128 characters (web minimum 8; hasher max 128 bytes) |
| Login limiter | 5 failures per minute, 30 s lock, 4096 tracked keys |
| Port name | 32 characters |
| Alert texts | 16 per port, 1-64 characters each; same text re-alerts after 1 minute; a line without a newline is held to 1024 bytes |
| Port settings request body | 4096 bytes (`portops.MaxSettings`) |
| Notice | 2048 bytes, 20 lines |
| AAA servers | 3; secret 128 characters |
| Web sessions | 12 hours (`auth.NewSessions(12*time.Hour)`; `maxLife` 24 h) |
| Web connections | 64 total, 16 per IPv4 address or IPv6 /64; at a limit one without a login is closed for the new one |
| Web terminal websocket frame | 64 KiB read limit |
| PAM fields | 400 bytes each; server buffer 1200 |
| sshd `LoginGraceTime` / `MaxAuthTries` / `MaxSessions` | 120 s (the Opengear 45 s) / 3 / 1 |

---

## Could not determine, or noted but not followed up

- The `consoled` and `console` account numbers (101 / 102) come from the `.mk` comment and users table. Which uid sshd's privilege-separation user has was not checked.
- The exact `uid` that the `console` gid takes in `accounts-base/group` is set by the image build and was not read, only that `post-fakeroot.sh` copies the base files and the code looks up the `console` group in them.
- `netcfg` (`network.json`), `cryptocfg` (`crypto.json`) and `mpolicy` file formats were not extracted, as they are outside the requested scope. Only their paths and roles in backup/restore are given.
- Web session cookie format and CSRF specifics (`auth/session.go`) were skimmed only for limits.
- Web handler details for `GET /api/status`, `/api/me` and the tags API were not read.
- `OV/etc/init.d/S50sshd` and `openssh-lean.mk` (how the port-22 sshd is started and which hash algorithms OpenSSH itself supports) were not read.
- Whether `inetd -R 600` rate limiting (BusyBox: at the 600th connection to a port within a minute that port listens again only a minute later at most) applies the same on the target device: with 60, one connection a second closed a port to everybody in the emulated SLC. What a flood may take is ssh-gate's to limit.
- The behaviour of `os/user.LookupId` with the bind-mounted `/etc/accounts` (it reads `/etc/passwd`). A C port should use `getpwuid_r`.
- `con-logcard` (card mount and ready logic) was only seen through its callers. The log card label is `con-ng-logs` according to the `console-sync` comments.
- Test files were not used as a source for behaviour that differs from the code.
