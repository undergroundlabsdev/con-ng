# The mothership link on the Opengear: design

The protocol is in `docs/opengear/mothership-link-protocol.md`. No change on the server.

What the mothership round added since (defined systems, USB consoles, restart, updates, their words on the link):
`2026-12-24-mothership-round-design.md`.

## A process of its own

`con-uplink`, in C, beside `con-consoled`, as on the SLC.

- An ML-DSA-87 signature and a P-384 exchange are long single calls on a 166 MHz ARM without
  FPU (to be measured on the unit). In `con-consoled` they would stop every port meanwhile.
- The code that parses what comes from the network has no serial port, users file or web session
  in its address space, and none in reach either: it has an account of its own (below).
- It runs only while the unit is joined: no RAM otherwise.

One thread on the existing event loop (`src/loop.c`), non-blocking sockets and OpenSSL's
non-blocking calls. A handshake's own computation does stall the other links and terminals through
mothership for its length, never the local ones. Name lookups run on a short-lived thread, since
`getaddrinfo` can wait for many seconds.

## An account of its own

`con-consoled`'s account is as good as root: it owns `users.json`, from which root's password and
SSH keys are made. So `con-uplink`, which faces the network, is not that account but `uplink`
(104), in no other group, with no capabilities and `no_new_privs`. Assume that it is taken over
completely:

| it has | it does not have |
|---|---|
| `/var/lib/con-ng/uplink` (0710 `uplink:console`): the enrolment and the unit's key | anything in `/var/lib/con-ng/console`: users, TLS key, AAA, the policy, the activity log |
| `/run/con-ng/uplink`: the status it shows | the port logs, the serial devices |
| the mothership socket, `/run/con-ng/mothership/mothership.sock` | the attach, PAM and web sockets |
| | `con-consoled`'s process: no signal, no trace |

`con-consoled` holds the policy and decides every right by it, at each request and every 2 s in a
terminal. Its socket admits only the account `uplink` (the kernel's word), whatever is said on it.
`con-uplink` asks it for the policy (`policy`) only to tell mothership. What a policy above `none`
grants, whoever has `con-uplink` has too, under any name it likes: the names in the activity log
are mothership's word.

Root sets its limits before it gives root up: 16 MiB of data, 24 processes and threads, 256
files, `nice` 5, and first to go when memory is short (`oom_score_adj` 600).

- **Join and "over the Internet" from the web UI**: `con-consoled` can neither write the
  enrolment nor become another account. While still root, before it reads any secret, it forks a
  process that becomes `uplink` for good and runs these commands for it (`src/uprun.c`). Its
  answers are numbers, never waited for. It has the same limits, and nothing of the service's
  open: a stopped runner that held the service's output would keep it from starting again.
- **Root does nothing by path in the account's directories**: while root walks one, a directory in
  it can become a link to anywhere. `/usr/lib/con-ng/uplink-files` does what has to be done there:
  it becomes `uplink`, with no group but its own and no capability, and works by descriptors, follows no link, needs no
  more memory for a deep tree than 16 bytes a level, and ends at a time given.
- **Ending its processes** (`uplink-files end`): one `kill(-1, SIGSTOP)` as the account stops them all
  at once and lets no fork come about; then they are listed and killed, but for the service's
  runner, which goes on. Again, until twice none is found. A list alone never catches a process that forks and ends all the time.
- **Whether the unit has joined** is the service's own record, `mothership-joined` in its state
  directory: written after a join (by the service, or `con-consoled joined` for root), removed first by a leave. The account
  can make a `mothership.json`; that starts nothing and nothing is served for it.
- **Leave** asks nothing of the account. The service, or `con-mothership leave`, makes the mark
  `/run/con-ng/mothership/leaving` and removes the record; from then on the service gives `uplink` nothing. Root
  (`S70console uplink`, called by console-sync within 2 s) ends the account's processes, removes all of its files,
  then the mark, and that is when the administrator is answered. It ends within about 30 s whatever is in the way; what could
  not be removed is said (`leaving.failed`) and tried again at the next start.
- **The settings' flash** (2 MiB, shared). A file of the account's has 256 KiB at most; their number has no limit
  in the kernel, so console-sync looks every 10 s or so. Over 512 KiB, over 40 names, or when it could not be looked at three times in a row: root ends
  the processes, has what is not of the enrolment removed, writes an ALERT, and keeps the link down
  (`/run/con-ng/uplink.held`, with the reason, which the Mothership tab shows) until the unit has left and
  joined again or the service is started again. Once: nothing more is done while it is held. With under 256 KiB free and nothing to see in
  the directory, the link is stopped, and held down only if that makes room.
- **A policy that cannot be saved** is in force at once as far as it lowers (a copy in RAM,
  `/run/con-ng/mothership/policy-held.json`) and is said not to be saved. The service tries again after 5 s, then with longer pauses up to a minute; what
  it lowers is then on file. What it raises has to be set again.
- **RAM.** `/tmp` and `/dev/shm` are closed to the account: they get its group, without rights (mode
  1707). A size limit would not do, since con-flash keeps a whole image in `/tmp`. Its status directory is a
  tmpfs of 128 KiB. There is no System V memory in this kernel. What it holds in open files and pipes goes when
  the kernel ends its processes, which come first when memory is short.
- **What `con-uplink` leaves for `con-consoled`** (its status file) is read as a stranger's: a plain
  file with one name, at most 64 KiB.
- **A unit joined before this**: S70console has the enrolment copied to the new directory, makes the
  record, then removes the old files: a power cut in between is made good at the next start.
- **`S70console stop`** ends every process of the account, whatever it is called; `con-reset`
  empties the directory after that. Backups hold the policy and never the enrolment, as before.

`tests/opengear/test_uplink_account.sh` starts all this with S70console and puts a hostile program
in `con-uplink`'s place.

## TLS

OpenSSL 3.5, already in the image for lighttpd and sshd: it has ML-DSA-87, ML-KEM-1024 and the
hybrid SecP384r1MLKEM1024. No new library.

| | |
|---|---|
| `SSL_CTX_set_min/max_proto_version` | TLS 1.3 |
| `SSL_CTX_set1_groups_list` | `SecP384r1MLKEM1024` |
| `SSL_CTX_set_ciphersuites` | `TLS_AES_256_GCM_SHA384` |
| `SSL_CTX_set1_sigalgs_list` | `mldsa87` |
| `SSL_CTX_set_cert_verify_callback` | all of our own check of mothership's chain |

Go's CertificateRequest carries `signature_algorithms_cert` without ML-DSA. Go's client does not
look at it, but OpenSSL then sends no certificate, with no error. The unit cannot have the
motherships in the field changed, and OpenSSL has no setting for it, so `tlsx.c` makes that one
extension's type an unknown one in OpenSSL's message callback (the transcript is taken before it).
After the handshake the unit checks that its certificate went out.
`tests/uplink/test_up_certreq.c` fails if an OpenSSL update breaks this.

The callback for mothership's chain runs inside the handshake, so a wrong CA, fingerprint or ID ends the connection
before the unit's certificate or a join code is sent. After the handshake the negotiated
version, suite, group and key type are checked again.

yamux is written here (accepting side only, about 400 lines): the only C ports are unmaintained.

## Limits

| what | limit |
|---|---|
| yamux frame payload taken | the stream's window; kept in the stream's buffer as it comes |
| streams per link | 32; more are reset |
| received and not yet consumed | 1 MiB per link, 2 MiB over all; past either the stream it is for is reset |
| header line | 1024 bytes, 10 s |
| control line | 64 KiB |
| database | what fits in a control line |
| frame | 16 KiB |
| console service's answer | 64 KiB |
| output waiting for the socket, per link | 64 KiB, then the streams are not read from |

The window granted stays Go's 256 KiB (the protocol has no smaller start), but it is only granted
again as data is consumed, so a stream the console service does not take from cannot grow past it.

A link that cannot have a timer (no memory) would be dead for good: the program ends instead.
S70console starts it again after 5 s, doubling to 60 s while it keeps ending within a minute.

## Cost

Measured: 132 KB of code for ARM (64 KB compressed). On amd64, private memory of 1.9 MB with one
link (OpenSSL's tables and the link's buffers). Not yet measured on the unit. To that comes up to 64 KiB for each terminal that is behind.
`con-consoled`'s event ring holds 512 events instead of the SLC's 2000, about 100 KB when full.

## con-consoled's side

| file | |
|---|---|
| `src/mpolicy.c` | the policy file |
| `src/evring.c` | the event ring, fed by the activity log |
| `src/msockd.c` | the mothership socket |
| `src/web_mship.c` | `/api/mothership*` |
| `src/uprun.c` | the process that runs `con-uplink` for the web UI, as its account |

Edits elsewhere: a tap in `audit.c`; the socket, routes and the word `mothership` in `service.c`;
the flag and the `policy` command in `consoled.c`; the policy in `settings.c`'s backup.

## con-uplink's files

`console-c/uplink/`, apart from `src/` because only this program links OpenSSL: `jskim` (JSON
members as slices), `lnk` (lines, frames, addresses, messages), `yamux`, `tlsx` (OpenSSL), `enrol`
(files, join, leave), `unitinfo`, `run` (links and relays), `main`.

## What the Opengear leaves out, and why

- **The databases** come on `db` streams, as with Go. The unit's own may be 64 KiB, the tag database
  160 KiB (as signed; 116 KiB of JSON). A longer one is refused whole and for good, with the reason in both
  logs; the one held stays. Reasons: a file being replaced is there twice, con-uplink's directory may
  hold 512 KiB and one file 256 KiB, and the unit has 48 MB of memory. The files are 0644 behind the
  directory's 0710, so that con-consoled can read them; it checks them as a stranger's.
- **Tags set on the unit** go con-consoled -> `/run/con-ng/uplink/uplink.sock` -> con-uplink -> mothership;
  each side checks the other's account.
- **No defined systems**: the C service has none; nothing about them is sent.
- **`findspeed`** runs as from the web UI, two at a time for mothership.
- **`ack`** acknowledges; an alert and its acknowledgement are events of their own.

## Tests

Vectors from Go for every parser and message; the C yamux against bytes Go sent; the socket server
on the test loop; parsers fuzzed under ASan and UBSan; and an end-to-end run on the VM against the
real mothership: `tests/opengear/test_mothership_c_e2e.sh`.
