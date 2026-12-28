# The link between a unit and mothership, as the Go code speaks it

Written down for the C version (`console-c/uplink/`). The Go code is the specification:
`console/internal/mship/link`, `uplink`, `ca`, `tlsprofile`, `linkserver`, and `msock` for the
unit's local socket. The vectors in `console-c/tests/fixtures/mship/` are made from it by
`tools/opengear/fixture-gen/mship/`.

## 1. Connection and TLS

The unit calls mothership: TCP, port 7022 unless said. TLS 1.3 only, key exchange
SecP384r1MLKEM1024 only, TLS_AES_256_GCM_SHA384 only, certificates and signatures ML-DSA-87
only, no session tickets. After the handshake the unit checks version, suite, group and the
peer's key type again.

Mothership sends its certificate, then its CA's.

| | join | link |
|---|---|---|
| unit's certificate | none | the one mothership issued |
| CA taken from | the chain (after the leaf): the one whose SHA-256 is the fingerprint typed; it must be an ML-DSA-87 CA | the file kept at join |
| mothership's certificate | signed by that CA, usage serverAuth present, valid now | the same |
| identity | exactly one URI `con-ng:mothership:ID` (pinned at join); none: the certificate must be for the host called; two or an empty one: refused | the pinned ID, whatever the address; with none pinned, as at join, and the ID is pinned after the handshake |

All of this is checked inside the handshake, before the unit sends anything of its own (its
certificate or a join code).

Mothership refuses a unit's certificate with a TLS alert, which in TLS 1.3 the unit reads after
its own handshake is done: bad_certificate (42: removed, or superseded), certificate_expired
(45), unknown_ca (48).

## 2. Join

On a TLS connection without a client certificate, one JSON line each way (at most 64 KiB), then
the connection closes. No yamux.

    {"code":"...","name":"unit-7","csr":"BASE64 of the PKCS #10 DER"}
    {"cert":"BASE64 of the DER","error":""}

The request's CN is the unit's name; its key is ML-DSA-87. The unit checks the certificate: its
own key, a URI `con-ng:unit:ID`, signed by the CA for clientAuth. A 90-day certificate; renewal
from half its life.

Files in the state directory (on the Opengear `/var/lib/con-ng/uplink`), 0600: `mothership-key.pem`, `mothership-cert.pem`,
`mothership-ca.pem`, last `mothership.json` (`address`, `name`, `internet`, `mothership_id`):
the unit is joined while it is there. `mothership-db.json` holds the database, `mothership-tags.json`
the tag database (on the Opengear both 0644, for the console service's account: the directory, 0710,
lets in nobody else). From a renewal until a link with the renewed certificate is up,
`mothership-cert-before.pem` holds the one before. If mothership refuses the renewed one as removed
(alert 42), the unit presents that one, once more: accepted, it is the unit's again (and a renewal is
asked for when due); refused, it is deleted and the unit counts as removed.

A renewed certificate is presented only once a system that may have to take over has it, since
mothership then forgets the one before: on the SLC16 once the console service has its copy, on the
Opengear once con-usb's newest copy of the settings on the internal drive has it (`uplink-copied` in
`/run/con-ng`, the SHA-256 of the certificate file in that copy). Without a drive it is presented at
once; if the copy does not come (a full drive, one that hangs), 14 days before the end of the one before.

## 3. yamux

After the handshake the connection carries hashicorp yamux, version 0. Mothership is the yamux
client (stream ids 1, 3, 5, ...) and opens every stream; the unit only accepts.

    version u8 = 0 | type u8 | flags u16 | stream u32 | length u32        (big-endian)

| type | length | |
|---|---|---|
| 0 data | payload bytes that follow | |
| 1 window update | bytes granted | |
| 2 ping | opaque value | SYN asks; the answer has ACK and the same value |
| 3 go away | 0 normal, 1 protocol error, 2 internal | stream 0 |

Flags: SYN 1, ACK 2, FIN 4, RST 8. Go's side opens a stream with a window update carrying SYN
and expects an ACK on the first frame back. Each direction of a stream starts with a window of
256 KiB; Go grants again once half is free. FIN closes one direction, RST both. Data for a
stream already gone is thrown away. More data than the window, an even or used stream id with
SYN, a wrong version or an unknown type ends the session. Each side pings every 30 s and gives
up after 60 s without the answer; a stream closed on one side only is reset after 30 s.

## 4. Streams

Every stream starts with one JSON line of at most 1024 bytes, within 10 s, answered by `ok\n` or
`refused: REASON\n` (and the stream closed). A stream with a bad line is closed without a word.
Unknown members are ignored.

| type | members | what follows |
|---|---|---|
| `control` | `can` (space-separated: `systems`) | JSON lines both ways, at most 64 KiB each; one per link, within 30 s; a second one is refused as `unknown stream type` |
| `port` | `port`, `user`, `access` (watch, use, manage) | frames |
| `events` | `run`, `from` (both absent: from the oldest) | lines from the unit; one at a time (`busy`) |
| `db` | `kind` (`unit`, `tags`) | only to a unit whose `can` lists `db` |
| other | | refused: `unknown stream type` |

A frame is a kind byte (0 data, 1 break, 2 end with a reason), a 2-byte big-endian length (at
most 16384) and the payload.

### Control messages

Each line is `{"id":N,"op":"...",...}`.

Unit to mothership: `hello` first; `health` every 60 s; `policy` when the policy in force
changes; `renew` with `csr` (the answer: op `cert`, the same id, `cert` or `error`).

`hello` holds `link` 1, `unit` {model, model_id, ports, hardware_revision, fpga, version, bank,
boot_id, name}, `can`, `policy` (all five keys, each with a value), and if set `internet`,
`db_hash`, `tags_hash`, `systems`. Mothership shows `model` as text: this is what tells the make.

`can` words: `control`; `port` (terminals, the port list); `manage` (settings, sessions, alerts);
`db` (databases on their own streams, and the tag database); `events`. A unit without `db` gets its
own database, without tags, in a control message, `{"op":"db","db":{"db":"BASE64","sig":"BASE64"}}`.

The unit's word `restart` is said only while its switch for it is on; when the switch changes, a message `can` gives the
words anew. `systems` is in the hello and in `policy` messages only to a mothership whose control stream's header has
`"can":"systems usb"` (words with a space between; `systems` is the one that counts here); an older one gets both without it. Then `ports`, terminals and events carry the defined systems
(101 to 116) as far as the unit's setting goes. The whole of it: `../superpowers/specs/2026-12-24-mothership-round-design.md`, D 3 to D 5.

Mothership to unit: `db`, `renew-now`, `cert`, and the port requests `ports`, `port-settings`,
`port-set`, `disconnect`, `findspeed`, `ack` with `user`, `level`, `port`, `session`, `seen`,
`settings`. The answer has the request's op and id, and `ok` with `ports`, `port_info`,
`settings` or `found`, or `error`.

### The database

`db` is the exact JSON signed, at most 1 MiB; `sig` is ML-DSA-87 by the CA with the context
string `con-ng unit-db v1`. Taken only when the signature is good, `device` is the ID in the
unit's certificate, and (`generation`, `version`) is higher than the one held (or the same with
another `content_hash`). Its `motherships` say which links to keep; the entry for the pinned
mothership is called at the address the unit joined.

The tag database comes on a `db` stream of kind `tags`: a signed document likewise, with the context
string `con-ng tag-db v1` and no `device`. One stream at a time on the unit, over all its links
(`busy`). After `ok` mothership writes the document's one line; the unit answers `ok` or `refused:
REASON`. A reason that begins with `older `, `bad signature`, `for another device`, `the database is
over 1 MiB`, `unreadable` or `unknown database kind` is final: that document is not sent again.

The Opengear keeps a unit's database whose line is at most 64 KiB and a tag database of at most
160 KiB (116 KiB of JSON: all 1024 tags with ordinary comments, some 110 bytes a tag). A longer one
is refused whole, `unreadable by this unit, which has room for 160 KiB: ...`, in both logs; the one held stays, and so
does the link. It is never trimmed: a shorter list would not be what the CA signed.

`set-port-tags` goes from the unit to its primary: `id`, `user`, `port`, `tags` (ids; none: no
tags); the answer has the same id and op, and `ok` or `error`.

### Events

After `ok`: `{"run":"16 hex digits","first":N,"next":N}`, then the events from `from` if the run
is the same and they are still held, else from the oldest, then each new one:
`{"seq":N,"time":"RFC 3339","kind":"...","port":N,"user":"","from":"","text":"","count":N,"level":""}`,
empty members left out. Kinds: alert, ack, activity, temp, link, service. Text is at most 300
bytes, and mothership reads lines of at most 4096.

## 5. The unit's local socket

On the SLC `/run/con-ng/console/mothership.sock`, mode 0600, for the service's own account only;
on the Opengear `/run/con-ng/mothership/mothership.sock` for `con-uplink`'s account `uplink` only
(the kernel's peer uid); anyone else is closed on. One request line (at most 8 KiB, within 5 s), one
answer line. The console service gives the lower of the level asked and the policy's `ports`,
read from the file at each request and every 2 s during a session. Ops: `ports`, `attach`,
`settings`, `set`, `disconnect`, `findspeed`, `ack`, `events`, `event`, `offers`; on the Opengear also `policy`, which
gives the policy as set (`{"ok":true,"policy":{...}}`, with `error` for a damaged file). After a granted
`attach` the connection carries the frames of section 4; after `events`, the event lines.

The other way, `con-uplink` listens on its own socket (Opengear: `/run/con-ng/uplink/uplink.sock`) for
`{"op":"set-port-tags","port":N,"tags":[...],"user":"..."}`: one connection at a time, a line of at most 4096
bytes, answered `{"ok":true}` or `{"ok":false,"error":"..."}` within 5 s. It answers the console service's
account only, and the service checks that `con-uplink`'s account is the one listening.

## 6. Times and limits

Dial and handshake 30 s; a link's back-off 5 s doubling to 5 min, each ±20 %, starting again only
after a link that stayed up for 60 s; 5 min at once for a removed unit. Looks for a change of
the enrolment and the policy every 10 s. At most 16 terminals over all links, one per person per
port (the older ends with `opened in another tab`), 16 port requests waiting per link. A terminal
ends when mothership takes nothing for 30 s.
