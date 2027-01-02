# con-consoled's web side: the contracts the C port keeps

Extracted from the Go code, its tests and the shared front end (2026-12-13) for the Opengear port's phase 4 (design spec §4.3, §5.3, §5.4, §5.6, §5.7, §6 item 4). Where this note and the code differ, the code is right: fix the note. Where the Go tests and the code differ, the code is right (none found). What the C port (plan 2, `console-c` and the Opengear's lighttpd) does otherwise on purpose is listed, with the ruling for each, in §11.

Abbreviations: `W` = `console/internal/web`, `WT` = `console/internal/webterm/term` (the terminal's shared files), `C1` = `docs/opengear/con-consoled-contracts.md` (plan 1's note, whose sections are cited as C1 §N), `OV` = `br-external/board/con-ng/rootfs-overlay` (the SLC's), `OG` = `br-external/board/opengear-im42xx/rootfs-overlay`, `STATE` = `/var/lib/con-ng/console`, `RUN` = `/run/con-ng`. Cited functions are Go unless marked otherwise. "Probe" marks a fact confirmed by running the Go handler under `go test -overlay` with a throwaway test file outside the tree (no Go file was changed). "(inferred)" marks what was reasoned, not read or run.

Texts are quoted verbatim, Go escapes included: `\n` inside a quoted text is a newline.

---

## 0. What moves where

The Go service is one process: Go's `net/http` terminates TLS on `:443` and serves everything below. In the C design (spec §5.3, §5.7) lighttpd terminates HTTPS and forwards to con-consoled over a Unix socket; con-consoled keeps its own checks of every request. What the Go server does by itself, and which side must now do it:

| Go does | Where | The C side |
|---|---|---|
| TLS 1.3 (1.2 if chosen), the key exchange groups from `crypto.json` re-read at each handshake, AES-GCM suites only (FIPS mode), ALPN `h2`, `http/1.1` | `cmd/con-consoled/main.go` `run`, `cryptocfg.Live.ForClient` | lighttpd, configured from `crypto.json` by root (§5.2) |
| The TLS pair `tls-key.pem` / `tls-cert.pem` in STATE, made at first start (P-256, 10 years), re-read every 5 s (`newCertSource(..., 5*time.Second)`) | `main.go` `loadOrMakeCert` | OG `S60lighttpd` makes it (P-384, §11) and lighttpd loads a copy at its start (§10) |
| 64 connections in all, 16 per address, header 8 KiB, `ReadHeaderTimeout` 10 s, `IdleTimeout` 60 s | `cmd/con-consoled/limits.go` | lighttpd (§8) |
| The client's address (`r.RemoteAddr`) for the login limiter and the activity record | `W/web.go` `login`, `record` | the last element of lighttpd's `X-Forwarded-For` (§2.7, R3) |
| The TLS version and group of this browser's connection (`r.TLS`) for `GET/PUT /api/crypto` | `W/crypto.go` | lighttpd's header `X-Con-Ng-Tls`, by a patch of ours (§5.2) |
| Static files, with the security headers | `W/web.go` `Handler`, `headers` | lighttpd or con-consoled (§1.5) |
| The WebSocket framing (`github.com/coder/websocket` v1.8.15) | `W/web.go` `socket` | con-consoled (`console-c/src/wsproto.c`, `web_term.c`), with lighttpd's `mod_proxy` passing the upgraded connection through (`proxy.header = ( "upgrade" => "enable" )`, ruling R1; not `mod_wstunnel`, §4.1) |

---

## 1. Routes

### 1.1 Dispatch (`W/web.go` `Handler`, Go 1.27 `http.ServeMux`)

- Patterns are Go 1.22 method-and-path patterns. A `GET` pattern also answers `HEAD` (probe: `HEAD /login` 200, no body; `HEAD /api/me` 200).
- `{n}`, `{id}`, `{name}`, `{day}` match one path segment; the handler gets it unescaped (`r.PathValue`). `/port/3/extra` does not match `/port/{n}`.
- **The catch-all** `mux.HandleFunc("/", ...)` has no method, so it takes every request that no other pattern takes, any method: there is **no 405** anywhere (probe: `DELETE /api/ports`, `PATCH /api/ports/1`, `GET /api/ports/1` give the catch-all).
  - Not logged in (`s.user(r)` false): as §2.8 says.
  - Logged in (even a `must_change` user): `404`, `http.NotFound`: `text/plain; charset=utf-8`, body `404 page not found\n`.
- **Non-canonical paths** (`//api/me`, `/api/../api/me`) are redirected by the mux itself before any handler: `307 Temporary Redirect`, `Location` the cleaned path (probe). The security headers are on it (the mux is inside `headers`).
- **Redirect bodies** (`http.Redirect`): for `GET`/`HEAD`, `Content-Type: text/html; charset=utf-8` and the body `<a href="/login">See Other</a>.\n\n` (33 bytes for `/login`, probe); for other methods no body and no `Content-Type`.
- **Plain-text errors** (`http.Error`): `Content-Type: text/plain; charset=utf-8`, `X-Content-Type-Options: nosniff`, body the text plus `\n`.
- **JSON** (`writeJSON`): `Content-Type: application/json` (no charset), Go's `json.Encoder`: compact, one trailing `\n`, `<`, `>`, `&` written `<`, `>`, `&`, U+2028/U+2029 escaped, invalid UTF-8 as U+FFFD; struct fields in declaration order, `map` keys sorted (so `{"host":...,"ports":...,"role":...,"user":...}`). `console-c/src/gojson.h` (`gj_quote`) already writes strings this way.
- **JSON errors** (`fail`): `{"error":"TEXT"}` with the status given.
- **Request JSON** (`decode`/`decodeN`, `W/users.go`): `http.MaxBytesReader` at the route's limit, `json.Decoder` with `DisallowUnknownFields`, one value, then `dec.More()`:
  - over the limit: `413` `{"error":"too large"}`;
  - any other decode error: `400` `{"error":"not a request this takes: ERR"}`, ERR Go's text (`EOF` for an empty body; `json: unknown field "extra"`; `json: cannot unmarshal string into Go struct field .passwords of type bool`, probe);
  - something after the value: `400` `not a request this takes: more after the request`. `dec.More()` is false at end of input and before `]` or `}`, so `{"passwords":true}]` and `{"passwords":true}}` are **taken** (probe, Go stdlib).
  - Member names match fields as Go's v1 decoder does: exactly or case-insensitively (`"NAME"` sets `name`, probe); the last of duplicate members wins; `null` into a pointer field leaves it nil (the same as absent). `gojson.h` (`gj_field`) has these rules.
- **Port numbers in paths** (`hubOf`, `logPort`, `putPort`): `strconv.Atoi`, `1 <= n <= len(s.Hubs)`, and `strconv.Itoa(n)` must equal the segment, so `01`, `+1`, ` 1` are not ports (probe: `PUT /api/ports/01` 404, `GET /port/01` 404).
- `len(s.Hubs)` is the number of ports the service found at start (C1 §3).

### 1.2 Wrappers and the order of checks

Every response passes through `headers` (§2.6). Then, by route:

| Wrapper | Checks, in order | Failure |
|---|---|---|
| `loggedIn` | session valid (§2.2) and proved (§2.8) | §2.8: the loader page, or `303`, `Location: /login` |
| `page` | `loggedIn`; then `must_change` | `303`, `Location: /password` |
| `api` | session valid and proved (§2.8) | `401` text `not logged in` |
| | `must_change` | `403` text `the password must be changed first` |
| `admin` (inside `api`) | method is not `GET` and Origin is not ours (§2.5) | `403` `{"error":"not from the SLC16's own pages"}` |
| | role is not `admin` | `403` `{"error":"only an administrator may manage users"}` (the same text for every admin route) |
| `manage` (inside `api`) | Origin is not ours (every method) | `403` `{"error":"not from the SLC16's own pages"}` |
| | `{n}` not a port | `404` `{"error":"no such port"}` |
| | the user does not manage port n | `403` `{"error":"only someone who manages the port may do that"}` |

"Manage" (C1 §6): administrators manage every port, a user the ports in their `manage` list. "Watch" includes watch-only, use and manage; "use" includes use and manage.

### 1.3 First version: the routes

33 patterns plus the catch-all. "Auth" is the wrapper of §1.2; "Origin" whether the Origin check of §2.5 applies.

| # | Method, path | Auth | Role / right | Origin | Body limit | Handler (`W/`) |
|---|---|---|---|---|---|---|
| 1 | `GET /static/term/` | none | - | - | - | `webterm.Handler()` |
| 2 | `GET /static/` | none | - | - | - | `http.FileServerFS` |
| 3 | `GET /login` | none | - | - | - | `web.go loginPage` |
| 4 | `POST /login` | none | - | yes, first | 4096 (form) | `web.go login` |
| 5 | `POST /logout` | none | - | only when logged in | - | `web.go logout` |
| 6 | `GET /password` | `loggedIn` | - | - | - | `web.go passwordPage` |
| 7 | `POST /password` | `loggedIn` | - | yes | 4096 (form) | `web.go changePassword` |
| 8 | `GET /{$}` (only `/`) | `page` | - | - | - | `web.go ports` |
| 9 | `GET /port/{n}` | `page` | watch n | - | - | `web.go terminal` |
| 10 | `GET /api/ports` | `api` | - | - | - | `web.go portsJSON` |
| 11 | `PUT /api/ports/{n}` | `api` | manage n | yes, first | 4096 | `web.go putPort` |
| 12 | `GET /api/me` | `api` | - | - | - | `web.go me` |
| 13 | `POST /api/ports/{n}/sessions/{id}/disconnect` | `api` + `manage` | manage n | yes | none read | `control.go disconnect` |
| 14 | `GET /api/ports/{n}/logs` | `api` | watch n | - | - | `logs.go logDays` |
| 15 | `GET /api/ports/{n}/logs/{day}` | `api` | watch n | - | - | `logs.go logDay` |
| 16 | `GET /api/network` | `api` + `admin` | admin | - | - | `network.go getNetwork` |
| 17 | `PUT /api/network` | `api` + `admin` | admin | yes | 16 KiB | `network.go putNetwork` |
| 18 | `POST /api/network/confirm` | `api` + `admin` | admin | yes | 16 KiB | `network.go confirmNetwork` |
| 19 | `GET /api/audit` | `api` + `admin` | admin | - | - | `web.go readAudit` |
| 20 | `GET /api/status` | `api` | - | - | - | `status.go status` |
| 21 | `GET /api/settings/backup` | `api` + `admin` | admin | - | - | `settings.go backupSettings` |
| 22 | `POST /api/settings/restore` | `api` + `admin` | admin | yes | 1 MiB (truncated, §6) | `settings.go restoreSettings` |
| 23 | `GET /api/notice` | `api` + `admin` | admin | - | - | `users.go getNotice` |
| 24 | `PUT /api/notice` | `api` + `admin` | admin | yes | 16 KiB | `users.go putNotice` |
| 25 | `GET /api/crypto` | `api` + `admin` | admin | - | - | `crypto.go getCrypto` |
| 26 | `PUT /api/crypto` | `api` + `admin` | admin | yes | 16 KiB | `crypto.go putCrypto` |
| 27 | `GET /api/ssh` | `api` + `admin` | admin | - | - | `users.go getSSH` |
| 28 | `PUT /api/ssh` | `api` + `admin` | admin | yes | 16 KiB | `users.go putSSH` |
| 29 | `GET /api/users` | `api` + `admin` | admin | - | - | `users.go listUsers` |
| 30 | `POST /api/users` | `api` + `admin` | admin | yes | 16 KiB | `users.go createUser` |
| 31 | `PUT /api/users/{name}` | `api` + `admin` | admin | yes | 16 KiB | `users.go changeUser` |
| 32 | `DELETE /api/users/{name}` | `api` + `admin` | admin | yes | none read | `users.go deleteUser` |
| 33 | `GET /ws/port/{n}` | `api` | watch n | yes, after the port checks | 64 KiB a message | `web.go socket` |
| - | any other (`/`) | see §1.1 | - | - | - | catch-all |

No route is rate-limited except the two password checks (`POST /login`, `POST /password`, §2.3). A user may also change the own password at most 5 times within 10 minutes: then `429` and `The password was changed 5 times within 10 minutes. Try again later.`, before the limiter is asked. A wrong current password and a reset by an administrator do not count. There is no per-route limit on API calls.

### 1.4 First version: each route

Store and file names are those of C1 §9; "audit" is the activity record (C1 §8), written with `s.record(r, WHO, WHAT)`, FROM the client address (§2.7).

**`GET /login`** (`loginPage`): a valid session gives `303` to `/`; otherwise `200` with `login.html` (§3), `Error` "" and `Notice` `notice.Read(STATE)`.

**`POST /login`** (`login`):
1. Origin not ours: `403` text `this form must be sent from the SLC16's own login page` (before anything else; probe: `Origin: HTTPS://host` and `https://host/` are refused, the comparison is exact).
2. Body capped at 4096 bytes; `name`, `password` from `r.PostFormValue` (the body only, never the query string; `application/x-www-form-urlencoded`, also `multipart/form-data`). A body over 4096 bytes, or another content type, gives empty fields, so the login fails as a wrong password (probe: `401`, audit `? ... web login refused`).
3. No free password-check place (§2.3): `429` page, Error `The unit is busy. Try again in a moment.`
4. `Limiter.Try(name, addr)` false: `429` page, Error `Too many attempts. Wait half a minute.`
5. `checkLogin` (`W/aaa.go`): the outside check (`aaa.Checker.Login`, 15 s timeout); with AAA off (the first version), `Store.Check` (decoy hash for an unknown name), `how` = `the unit's own password`.
6. Refused: audit WHO = the name if a user of that name exists, else `?` (never the typed text: `TestRefusedNamesRecordedSafely`), WHAT `web login refused`; `401` page, Error `Wrong user name or password.` A wrong password and an unknown name give byte-identical pages (`TestLogin`).
7. Accepted: `Limiter.Success`; new session and cookie (§2.1; on failure `500` text `cannot start a session`); audit `web login (HOW)`; the hand page (§2.8) on to `/password` if `must_change`, else to `/`.
- The page is the login page (`login.html`) with the notice, at the status given, `text/html; charset=utf-8`.

**`POST /logout`** (`logout`): if the request carries a valid session and the Origin is not ours: `403` text `this must be sent from the SLC16's own pages`. Otherwise the cookie's session (if any) is ended, the cookie cleared (`__Host-con-ng=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict`), `303` to `/login`. Without a session no Origin is needed (probe). With a session whose proof (§2.8) is missing the session is not ended; its cookie is cleared only if the Origin is ours. No audit line. An open terminal of that session ends at its next check (§4.5).

**`GET /password`** (`passwordPage`): `200`, `password.html` with `User`, `Must` (`must_change`), `Min` 8, no `Error`.

**`POST /password`** (`changePassword`):
1. Origin not ours: `403` text `this form must be sent from the SLC16's own pages`.
2. Body 4096; fields `current`, `new`, `again`.
3. Password-check place (§2.3): `429`, `The unit is busy. Try again in a moment.`
4. `Limiter.Try(user, addr)`: `429`, `Too many attempts. Wait half a minute.` The try counts as a failure until success, so five typing mistakes in a minute lock the page for 30 s.
5. In order: `new != again`: `400` `The two new passwords are not the same.`; `len(new) < 8` (bytes): `400` `The new password is too short.`; `new == current`: `400` `The new password must not be the current one.`; `Store.Check(user, current)` false (the unit's own password, never AAA): `401` `The current password is wrong.`
6. `Limiter.Success`; `Store.SetPassword(user, new, "")` (clears `must_change`); on error `500` `The password was not changed: ERR` (for a new password over 128 bytes ERR is `the password is too long`, so that case is a 500).
7. Audit `changed their password`; `Sessions.EndUser(user)` (every session of the user); a new session and cookie (on failure `500` text `the password was changed, but a new session could not be started: log in again`); the hand page (§2.8) on to `/`.
- Errors re-render `password.html` at the status given, with `Error` set.

**`GET /`** (`ports`): `console.html` with `User`, `Role`, `Host` (§3), `Enrolled`.

**`GET /port/{n}`** (`terminal`): not a port, or the user may not watch it: `404` `404 page not found` (text). Else `port.html` (§3).

**`GET /api/ports`** (`portsJSON`): `200`, a JSON array of the ports the user may watch, in port order (a user given ports 2 and 5 gets two elements, `n` 2 and 5; `[]` if none). Each element (`portops.Port` plus `tags`):

| Field | Type | Value |
|---|---|---|
| `n` | int | port number from 1 |
| `name` | string | `portcfg` name, "" if none |
| `label` | string | the name, or `port N` |
| `off` | bool | port turned off (hub) |
| `state` | string | hub state: `not open yet`, `open`, `error: ERR`, `off`, `stopped` (C1 §4) |
| `settings` | object | `{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":false}` (the hub's live line) |
| `line` | string | `9600 8N1`, with ` RTS/CTS` when set |
| `cts`, `dsr` | bool | modem inputs |
| `attached` | array | `[{"id":N,"user":"...","via":"web"|"web, watching"|"ssh"|"ssh, watching","since":"2026-12-13T10:00:00Z","idle_s":N}]`, `[]` if none; `since` RFC 3339 UTC, whole seconds; `idle_s` whole seconds since that session typed |
| `bytes_in`, `bytes_out` | uint64 | since the service started |
| `idle_s` | int64 | whole seconds since the device last sent; `-1` never |
| `ssh_off` | bool | |
| `ssh_port` | int | the TCP port SSH to it is (or would be) on: `ssh_port`, or 3000 + n when 0 |
| `log_off` | bool | |
| `alerts` | array of string | `[]` if none |
| `idle_min` | int | 0 never |
| `access` | string | the asker's: `watch`, `use`, `manage` |
| `device` | string | device type key, "" if none |
| `alert` | object | pending alerts `{"count":0,"last":"","at":"0001-01-01T00:00:00Z"}` when none (Go's zero `time.Time`) |
| `tags` | array of int | only while enrolled with a mothership (`omitempty` pointer) |

- Header `Tags-Version` only while enrolled.
- The JS reads `n`, `name`, `label`, `off`, `state`, `settings`, `line`, `dsr`, `attached[].{id,user,via,idle_s}`, `idle_s`, `ssh_off`, `ssh_port`, `log_off`, `alerts`, `idle_min`, `access`, `device`, `alert` (WT `logic.js`, `W/static/console.js`).

**`PUT /api/ports/{n}`** (`putPort`; tests `TestPutPortAsAdmin`, `TestPutPortRefused`, `TestPutPortSSH`, `TestPortIdleSetting`, `TestPortManager`):
1. Origin not ours: `403` `{"error":"not from the SLC16's own pages"}`.
2. Not a port: `404` `{"error":"no such port"}`.
3. Not managed by the user: `403` `{"error":"only someone who manages the port may change it"}` (a different text from `manage`'s).
4. Body: one JSON object of `portcfg.Config`'s fields (C1 §3: `name`, `off`, `line`, `ssh_off`, `ssh_port`, `log_off`, `alerts`, `idle_min`, `device`), `DisallowUnknownFields`, at most 4096 bytes (`portops.MaxSettings`). Over: `413` `{"error":"too large"}`. Other decode error: `400` `{"error":"not port settings: ERR"}` (empty body: `not port settings: EOF`). **Unlike `decode`, nothing after the object is checked**: `{...} {}` is taken (probe). Absent fields are Go zero values, so `line` must be given (else `speed 0 is not one the ports have`).
5. `portcfg.Manager.Set(n, c, user)`: an error is `400` `{"error":"ERR"}` with C1 §3's texts (`speed %d is not one the ports have`, `the name %q: ...`, `TCP port 22 is the unit's own SSH`, `SSH to ports %d and %d would both be on TCP port %d`, `ports %d and %d are both named %q`, ...).
6. Audit `portops.SettingsRecord` (C1 §3).
7. `200` with the port as in the list **but `access` ""** (`portOf` does not fill it; probe). The JS replaces its copy with this until the next poll (`console.js` form submit).
- Writes `STATE/ports.json` (C1 §3); SSH listener changes reach inetd through root's half (C1 §2).
- The front end always sends every field, `alerts` and `device` included (WT `logic.js:131` `configFromForm`), and sends `ssh_port` 0 when it equals 3000 + n.

**`GET /api/me`** (`me`): `200` `{"host":HOSTNAME,"ports":N,"role":"admin"|"user","user":NAME}` (keys sorted). `host` is `os.Hostname()` now (it changes with the network settings), or the `Host` field in tests; `ports` the number of ports found. The JS uses only `host` (`console.js:822`, every 30 s). The spec's capability list (§5.4) is to be added here.

**`POST /api/ports/{n}/sessions/{id}/disconnect`** (`disconnect`; `TestDisconnectSession`): `manage` checks (§1.2); `{id}` by `strconv.ParseUint(.., 10, 64)`, else `404` `{"error":"no such session"}`; `portops.Disconnect` → `Hub.Disconnect(id, user)`; unknown id: `404` `{"error":"no such session on the port (it may have ended)"}` (`hub.ErrNoSession`). Audit `disconnected USER (VIA) from port N`. `200`, the port as in `PUT` (`access` ""). The session gets `[disconnected by USER]` (C1 §2, §4) and, for a web terminal, close code 1008 `disconnected` (§4.4). The body is not read.

**`GET /api/ports/{n}/logs`** (`logDays`): not a port: `404` `{"error":"no such port"}`; not watched: `403` `{"error":"you may not use this port"}`. `200` `{"days":[{"day":"YYYY-MM-DD","bytes":N},...],"enabled":BOOL,"storage":BOOL}` (keys sorted; days newest first; `[]` with no storage). `storage` = the service has a log directory (`-logs`); `enabled` = storage and the port's `log_off` false. A failing directory read: `500` with the error text. Reading rules: C1 §5.

**`GET /api/ports/{n}/logs/{day}[?q=TEXT]`** (`logDay`): the same port checks; no storage: `404` `{"error":"the unit has no log storage"}`; any `portlog.Read` error, the bad day included: `404` `{"error":"ERR"}` (`"<day>" is not a day (YYYY-MM-DD)`, `no log of port N on DAY`); `200` `text/plain; charset=utf-8`, the last 1 MiB in whole lines, or the matching lines (C1 §5). `..%2f..%2fusers.json` reaches the handler as one segment and is refused by the day pattern (`TestPortLogsAPI`).

**`GET /api/audit[?q=TEXT]`** (`readAudit`): `200` `text/plain; charset=utf-8`, `audit.Tail(STATE/audit.log, 2000, q)`: the lines of `audit.log.1` then `audit.log`, those holding `q` (Go `strings.ToLower` on both sides: Unicode lower case, not ASCII only), the last 2000, joined with `\n` plus a final `\n`; "" (empty body) when none. A file that cannot be opened is skipped; `bufio.Scanner` stops reading a file at a line over 64 KiB (inferred from the stdlib default). The `500` path (`fail`) is unreachable: `Tail` never returns an error.

**`GET /api/status`** (`status`; `TestStatus`): any logged-in user. `200`, a JSON object (keys sorted), each key present only if known:

| Key | Type | Source |
|---|---|---|
| `bank` | int | always: `1` if a word of `/proc/cmdline` is exactly `x15.bank=1`, else `2` (SLC only) |
| `uptime` | string | `/proc/uptime` first field, whole seconds: `Nd Nh` if a day or more, else `Nh Nm` if an hour or more, else `Nm` (`3d 4h`, `5h 12m`, `7m`) |
| `temp_c` | float | `/sys/class/hwmon/hwmon*/temp1_input` / 1000 of the hwmon whose `name` is `ad7414` (the SLC's sensor) |
| `mem_used_pct` | int | `/proc/meminfo` `(MemTotal - MemAvailable) * 100 / MemTotal`, integer division, if MemTotal > 0 |
| `logcard` | object | if the service has a log directory and `statfs` on it works with blocks > 0: `{"free_mb":Bavail*Bsize>>20,"free_pct":Bavail*100/Blocks}` |
| `supplies` | object | the power supplies' settled state, only where the kernel has `/sys/firmware/x15/supplies` (SLC only; the Opengear leaves it out): `{"kind":"single","monitored":false,"text":"one supply, not monitored"}`, or `kind` `ac`, `dc` or `inlets` with `"monitored":true` and `"list":[{"name":S,"state":"ok"\|"failed"\|"unstable"\|"unknown"},...]`; the page shows `text` |
| `notes` | array of strings | if offered and `/run/con-ng/status-notes` has text: its lines (at most 8, each cut at 120 bytes), written by root's scripts: which image runs, where the settings are, the internal drive |

**`GET /api/settings/backup`**, **`POST /api/settings/restore`**: §6.

**`GET /api/notice`** (`getNotice`): `200` `{"text":notice.Read(STATE)}` (the default text if there is no file, "" if the file cannot be read safely or fails the check; C1 §7).

**`PUT /api/notice`** (`putNotice`; `TestLoginNotice`): body `{"text":STRING}`; absent or `null`: `400` `{"error":"text: the notice (empty for none)"}`; `notice.Check` error: `400` with C1 §7's texts; `notice.Write` error: `500`. Audit `login notice changed`. `200` `{"text":KEPT}` (the text as kept: CRLF to LF, trailing blanks off, one final newline, "" for blank). Writes `STATE/notice.txt` (C1 §7); root copies it to `RUN/notice` (C1 §7).

**`GET/PUT /api/crypto`**, **`GET/PUT /api/ssh`**, **network**: §5.

**`GET /api/users`** (`listUsers`): `200`, an array sorted by name (`Store.Users`), each `{"name":S,"role":"admin"|"user","ports":[INT...]|null,"watch":[...],"manage":[...],"keys":[S...],"must_change":BOOL}`. `ports` `null` means all ports; `watch`, `manage`, `keys` are `[]` when empty, never `null`. Never the hash (`TestUsersAPI`).

**`POST /api/users`** (`createUser`; `TestUsersAPI`, `TestUsersAPIRefused`, `TestUsersAPIAccessLists`): body `{"name":S,"password":S,"role":S,"ports":null|[INT],"watch":[INT],"manage":[INT],"keys":[S]}`.
- `ports`: absent **or** `null` means all ports (probe: a create without `ports` answers `"ports":null`); `[]` none. `watch`, `manage`: absent or `null` = not given.
- In order: `watch`/`manage` each checked by `auth.CheckPorts` (`there is no port %d` for outside 1..48, `port %d is there twice`): `400`; `len(password) < 8` bytes: `400` `the password is too short (at least 8 characters)`; the name exists: `409` `there is already a user NAME` (unquoted); `Store.Create(name, password, role, ports, keys, mustChange=true)` errors: `400` (`%q cannot be a user name (lower-case letters, digits, _ and -, starting with a letter or _, at most 32)`, `%q is one of the unit's own accounts and cannot be a user`, `unknown role %q`, `there is no port %d`, the key texts of `auth.CleanKey`, `the password is too long`, `there is already a user %q` on a race); then, if `watch` or `manage` was given, `Store.SetAccess`: error `400` `the user was made, but not given the watch and manage ports: ERR`.
- Audit `user NAME created: ROLE, ports P, watch W, manage M, K keys`, P = `all` or Go's `%v` of the list (`[2 5]`), W and M `%v` of the lists (`[]` when empty).
- `201` with the user as in the list (`must_change` true).

**`PUT /api/users/{name}`** (`changeUser`): body any of `{"password":S,"role":S,"ports":null|[INT],"watch":[INT],"manage":[INT],"keys":[S]}`; absent (or `null`, except `ports`) = unchanged; `"ports":null` = all ports.
- The user does not exist: `404` `no user NAME` (unquoted; checked after the body is decoded).
- Checked before anything is changed, in order: password given for oneself: `400` `change your own password on the password page`; password under 8 bytes: `400` `the password is too short (at least 8 characters)`; role neither `admin` nor `user`: `400` `the role is admin or user`; own role set to `user`: `400` `you cannot take the administrator's role from yourself`; `ports` (if given) `CheckPorts`; `watch`/`manage` `CheckPorts`; each key `CleanKey` (C1 §6 texts, e.g. `an SSH key line is the key type, the key, and perhaps a comment`). All `400`.
- Applied in order, stopping at the first error (`400`, the store's text): `SetRole` (`%s is the last administrator and stays one`), `SetPorts`, `SetAccess` (the old list kept for the one not given; texts prefixed `watch: ` / `manage: `), `SetKeys`, `ResetPassword` (sets `must_change`; `the password is too long`). Earlier changes stay when a later one fails (inferred from the code: no rollback).
- Audit `user NAME changed: ` + the parts given, joined by `, `: `role R`, `ports P`, `watch W, manage M`, `K keys`, `password reset`.
- `200` with the user. A password reset ends that user's web sessions lazily (§2.2).

**`DELETE /api/users/{name}`** (`deleteUser`): oneself: `400` `you cannot remove yourself`; unknown: `404` `no user NAME`; `Store.Delete` error: `400` (trimmed text, e.g. `%s is the last administrator and is kept`). Audit `user NAME removed`. `204`, no body. The user's web sessions and terminals end at their next check; SSH sessions through root's half and the attach recheck (C1 §6, §2).
- The Opengear's store has `root` (uid 0) as a user: the C texts for `deluser root` / `role root user` exist (C1 §6); which the web answers for them is for the plan (§9).

**`GET /ws/port/{n}`**: §4.

### 1.5 Static files and the template pages

- `GET /static/...`: `internal/assets` (since 2026-12-23; before, Go's `http.FileServerFS`) over the embedded `W/static` (`app.css`, `console.js`, `favicon.svg`, `logo.svg`, `theme.js`, `ui.js`); `GET /static/term/...` over WT (`terminal.js`, `termtools.js`, `keys.js`, `logic.js`, `term.css`, `vendor/xterm.js`, `vendor/xterm.css`, `vendor/addon-fit.js`, `vendor/README.md`, `vendor/SHA256SUMS`, `vendor/LICENSE.xterm`). The two old paths `/static/terminal.js` etc. are `404` (`TestTerminalFilesFromWebterm`).
- No login needed (`TestNeedsLogin`: the login page needs `app.css`).
- Content types by extension: `.js` `text/javascript; charset=utf-8`, `.css` `text/css; charset=utf-8`, `.svg` `image/svg+xml` (`TestLogo`) (probe).
- Caching (2026-12-23, `internal/assets`, `TestStaticFiles`): the pages name each file with the static files' version, `/static/app.css?v={{.Assets}}` (the templates' `Assets`, which `render` gives every page: the first 16 hex digits of a SHA-256 over every file's path and contents; console-c reads its own from `templates/assets-version`, which the image's build writes). A request whose query is exactly `v=VERSION` gets `Cache-Control: public, max-age=31536000, immutable`; any other (none, another version) `Cache-Control: no-cache`. Every answer has `Vary: Accept-Encoding` and a strong `ETag` from the contents (no `Last-Modified`: embedded files have no time); `If-None-Match` with it is `304`. The `no-store` is still left off under `/static/`; the CSP and `nosniff` are on them (`TestTerminalFilesFromWebterm` requires both).
- gzip: `NAME.gz` beside each `.js`, `.css` and `.svg` file (made by `console/tools/gzassets`, committed) is sent, with `Content-Encoding: gzip` and its own ETag, to a request whose `Accept-Encoding` takes gzip (`gzip`, `x-gzip` or `*` with q above 0); otherwise the file itself. The copies are not served under their own names (`404`). A copy is checked against its file when the files are first read (one that does not hold it is not used), and the copies are part of the version. A file that cannot be read is a `500` with `no-store` and no ETag.
- No ranges (`Accept-Ranges` is not sent), no directory lists, no `index.html` redirect: only files are served; everything else under `/static/` is a `404`.

---

## 2. Sessions and authentication (`console/internal/auth/session.go`, `W/web.go`)

### 2.1 The cookie

- Name `__Host-con-ng` (`cookieName`). Set by `startSession`: `Path=/; HttpOnly; Secure; SameSite=Strict`, no `Domain`, no `Max-Age`/`Expires` (a browser-session cookie). The `__Host-` prefix makes browsers take it only over HTTPS, host-only, `Path=/` (`TestLogin` checks each attribute).
- Value: 32 bytes from `crypto/rand`, lower-case hex (64 characters). A failure of the random source is `500` `cannot start a session`.
- Cleared on logout with `Max-Age=0` (Go writes `MaxAge: -1` as `Max-Age=0`; probe).
- One cookie only. It is not enough by itself: §2.8.

### 2.2 The session table

- In memory only (`auth.Sessions`, a map token → `{user, stamp, seen, began}`); a service restart ends every session. **No cap on the number of sessions** (each login adds one; idle ones are swept at each new login).
- Idle timeout 12 h (`auth.NewSessions(12 * time.Hour)` in `main.go`; tests use 1 h); maximum life 24 h from login however used (`maxLife`). Each valid lookup (`Get`) counts as use (`seen = now`), so every API call and page view slides the idle time. `sweep` (at each `New`) drops idle sessions only.
- `stamp` is the user's password hash at login. `valid(token)` (each request, each terminal check) needs: the session known and fresh, the user still in `users.json` (the store re-reads the file when it changed, C1 §6), and the user's hash equal to the stamp; otherwise the session is ended. So a password changed anywhere (the password page, an administrator's reset, the root command `con-users passwd`), a removed user, or a user removed and made again under the same name, ends every session made before (`TestPasswordChangeEndsOtherSessions`, `TestRemovedUserLosesTerminal`). A role change does not end sessions; roles and rights are read from the store at each request.
- Logout ends that one session; a password change on the password page ends all of the user's sessions (`EndUser`) and starts a new one for this browser.

### 2.3 Login throttling

- **Password-check places** (`hashSlots = 2`, `hashSlot`): at most two password checks at once, for `POST /login` and `POST /password` together (a global atomic counter; SHA-512 crypt costs about a second on the SLC). A third gets `429` and `The unit is busy. Try again in a moment.` (`TestLoginBusy`). The place is taken before the limiter is asked.
- **Limiter** (`auth.Limiter`, C1 §6): keys `p:ADDR\0NAME` and `a:ADDR`; 5 failures within 1 minute lock the key for 30 s; `Try` counts the attempt as failed before the check, `Success` clears both keys; 4096 keys at most (pruning rules: C1 §6). A name alone is never locked. Text `Too many attempts. Wait half a minute.`, `429` (`TestLoginLimit`: the sixth try, even with the right password).
- The web limiter is its own (`main.go` makes one for the web and another for PAM).
- There is no lockout beyond the 30 s and no delay on a failure besides the hash.

### 2.4 The forced password change

A user with `must_change` (the default administrator, a user made or reset by an administrator; on the Opengear, `root`/`default`, spec §5.5) reaches only:
- `GET`/`POST /password`, `POST /logout`, `GET /login` (which sends a logged-in user to `/`, which sends them to `/password`), the static files, and the catch-all (`404` for unknown paths);
- `GET /` and `GET /port/{n}`: `303` to `/password`;
- every `/api/...` and `/ws/port/{n}`: `403` text `the password must be changed first` (`TestDefaultUserMustChangePassword`).
- After a good change `must_change` is cleared and the browser goes to `/` with a new session. The JS sends a `403` from `/api/ports` to `/password` (`console.js:856`).

### 2.5 CSRF: the Origin check

- `sameOrigin(r)`: `r.Header.Get("Origin") == "https://" + r.Host`, exact and case-sensitive. A missing Origin, `null`, `http://` or another host fails (`TestOtherOrigins`). `r.Host` is the request's `Host` header (HTTP/1.1) or `:authority` (HTTP/2), port included if the browser sent one.
- Applied to: `POST /login` (always, first), `POST /logout` (only with a valid session), `POST /password`, `PUT /api/ports/{n}`, every non-`GET` admin route, every `manage` route, and the WebSocket handshake (§4.1). Not to `GET` routes.
- The browser sends `Origin` on same-origin `fetch` with a method other than `GET`/`HEAD` and on form posts. The pages' `Referrer-Policy: same-origin` matters: under `no-referrer` browsers send `Origin: null` with their own forms (comment in `headers`).
- No token, no `Referer` check. `SameSite=Strict` is the second line.
- **Behind lighttpd** the `Host` header must reach con-consoled unchanged (lighttpd's mod_proxy passes it by default; inferred), and con-consoled must not take a scheme from the client: the check is against `https://` literally.

### 2.6 Headers on every response (`headers`)

```
Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'
X-Content-Type-Options: nosniff
Referrer-Policy: same-origin
Cache-Control: no-store          (every path whose first 8 bytes are not "/static/")
X-Frame-Options: DENY
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Origin-Agent-Cluster: ?1
```
- On every response: pages, API, errors, redirects, the catch-all, the WebSocket handshake refusals (`TestHeaders`). `TestHeaders` also checks that the CSP names no other host (`http:`, `https:`, `*`).
- No `Strict-Transport-Security`, no `Permissions-Policy`. The design's HTTP-on-80 redirect is new on the Opengear (Go has no port 80).
- The pages hold no inline script (`TestConsolePage`); `'unsafe-inline'` is for styles only (xterm.js writes its own; `port.html`'s tag chips use `style=`, a later feature).

### 2.7 The client's address

- Go takes it from `r.RemoteAddr` (`net.SplitHostPort`): IPv4 dotted (Go reports an IPv4 client of the dual-stack `:443` listener as plain IPv4), IPv6 without brackets or zone. It is what the limiter counts by (§2.3; an IPv6 address by its /64) and the activity record's FROM (`record`; e.g. `admin 127.0.0.1 web login refused` in `TestAuditRecords`).
- Behind lighttpd on a Unix socket there is no peer address: con-consoled takes the address lighttpd saw, only from lighttpd, and never a value a client wrote into the request. lighttpd **appends** the peer to a client-sent `X-Forwarded-For` (§10 **xff**), so con-consoled takes the **last element** (ruling R3, `http_forwarded_for`), `::ffff:a.b.c.d` written `a.b.c.d`, `-` when there is none or it is not an address. Six logins from one address with six forged values are held off as from one address (`test_e2e.sh` `xff-forged`).

---

### 2.8 The guard: the cookie alone opens nothing (`console/internal/guard`, `W/guard.go`, `console-c/src/guard.c`)

Browsers send a cookie to every port of a name, so a device behind con-ng, on a port of its own, is sent the login's cookie. Therefore a
login has a second secret, the **key** (96 lower-case hex digits), which the pages' first script (`term/guard.js`) keeps in localStorage: that is kept
apart by port. `KEY = HMAC-SHA-384(SECRET, "key\0" + TOKEN)`, SECRET 48 random bytes of this run of the service, so nothing is kept for a session.

- **A session counts only with a proof** of its key, one of: the header `X-Con-Ng-Key: KEY`; the WebSocket subprotocols `con-ng, key.KEY`; a **ticket**.
- **Tickets**: `POST /api/ticket` `{"method":"GET","target":"/port/3?x=1"}` (session proved, our Origin; also with `must_change`) gives
  `{"ticket":"64 HEX"}`. It is the last parameter of an address (`?ticket=` or `&ticket=`), good once, for 30 s, for that session, method and target alone
  (path and query, compared with their `%XX` undone, as lighttpd writes some signs another way; at most 2048 bytes; otherwise `400`). Whatever it comes with uses it up. At most 8 of a session (then its oldest goes) and 64 in all (then the oldest goes of the user who has most). It is taken out of the
  request before any handler or log of ours sees it; lighttpd logs the whole address once when the service is away (`all handlers for ... are down`), where
  the ticket is worth nothing: it needs the cookie, lasts 30 s, and a service started again has a new SECRET. Asking for one counts as use of the session
  on a unit, as every proved request does, not on mothership. A client that can send the header needs no tickets.
- **After a login** (and a changed password) the answer is `200` with the header `X-Con-Ng-Key: KEY` and the **hand page** (`guard/loader.html` with
  `data-guard="take" data-key data-next`): the script keeps the key and goes on to `data-next`. Until this version it was a `303`.
- **Without a session or proof**: `/api/...` and `/ws/...` `401` `not logged in`; any other `GET` or `HEAD` `200` with the **loader page**, the same bytes for
  everybody, whose script asks for a ticket and comes back with it, or goes to `/login`; any other method `303` to `/login`. The two downloads that a page links
  to (`/api/settings/backup`, `/api/recovery/files/{name}`, `/api/ports/{n}/snapshots/{id}`) get the loader page with `401`; its script fetches the file on a click only, so that a device's page cannot have one saved.
- `GET /login` needs a proof to go on to `/`; with the cookie alone it is the login page.
- The activity record has one line for each session whose cookie came to `/api/` or `/ws/` without its key, from 10 s after the login: `the login cookie of NAME came without its key, from
  ADDRESS: refused`. The session goes on.
- mothership has the same with its cookie `__Host-mothership` and the storage name `mothership.key`; a login that waits for its TOTP code has a key too.
- **A program that logs in** takes the header `X-Con-Ng-Key` of the login's answer and sends it with the cookie. From an older version the header is missing: then the cookie alone will do.

## 3. The template pages (`W/templates`, Go `html/template`)

All four are rendered by `render`: `Content-Type: text/html; charset=utf-8`, the status, then the template. `html/template` escapes every value: in text and in quoted attributes `&`, `<`, `>`, `"`, `'`, `+` become `&amp;`, `&lt;`, `&gt;`, `&#34;`, `&#39;`, `&#43;`, and NUL becomes U+FFFD (probe with Go 1.27). A C renderer must escape at least these.

| Page | Variable | Type | Where from | Used at |
|---|---|---|---|---|
| `login.html` | `Notice` | string | `notice.Read(STATE)` (default text if no file, "" if unreadable or invalid) | `{{with .Notice}}<pre class="notice">{{.}}</pre>{{end}}` (line 14; nothing when "") |
| | `Error` | string | "" on `GET`; the texts of §1.4 on a refused `POST` | `{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}` (line 16) |
| `password.html` | `User` | string | the logged-in name | hidden `name` field, `autocomplete="username"` (line 18) |
| | `Must` | bool | the user's `must_change` | the note `You logged in with the default password. Choose a new one to go on.` (line 15); `Back to the ports` link only when false (line 24) |
| | `Min` | int | `MinPassword` = 8 | label `New password (at least 8 characters)`, `minlength="8"` on both new fields (lines 20-21) |
| | `Error` | string | absent on `GET`; §1.4's texts on `POST` | error paragraph (line 17); `autofocus` on the current-password field only when there is no error (line 19) |
| `console.html` | `User` | string | name | `<body ... data-user=...>` (line 20), the header's `who` (line 24) |
| | `Role` | string | `admin` or `user` | `data-role` (line 20); `{{if eq .Role "admin"}}` puts in the Activity / ⚙ Users / ⚙ Settings buttons (line 24), the network trial bar (line 26), and the panels `users`, `activity`, `setup` (lines 97-283) |
| | `Host` | string | `os.Hostname()`, or "" when it equals `con-ng` ignoring case (`TestHeaderLeavesOutTheDefaultName`) | `<title>con-ng · HOST</title>` (only if set, line 6), `<span class="crumb" id="host">` (line 22) |
| | `Enrolled` | bool | `STATE/mothership.json` exists (`tags.go enrolled`, `os.Lstat`); on the Opengear the service's record `STATE/mothership-joined` | the Tags tab and pane (lines 45, 74-82) |
| `port.html` | `N` | int | port number | title, crumb, `data-ws="/ws/port/N"`, `data-port` (lines 6, 21, 25) |
| | `Name` | string | `portcfg.Label`: the name or `port N` | title, crumb, `data-name` |
| | `Settings` | string | the hub's live line, `9600 8N1[ RTS/CTS]` | crumb |
| | `Access` | string | `watch`, `use`, `manage` | `data-access` (`watch` makes the terminal watch-only, `TestPopOutKnowsWatcher`) |
| | `User` | string | name | `data-user` |
| | `Tags` | list | the port's tags while enrolled, else nil | tag chips in the crumb (line 21) |

- `port.html` also carries fixed `data-buttons="break watch view keys dtr" data-who="/api/ports" data-login="/login"` (line 26).
- What `console.js` needs from the page: `data-user`, `data-role` and the presence or absence of the admin elements (it tests `document.getElementById("users")` etc.); the host is refreshed from `/api/me` every 30 s anyway.
- **Static plus `/api/me` would change behaviour the SLC tests pin**: `TestUsersPanelOnlyForAdmins` and `TestNetworkPanelOnlyForAdmins` require that a user's page has no `users`, `users-open`, `activity`, `setup`, `settings-open`, `network`, `net-form` element at all, and `TestHeaderLeavesOutTheDefaultName` that the host is in the HTML. A static `console.html` would need those elements always present and removed by script, which changes the shared front end and those tests. Rendering the five values (`User`, `Role`, `Host`, `Enrolled` = false, and for `port.html` `N`, `Name`, `Settings`, `Access`, `User`) in C keeps the files unforked (inferred: the smaller change).

---

## 4. The terminal WebSocket `GET /ws/port/{n}` (`W/web.go socket`, WT `terminal.js`, `W/static/console.js connect`)

### 4.1 Handshake, in check order

0. The subprotocols: with `con-ng` among them the answer names `con-ng`, never the key (§2.8).
1. `api`: no session or no proof `401` text `not logged in`; `must_change` `403` text `the password must be changed first`.
2. `{n}` not a port: `404` text `404 page not found` (probe).
3. The user may not watch port n: `403` text `you may not use this port`.
4. `watching = !mayUse(user, n)`; via `web` or `web, watching`.
5. Origin not ours: `403` text `not from the SLC16's own pages` (probe: no Origin also refused).
6. The cookie's token is kept for the checks of §4.5.
7. `websocket.Accept(w, r, nil)` (coder/websocket v1.8.15, `accept.go`): plain-text refusals, `http.Error`:
   - not HTTP/1.1 or later: `426` `WebSocket protocol violation: handshake request must be at least HTTP/1.1: "PROTO"`;
   - `Connection` lacks the token `Upgrade` (case-insensitive): `426` `WebSocket protocol violation: Connection header "V" does not contain Upgrade`, with `Connection: Upgrade`, `Upgrade: websocket` set by the library (probe: a plain GET). Go's server writes `Connection: close` in place of the library's `Connection: Upgrade` when the request has `Connection: close`, as every request from lighttpd has (an upgrade comes as `Connection: close, upgrade`, §10 **upgrade**): so behind lighttpd the answer is `426` with `Connection: close` and `Upgrade: websocket`, and so is con-consoled's;
   - `Upgrade` lacks `websocket`: `426` `WebSocket protocol violation: Upgrade header "V" does not contain websocket`;
   - `Sec-WebSocket-Version` not `13`: `400` `unsupported WebSocket protocol version (only 13 is supported): "V"`, with `Sec-WebSocket-Version: 13`;
   - `Sec-WebSocket-Key` missing / twice / not 16 bytes in base64: `400` `WebSocket protocol violation: missing Sec-WebSocket-Key` / `... multiple Sec-WebSocket-Key headers` / `... invalid Sec-WebSocket-Key "K", must be a 16 byte base64 encoded string`;
   - the library's own Origin check (host of `Origin` equal to `r.Host` ignoring case; an absent Origin passes, but step 5 already refused that): `403`.
   - Then `101` with `Upgrade: websocket`, `Connection: Upgrade`, `Sec-WebSocket-Accept`. **No subprotocol, no compression** (the zero `CompressionMode` is `CompressionDisabled`: `permessage-deflate` is never agreed).
8. Read limit 64 KiB a message (`c.SetReadLimit(64 * 1024)`).
9. `h.Attach(user, via)`; on error the socket, already open, is closed with **1013** (`StatusTryAgainLater`) and the error's text: `this port is turned off`, `the port already has 8 people attached` (probe).
10. Audit `terminal on port N` (no line when it ends, unlike SSH's `... ended`).

**lighttpd passes the upgraded connection through untouched** (`mod_proxy` with `proxy.header = ( "upgrade" => "enable" )`, ruling R1; measured, §10 **upgrade**; `test_e2e.sh` `web-terminal`: the text frame `break` reaches the device as a break, not as letters): the protocol has two frame types (binary bytes, the text frame `break`) and meaningful close codes and reasons. lighttpd's `mod_wstunnel`, which spec §4.3 named before plan 2 corrected it, ends the WebSocket itself and gives the backend the payload as one plain byte stream of one configured frame type, which would lose the `break` frame (it would reach the device as the five letters), the message boundaries and the close reasons (inferred).

### 4.2 Framing

| Direction | Frame | Meaning |
|---|---|---|
| browser → unit | binary | bytes typed (xterm.js `onData`, UTF-8 encoded with `TextEncoder`; `onBinary` bytes as is; paste-slowly lines, §4.3) |
| browser → unit | text `break` (exactly) | send a break (`Hub.SendBreak`, 300 ms, C1 §3) |
| browser → unit | text `dtr` (exactly) | drop DTR (`Hub.DropDTR`, 1 s, C1 §3) |
| browser → unit | any other text | ignored |
| unit → browser | binary | device output, as the hub gives it (`Client.Recv` returns all that waits at once: the first message is the scrollback, up to 64 KiB; later ones up to the 256 KiB queue) |
| unit → browser | text | never (`wsUntil` in `web_test.go` fails on a text frame) |

- There is **no resize, no JSON control message, no watch message**: the device has no terminal size; Watch (👁) is the browser's alone (it stops sending; the server never knows); paste-slowly is the browser sending lines on a timer (`SLCKeys.slowSend`, WT `keys.js`; the switch in the Keys menu and the delay are kept in `localStorage` `slc.pasteSlow` and `slc.pasteDelay`).
- Message boundaries carry no meaning in either direction (inferred: xterm.js writes bytes as they come; the hub queues bytes).
- A watcher's frames (`watching`) are read and dropped, `break` included (`TestWatcherWeb`); the login check of §4.5 still runs on each.
- A binary message is written to the hub whole (`cl.Write(data)`, up to 64 KiB). `hub.ErrNotOpen` is ignored; any other write error ends the handler (the connection is dropped without a close frame, inferred from `defer c.CloseNow()`).
- **The C hub's device queue is sized for writes of at most 4 KiB** (spec §5.6, `HUB_DEVQ_MAX`): the C side must cut a web message into such pieces, as attach does (C1 §2), or bound the message.

### 4.3 Read and write limits, keepalive

- Read: 64 KiB a message; 65536 bytes are taken, 65537 close with **1009** `read limited at 65537 bytes` (probe).
- Write: each device-output message gets 30 s (`context.WithTimeout(ctx, 30*time.Second)`); a timeout or error ends the session (cancel; then the connection is dropped, inferred no close frame). Like attach's stall timer (C1 §2).
- Ping: the server sends none; it answers a client's ping with a pong while it reads (the library; probe: a ping is answered). Browsers send none. Go's `IdleTimeout` does not apply to a hijacked connection, so a quiet terminal stays open indefinitely. **Behind lighttpd an idle limit applies**: lighttpd closes an upgraded connection after 61 s without a read from the browser (§10 **idle-upgraded**), so con-consoled pings each web terminal every 50 s and the browser's pong keeps it open (ruling R7, §11).
- The library waits up to 5 s for the client's close frame after sending its own (`close.go waitCloseHandshake`), 15 s for its goroutines.
- Close reasons over 123 bytes cannot be sent: the library sends 1011 with no reason instead (`close.go bytesErr`). Every reason below is shorter.

### 4.4 Close codes and reasons

| Cause | Code | Reason | Before it, in the stream |
|---|---|---|---|
| Attach refused: port off | 1013 | `this port is turned off` | - |
| Attach refused: 8 attached | 1013 | `the port already has 8 people attached` | - |
| Session no longer valid (logout, password changed, user removed, session expired), at a check or a received frame | 1008 | `logged out` | - |
| May no longer watch the port | 1008 | `you may no longer use this port` | - |
| Was read-write, may now only watch | 1008 | `you may now only watch this port: reconnect` | - |
| Disconnected by a manager | 1008 | `disconnected` | `\r\n[disconnected by USER]\r\n` |
| Idle limit | 1008 | `disconnected: idle` | `\r\n[disconnected: no typing for 10m0s]\r\n` |
| Port turned off while open | 1008 | `this port is turned off` | `\r\n[port turned off by USER]\r\n` (`TestTerminalRefusedWhileOff`) |
| Too slow to read | 1008 | `dropped: not reading the device's output fast enough` | nothing (`push` sets the error without text) |
| Read limit | 1009 | `read limited at 65537 bytes` | - |
| The browser closes | - | the handler detaches the client (`TestTerminal`: presence empties) | - |

- The reasons for hub endings are `err.Error()` of `hub.ErrDisconnected`, `ErrIdle`, `ErrOff`, `ErrTooSlow` (`hub.go` lines 33-43). Whatever was queued is sent before the close.
- The JS shows `disconnected: REASON` (`terminal.js:49`) or `REASON · reconnect` (`console.js:356`), and **`console.js:358` goes to `/login` when the reason is exactly `logged out`**: that string is a contract between the server and the script.

### 4.5 The login check while open

- Every `Recheck` (10 s; tests 50 ms) a goroutine checks, in order: `valid(token)`, then `mayWatch`, then (for a read-write session) `mayUse`; the first failure closes with §4.4's 1008 reason and ends the session (`TestTerminalEndsWhenPortTakenAway`, `TestRemovedUserLosesTerminal`).
- Every received frame also checks `valid(token)` first (`logged out`).
- The token is the cookie of the handshake: logging in again in another tab (a new token) does not keep this one alive.

### 4.6 How it maps onto the hub (C1 §4)

- A web terminal is a hub client like an attach session: `Hub.Attach(user, "web" | "web, watching")`, the scrollback replay, the 256 KiB queue (slow reader dropped), the 8 clients a port shared with SSH, the idle reaper, `Hub.Disconnect` by id, presence in `/api/ports` (`via` `web`, `web, watching`).
- Notices (`[port settings: ...]`, `[port error: ...]`, `[port reopened]`, the speed probe's) arrive as device bytes in binary frames, as for SSH.
- The C attach server's 16-session cap (`ATTACH_MAX_SESSIONS`, C1 §2) does not cover web terminals; spec §5.6 leaves their cap to phase 4. Go has no cap besides the 8 a port.
- The terminal page asks `/api/ports` every 3 s (`terminal.js`, the who-list).

---

## 5. Network, crypto and SSH settings

### 5.1 Network with confirm and rollback (`W/network.go`, `console/internal/netcfg`, OV `usr/lib/con-ng/console-sync`)

**Files**

| File | Writer | Reader | Content |
|---|---|---|---|
| `STATE/network.json` | service (`netcfg.Save`: temp `.network-*`, chmod 0600, write, fsync, rename; indented 2, trailing newline) | service, root | the wanted settings, with `trial` |
| `STATE/network.confirm` | service (`writeFile`: temp `.new-*`, write, fsync, chmod 0600, rename) | root | `ID\n` |
| `RUN/net-trial` (`-net-trial`) | root | service | `ID DEADLINE\n`, DEADLINE in whole seconds on the uptime clock |
| `/var/lib/con-ng/network.good.json` (`-net-good`) | root | service | the confirmed settings |
| `RUN/net/{interfaces,resolv.conf,hostname,ntp,ipv6,syslog,settings.json}` | root via `con-consoled network-files` | root | what the network runs on (`cmd/con-consoled/network.go networkFiles`) |

**JSON** (`netcfg.Config`):
```
{"hostname":S, "eth0":IFACE, "eth1":IFACE, "dns":[S]?, "ntp":[S]?, "syslog":S?, "rollback_minutes":N?, "trial":S?}
IFACE = {"mode":"dhcp"|"static"|"off", "address":S?, "gateway":S?, "v6":""|"auto"|"static"|"off"?, "v6_address":S?, "v6_gateway":S?}
```
`?` = `omitempty`. Defaults (`netcfg.Default`, no file): `{"hostname":"con-ng","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`. `rollback_minutes` 0 means 2.
Plan 3 adds, only on a unit whose offers name them (`netcfg.ValidateFor(offers)`; the SLC names the second, for eth1 only: `dhcp-server-eth1`): the mode `"both"` (offer `net-both`: DHCP and the fixed `address`, no `gateway`) and, on a `static` socket, `"dhcp_server":{"from":S,"to":S}` (offer `dhcp-server`). Their texts: `NAME: "both" is not dhcp, static or off` (not offered), `NAME: DHCP and a fixed address take no gateway (DHCP gives the route)`, `NAME: this unit has no DHCP server`, `NAME: a DHCP server only on a socket with a fixed address`, `NAME: the DHCP server's addresses must be inside PREFIX`, `NAME: the DHCP server's range is the wrong way round`, `NAME: the DHCP server's range holds the socket's own address`, `NAME: the DHCP server's range holds more than 254 addresses` (the order of checks: `ValidateFor`'s doc comment). The Opengear's defaults (no file) are ruling R1's (§11).

**Validation** (`Config.Validate`), first failure wins, texts:
- `the host name %q: letters, digits and '-' (not first or last), in parts joined by '.'` (each label `^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`, total 1..253)
- `the rollback time %d minutes: 2, 4, 6, 8 or 10` (0 allowed)
- per socket, eth0 then eth1: `NAME: IPv6 %q is not auto, static or off`; for `v6` `static`: `NAME: the IPv6 address %q is not an IPv6 address with its prefix, such as 2001:db8::10/64`, `NAME: ADDR cannot be a fixed address (link-local, multicast or loopback)`, `NAME: the IPv6 gateway %q is neither link-local nor another address in PREFIX`; `NAME: %q is not dhcp, static or off`; for `static`: `NAME: the address %q is not an address with its prefix, such as 192.0.2.10/24`, `NAME: only IPv4 addresses`, `NAME: a prefix from /8 to /30`, `NAME: ADDR is the network's own address or its broadcast`, `NAME: PREFIX overlaps the other socket's network`, `NAME: the gateway %q is not another address in PREFIX`
- `at least one socket must be on: with both off nobody could reach the unit` (a socket is on if `mode` is not off or its IPv6 is not off; `v6` "" follows `mode`)
- `one gateway at most`, `at most 3 DNS servers`, `the DNS server %q is not an IPv4 or IPv6 address` (no zone, no IPv4-in-IPv6)
- syslog: `the syslog server %q: an IPv6 address with a port is [address]:port`, `the syslog server %q: the port is 1 to 65535`, `the syslog server %q is not an address or a host name`
- `at most 3 time servers`, `the time server %q is not an address or a host name`

**`GET /api/network`** (`getNetwork`; `TestNetworkAPI`): `200`
```
{"addresses":{"eth0":["192.0.2.10/24",...],"eth1":[]}, "good":CONFIG|null, "trial":{"id":S,"seconds_left":N}|null, "undone":BOOL, "wanted":CONFIG}
```
- `wanted`: `network.json` (`netcfg.Load`; an unreadable or invalid file is `500` with `PATH: ERR`).
- `good`: `network.good.json` if it exists and loads, else `null` (and `netcfg.Default()` stands for it below).
- `trial`: from `RUN/net-trial` when it holds exactly two fields and the second parses; `seconds_left = max(0, DEADLINE - floor(/proc/uptime))`.
- `undone`, and `wanted` replaced by `good` (`netcfg.Running`): when nothing is on trial, `wanted.trial` is set and differs from `good.trial`, and `network.json` was written more than 10 s ago (root undid it). The JS then shows the good settings and `The last change was not confirmed in time and was undone. These are the settings in use.`
- `addresses`: each socket's addresses (`net.InterfaceByName(...).Addrs()`), link-local unicast left out, as `ADDR/BITS` in Go's form; `[]` for a socket that is missing.

**`PUT /api/network`** (`putNetwork`): body a `netcfg.Config` (16 KiB, unknown fields refused; a `trial` sent is overwritten); `Validate` error `400`; `trial` = 8 random bytes in lower-case hex; `netcfg.Save` (`500` on error). Audit `network change applied with rollback ID: host name H, eth0 MODE ADDR, eth1 MODE ADDR, dns %v`. `200` `{"trial_id":ID,"wanted":CONFIG}`. Nothing is applied by the service: root does it (below). `TestNetworkAPIRefused`: nothing is written on a refusal.

**`POST /api/network/confirm`** (`confirmNetwork`): body `{"id":S}`. `409` `{"error":"no network change with that id is on trial"}` unless `RUN/net-trial` reads, `network.json` loads, `id` is non-empty, equals the trial's id, and equals `network.json`'s `trial`. Writes `network.confirm` (`500` on error). Audit `network change ID confirmed`. `200` `{"confirmed":ID}`.

**Root's half** (OV `console-sync`, every 2 s, `network()`):
1. If `RUN/net-trial` exists: if `network.confirm` is a plain file whose first 64 bytes (newline stripped by the shell) are the id, and root's applied copy `RUN/net/settings.json` has that trial, it becomes `network.good.json` and the files are kept for the RAM copy; the trial and the confirm file are removed. Else, once the uptime reaches the deadline, the good settings are applied again (`net_apply network.good.json`), the trial removed, and `ALERT the network change ID was not confirmed in M minutes: undone` logged (warning). Root never writes into STATE.
2. When `network.json`'s checksum changed and it has a trial id not equal to the good one: `net_apply` it; on success write `ID $((uptime + M*60))` to `RUN/net-trial`. M = `rollback_minutes` of **the good settings** (2 if none or not 2/4/6/8/10), never of the change itself.
3. `net_apply`: `con-consoled network-files SRC RUN/net.new` (refused settings change nothing), `ifdown` the sockets whose stanza changed, swap in, IPv6 sysctls, `ifup` those sockets, `hostname -F`, `resolv.conf` when no socket takes DHCP, IPv6 again, syslogd restart if the server changed.
4. `console-sync boot` (at S70console start only): removes the trial, the confirm file and any stray `STATE/network.good.json`, applies the good settings (if any), so a change never confirmed is dropped at a reboot.
- **The Opengear** (plan 3): OG `console-sync` has steps 1, 2 and 4 (`network()`, `boot`), and step 3 is OG `usr/lib/con-ng/net-apply` (`ip`, `udhcpc`, `udhcpd`, `ntpd`, `syslogd -R`; no ifupdown) on the files `con-consoled network-files` makes for it (`console-c/src/netcfg.h`: `eth0`, `eth1` as key=value lines, `udhcpd-ethN.conf`, `resolv.conf`, `hostname`, `ntp`, `syslog`, `settings.json`), which OG `etc/init.d/S40network` also applies at boot (the good settings, or R1's defaults). How it differs from the SLC's: §11, plan 3. `test_e2e.sh` runs it for real in namespaces of the unit's own (eth0 and eth1 as veth pairs).

**Front end** (`console.js` network tab, WT `logic.js netBody/netForm`): always sends `hostname`, `eth0`, `eth1`, `dns`, `ntp`, `syslog` (possibly ""), `rollback_minutes`; polls `GET /api/network` every 5 s for the trial bar `A network change is applied: it is rolled back in M:SS unless confirmed.`; picks the form tab an error is about by regex on the text (`console.js:1223`: `\b(eth0|eth1)\b`, `DNS|name server`, `NTP|time server`).

### 5.2 Crypto (`W/crypto.go`, `console/internal/cryptocfg`)

**`crypto.json`** (STATE; in backups): `{"tls12":BOOL,"tls_groups":[S],"tls_ciphers":[S],"ssh_kex":[S],"ssh_ciphers":[S],"ssh_macs":[S]}`, written by `cryptocfg.Save` (temp `.crypto-*`, 0600 by `CreateTemp`, fsync, rename; lists in catalogue order; indented 2, newline). No file: the defaults. A file without `tls_ciphers`, or with `null` for it (from before 2026-12-24): both ciphers; `[]` is damaged, as an empty list anywhere. A version from before then ignores the member (`encoding/json` and `gjd_unmarshal` alike) and offers both.

**Catalogue** (`cryptocfg.Groups`, `TLSCiphers`, `SSHKex`, `SSHCiphers`, `SSHMACs`; name, pq, note, default):

| List | Choices (strongest first; * = default) |
|---|---|
| `tls_groups` | `SecP384r1MLKEM1024`* (pq, `ML-KEM-1024 with P-384`), `SecP256r1MLKEM768`* (pq, `ML-KEM-768 with P-256`), `X25519MLKEM768`* (pq, `ML-KEM-768 with X25519: what browsers offer`), `P-384`*, `P-256`*, `P-521`* (`classic`) |
| `tls_ciphers` | `AES-256-GCM`* (`AES-256`), `AES-128-GCM`* (`AES-128`) |
| `ssh_kex` | `mlkem768x25519-sha256`* (pq, `ML-KEM-768 with X25519 (OpenSSH 9.9 and later)`), `sntrup761x25519-sha512@openssh.com` (pq, `Streamlined NTRU Prime with X25519 (OpenSSH 9.0 and later)`), `curve25519-sha256`* (`classic`) |
| `ssh_ciphers` | `aes256-ctr`* (`AES-256`), `aes192-ctr` (`AES-192`), `aes128-ctr` (`AES-128`) |
| `ssh_macs` | `hmac-sha2-512-etm@openssh.com` (`HMAC-SHA2-512`), `hmac-sha2-256-etm@openssh.com`* (`HMAC-SHA2-256`), `umac-128-etm@openssh.com` (`UMAC-128`) |

**`GET /api/crypto`**: `200`
```
{"catalog":{"ssh_ciphers":[CHOICE],"ssh_kex":[CHOICE],"ssh_macs":[CHOICE],"tls_ciphers":[CHOICE],"tls_groups":[CHOICE]},
 "config":{"tls12":B,"tls_groups":[..],"tls_ciphers":[..],"ssh_kex":[..],"ssh_ciphers":[..],"ssh_macs":[..]},
 "pq_only":B, "this":{"cipher":S,"ciphers":[S],"group":S,"groups":[S],"version":S}}
CHOICE = {"name":S,"pq":B,"note":S,"default":B}
```
- `config` is `Live.Get()`: the file re-read at most every 5 s when its mtime or size changed; a damaged file keeps the last good choice.
- `this`: from `r.TLS`: `version` `TLS 1.3` / `TLS 1.2` (else `TLS 0x...`), `group` the catalogue name of the negotiated group ("" if not in it), `cipher` that of the suite's cipher; `groups` and `ciphers` what this browser could connect with (`cryptocfg.ClientOf`): the connection's own and, if the listener kept its hello (`Server.Offered`), what that offered; on TLS 1.2 no hybrid group, and only suites for the unit's kind of certificate. All "" and `[]` when `r.TLS` is nil.
- `"not_in_force":S` between `config` and `pq_only`, only while root's half could not put the choice in force (console-sync's words); the page shows it. The Opengear: `RUN/tls-crypto.failed` and `RUN/sshd-crypto.failed`, joined by `; `. The SLC: `RUN/sshd-crypto.failed` alone (its own TLS has every choice at once), and not in `PUT`'s answer on either.

**`PUT /api/crypto`**: body a `cryptocfg.Config` (16 KiB, unknown fields refused).
- `Validate` (`errors.Join`, so several texts joined by `\n`, probe): `LIST: at least one is needed`, `LIST: %q is there twice`, `LIST: %q is not one the unit offers`, LIST being `TLS groups`, `TLS ciphers`, `SSH key exchange`, `SSH ciphers`, `SSH MACs`: `400`. A request without `tls_ciphers` is refused so too (only a file may lack it).
- If `r.TLS` is not nil and the browser could not connect again (`Config.Takes`: its version below the minimum, or none of its `groups` or `ciphers` chosen): `409` `this browser could not connect any more: keep [TLS 1.2, ]one of its groups (G, ..) and one of its ciphers (C, ..), or change from a browser that has the ones chosen`. The offer not known, only what the connection has counts.
- `Live.Set` (`500` on error). Audit `crypto: TLS 1.3|TLS 1.2 and 1.3, groups G1,G2, ciphers C1,C2; SSH kex K1,K2, ciphers C, MACs M` (lists in catalogue order).
- `200` as `GET`, with `Connection: close`: the page's next connection has the new choice.

**Who uses it**
- TLS: Go's server, at each handshake (`Live.ForClient`): `MinVersion` 1.2 if `tls12` else 1.3, max 1.3, `CurvePreferences` the groups, the chosen ciphers' suites, AES-256 first: TLS 1.3 `TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256` (`Config.CipherSuites`, which only the patched Go takes for TLS 1.3), TLS 1.2 `ECDHE-ECDSA/RSA-AES256-GCM-SHA384`, `-AES128-GCM-SHA256`. On the Opengear lighttpd, with `ServerPreference`, must be given these (mapped to OpenSSL's names, spec §5.3) by root when the file changes, and restarted or reloaded (inferred: lighttpd reads its TLS settings at start).
- SSH: root's `ssh_crypto()` (OV `console-sync`): when `ls -lni crypto.json` changed, `con-consoled -state STATE crypto-sshd RUN/sshd-crypto.conf` writes `KexAlgorithms ...\nCiphers ...\nMACs ...\n` (`Config.SSHDLines`; a damaged file gives the defaults and the message `the crypto settings are damaged (ERR): SSH gets the defaults`), `sshd -t` checks the whole configuration with it (a step that fails is tried again as in R4, §11; refused lines are taken back, logged `sshd refused the crypto settings' SSH lines: the ones before are kept`), then port 22's sshd gets `HUP`; the ports' `sshd -i` take it at the next connection. The Opengear (plan 3) has both: `crypto-sshd` and `crypto-lighttpd` are C commands, and OG `console-sync`'s `ssh_crypto` and `tls_crypto` apply them (ruling R4: lighttpd's TLS from `crypto.json`; §11).
- **Behind lighttpd `r.TLS` does not exist**: lighttpd tells it. This project's patch to its `mod_openssl` (`board/opengear-im42xx/patches/lighttpd/0001`) sets, for `/api/crypto` alone, the request header `X-Con-Ng-Tls: VERSION GROUP SUITE GROUPS SUITES` (OpenSSL's names; the last two what the hello offered of the unit's catalogue, by commas; `-` for none; noted when the hello comes, so that a TLS 1.2 session taken up again has it too) and takes a client's own header of that name out of every request (`test_lighttpd.sh` **tls-header**). con-consoled (`cryptocfg_client_of`) then answers and refuses as Go does. Without the header (a lighttpd without the patch) `this` is empty (the JS shows `not known to this unit's web server`) and the guard is ruling R3's (§11): a `409` for a choice that leaves none of the groups browsers offer.

### 5.3 SSH passwords (`W/users.go getSSH/putSSH`)

- `GET /api/ssh`: `200` `{"passwords":BOOL}` (`Store.SSHPasswords()`: true unless `users.json` has `no_ssh_passwords`).
- `PUT /api/ssh`: body `{"passwords":true|false}`; absent or `null`: `400` `passwords: true or false`; a non-bool: `400` `not a request this takes: json: cannot unmarshal string into Go struct field .passwords of type bool` (probe); `Store.SetSSHPasswords` error `500`. Audit `passwords for SSH to the ports: on|off`. `200` `{"passwords":BOOL}` (`TestSSHPasswordsSwitch`).
- Root's half: `users.json` changed → `con-consoled accounts` writes `RUN/accounts/ssh-passwords` (`yes`/`no`); `ssh-gate` reads it per connection; `port22()` writes `RUN/sshd-passwords.conf` and HUPs port 22's sshd (SLC; the Opengear's console-sync has "port 22's password switch", OG header). C1 §2, §6.

---

## 6. Settings backup and restore (`W/settings.go`, `console/internal/settings`)

**`GET /api/settings/backup`** (`backupSettings`; `TestSettingsBackupRestore`): admin only (a user gets `403`).
- `settings.Backup(STATE, hostname, now, buf)` into memory (`500` with the error text on failure), then audit `settings backup downloaded`, then `200` with `Content-Type: application/gzip` and `Content-Disposition: attachment; filename="con-ng-settings-HOST-YYYYMMDD-HHMMSS.tar.gz"` (Go `%q` quoting; the time is local time, `time.Now().Format("20060102-150405")`).
- Archive: gzip (Go's writer: no name, mtime 0, OS byte 255, probe) around a tar written by Go's `archive/tar` (regular entries, mode 0600, `ModTime` the backup time, uid/gid 0, no user/group names; the format Go chooses, USTAR for these names (inferred)).
  1. `con-ng-SETTINGS`: `con-ng settings 1\nhost HOST\nmade RFC3339-UTC\n`.
  2. Then, each only if it exists, in this order: `users.json`, `ports.json`, `network.json`, `notice.txt`, `tls-key.pem`, `tls-cert.pem`, `crypto.json`, `aaa.json`, `aaa-ca.pem`, `aaa-client.pem`, `mothership-policy.json` (`settings.Files`). Each read with `safefile.Read` (no link, plain file, at most 16 MiB); any read error other than "does not exist" fails the backup.
- Not in it: `audit.log*`, sockets, `start-reason`, `mothership.json`, root's files (`network.good.json`, `root.hash`), port logs.

**`POST /api/settings/restore`** (`restoreSettings`): body the archive (the JS sends `Content-Type: application/gzip`; the type is not checked).
1. `settings.Read(http.MaxBytesReader(body, 1 MiB))`. `Read` itself reads at most 1 MiB of compressed input (`io.LimitReader(r, MaxArchive)`) and at most 4 MiB of tar, so a larger upload is cut and fails as a broken archive (`400`), never `413` (inferred from the code; a 2 MiB non-gzip body gives `not a settings backup (not gzip)`, probe).
   - `not a settings backup (not gzip)`: the gzip header does not parse.
   - `not a settings backup: ERR`: a tar error (Go's `archive/tar`/`compress/gzip` texts, e.g. `unexpected EOF` (inferred)).
   - `"NAME" in the backup is not a plain file`: any entry whose type is not regular (Go's reader has already consumed PAX/GNU header entries and turned old-style regular entries into regular ones (inferred)).
   - `"NAME" in the backup is too big`: header size over 256 KiB (`MaxFile`).
   - A read error inside an entry is returned bare (no prefix).
   - The first entry must be named `con-ng-SETTINGS` and start with `con-ng settings 1`: else `not a settings backup (no manifest)`.
   - Then only the known names, exactly (no `./`): `"NAME" is not one of the settings`; each at most once: `"NAME" is in the backup twice`.
   - No entry at all: `not a settings backup (empty)`.
   - The tar end-of-archive ends the reading; what follows (the gzip trailer included) is not read (inferred).
2. `settings.Prepare(files, len(hubs), trialID)` (trial id = 8 random bytes, hex), every check before anything is written; all errors `400`:
   - nothing but the manifest: `the backup holds no settings`;
   - `users.json`: must open as a store (`auth.OpenStore` on a 0600 temp copy): `the users: ERR`;
   - `ports.json`: `portcfg.Load(.., this unit's port count)`: `the port settings: ERR`;
   - `network.json`: `netcfg.Load`: `the network settings: ERR`; then rewritten with `trial` = the new id (indented 2, newline) so that root applies it on trial and undoes it unless confirmed;
   - `notice.txt`: `notice.Check`: `the login notice: ERR`; written as checked;
   - `crypto.json`: `cryptocfg.Load`: `the crypto settings: ERR`;
   - `mothership-policy.json`: `mpolicy.Load`: `the policy for mothership: ERR`;
   - `aaa-ca.pem`: at least one certificate: `the AAA servers' CA: no certificate in it`; `aaa-client.pem`: `tls.X509KeyPair(data, data)`: `the unit's AAA certificate and key: ERR`; `aaa.json`: `aaa.LoadPlain`: `the outside password check: ERR`, and with TLS transport `aaa.Load`: `the outside password check uses TLS: ERR (are its files in the backup?)`;
   - `tls-key.pem` / `tls-cert.pem`: both or neither: `the certificate and its key go together: the backup has one without the other`; `tls.X509KeyPair(cert, key)`: `the certificate and its key: ERR`.
3. Each prepared file, in `settings.Files` order, is written to STATE with `writeFile` (temp `.new-*`, write, fsync, chmod **0600**, rename; `tls-cert.pem` too, though the service makes it 0644). A write error: `500`, and the files written before stay (inferred: no rollback).
   - The users restored get a counter of uids (`next_uid`) no lower than the unit's own, on both units. The SLC also removes `user-rights.json` (what the login servers gave) before it writes them; the Opengear has no such file.
4. Audit `settings restored (N files); the service starts again`. `200` `{"restart":true,"restored":N}`.
5. After 1 s (`Restart`, `main.go`): the service logs `settings restored: starting again`, writes `STATE/start-reason` (`after a settings restore\n`, 0600) and sends itself SIGTERM; S70console's loop starts it again 5 s later (C1 §1). All web sessions end (they are in memory). The JS says `Restored. The service starts again; this page reloads in 10 seconds. Confirm a network change if one is shown.` and reloads after 10 s.
- A backup with users or the outside password check is refused when no user would then be an administrator (`400`, `the users: none of them is an administrator`), on both units; no users at all is the default administrator's start. On the Opengear `root` counts as one. It goes by the users' roles, as the rule for the last administrator does.
- A refused restore changes nothing (`TestSettingsBackupRestore`).
- Root's copies on the SLC's log card (`settings_copy`, C1 §9) are SLC-only; the Opengear's console-sync has no settings copy.
- **The Opengear's first version cannot check what it does not have**: a backup from an SLC may hold `aaa.json`, `aaa-*.pem`, `mothership-policy.json`, and a `users.json`/`ports.json` the two makes read differently (C1 §9 "Across makes"). Whether the C restore validates and keeps, refuses, or skips the later-feature files is for the plan (§9). The certificate check needs OpenSSL (`X509_check_private_key` and PEM parsing) in con-consoled or a helper (inferred). Plan 3 decided both (ruling R5, §11): the later-feature files are skipped and named, and the pair is checked by the image's `openssl` command.

---

## 7. What the front end assumes that the Opengear does not have

For the capability list in `/api/me` (spec §5.4, planner's call). "Hide" = the control the page should drop when the unit does not list the capability. Lines are those of this branch.

| # | Assumption | Where | Opengear first version |
|---|---|---|---|
| 1 | The status line always shows `bank N` (`"bank " + data.bank` without a check: a missing `bank` shows `bank undefined`) | `W/static/console.js:1435`; `W/status.go` (`x15.bank`) | no banks until phase 2; hide or send a bank |
| 2 | The board temperature (`temp_c`, AD7414 hwmon) | `console.js:1437`; `status.go` | omitted when absent: harmless; no sensor known |
| 3 | The log card's free space (`logcard`) whenever the service has a log directory | `console.js:1439`; `status.go` | the Opengear's logs are in RAM (`-logs-max 2`, C1 §5): `log card N% free` would mislead; hide |
| 4 | "the logs will be kept on the PC card" when there is no storage | WT `logic.js` (was `console.js:737`) | done (plan 2 Task 2): the text is `The unit has no log storage: the logs are not kept.` when the unit does not offer `logcard`; the SLC keeps its own |
| 5 | No ports means the FPGA: `This unit has no serial ports: the I/O board did not load. See /run/slc-fpga.status on the unit.` | `console.js:87` | SLC text |
| 6 | The Tags tab, chips and picker; `/api/tags`; `Tags-Version` | `console.js:34-60`, `126-131`, `512-579`, `836-845`, `859`; `templates/console.html:45`, `74-82`; `templates/port.html:21`; WT `logic.js:35-70` | already absent while not enrolled (`Enrolled` false, no `tags` field, no header); nothing to do |
| 7 | Alerts: the ⚠ buttons on tiles, panes and the header, the acknowledge call | `console.js:106`, `162`, `763-818`; `templates/console.html:23` (`#alerts`) | hidden while `alert.count` is 0 (the C side sends the zero `alert`); hide the ack path |
| 8 | Alert texts and the device-type suggestions in the port panel; `/api/devices` fetched at every page load | `templates/console.html:59`, `68-72`; `console.js:609-650`; WT `logic.js:131-153` | later; the fetch's failure is ignored (`console.js:611`), the empty select still sends `device` "" |
| 9 | Find speed (`Speed?` button for managers) | `console.js:189-194`, `319-345` | later; hide |
| 10 | TACACS+ / RADIUS tab, `loadAAA` called whenever the Users panel opens | `templates/console.html:102`, `129-160`; `console.js:1048-1113` (`loadAAA` at 1081 ignores errors) | later; hide the tab |
| 11 | The Mothership tab of Network and its policy | `templates/console.html:183`, `211-241`; `console.js:1230-1330` | later; hide |
| 12 | Network: two sockets `eth0`, `eth1`, eth0 "the top socket"; syslog and NTP fields always sent; the default `{hostname:"con-ng", eth0 dhcp, eth1 off}` | `templates/console.html:183-210`; `console.js:1209`, `1340`; WT `logic.js:256-316` | eth0 has 192.168.0.1/24 **and** DHCP (OG `S40network`), which the form cannot show; NTP/syslog need root's half (absent in OG `console-sync`) |
| 13 | Crypto texts tied to Go and OpenSSH on the SLC: `TLS 1.3 ciphers (FIPS mode, not a setting)`, `Host key: Ed25519 (the only one this SSH server has)`, `Locked out? On the serial console: con-crypto default.` | `templates/console.html:258`, `265`, `270` | lighttpd/OpenSSL and the Opengear's sshd; `con-crypto` is a C command too since 2026-12-24 |
| 14 | Backup texts: `Copies are also kept on the log card whenever the settings change (con-settings on the unit).` | `templates/console.html:279` | SLC only |
| 15 | Role text `administrator (all ports, settings, users; may become the superuser, root, with doas)`; SSH tab `to port 22 for administrators` | `templates/console.html:114`, `127` | on the Opengear root is a user (C1 §6); whether doas exists there was not checked |
| 16 | A port count of 16 when the strip has no tiles (`count()` for the users form's port lists) | `console.js:899` | 48 tiles for an administrator, so only the empty case is wrong |
| 17 | The terminal page's who-list takes port N at index N-1 of `/api/ports` (`(await resp.json())[Number(port) - 1]`) | WT `terminal.js:114` (documented at `terminal.js:14-17`) | wrong for a user given some ports only: the list holds only their ports (§9); same on the SLC |
| 18 | The header's default-name rule (`con-ng` hidden) | WT `logic.js:332`; `W/web.go ports` | fine |
| 19 | Error texts that name the SLC16: `not from the SLC16's own pages`, `this form must be sent from the SLC16's own login page`, `... own pages` | `W/web.go`, `W/users.go`, `W/control.go` | keep verbatim (the Go code is the contract) or change in both (§9) |
| 20 | Close reason `logged out` sends the page to `/login`; error texts choose form tabs by regex (`/alert|text/i`, `/SSH|TCP port|idle/i`; `\b(eth0|eth1)\b`, `DNS|name server`, `NTP|time server`) | `console.js:358`, `587-590`, `1223-1228` | contracts on texts: keep the texts |

---

## 8. Limits and constants

The Go service's; where the C side has a cap of its own (web terminals, sessions, connections from lighttpd, port-log reads, the request head), §11 says so.

| Item | Value | Source |
|---|---|---|
| Form body (`/login`, `/password`) | 4096 bytes; more gives empty fields | `W/web.go` |
| Port settings body | 4096 bytes (`portops.MaxSettings`), `413` | `console/internal/portops` |
| Other JSON bodies (users, ssh, notice, network, confirm, crypto) | 16 KiB (`maxUserBody`), `413` | `W/users.go` |
| AAA certificate bodies (later) | 128 KiB (`pemBody`) | `W/aaa.go` |
| Restore upload | 1 MiB compressed read (cut, not 413); tar 4 MiB; 256 KiB a file | `settings.MaxArchive`, `MaxFile` |
| WebSocket message in | 64 KiB (65536 taken; 65537 closes 1009) | `W/web.go` |
| WebSocket write | 30 s a message | `W/web.go` |
| WebSocket login recheck | 10 s (`Recheck`) | `W/web.go` |
| WebSocket close handshake | up to 5 s for the client's close (library) | coder/websocket `close.go` |
| Clients a port (web and SSH) | 8 | `hub.MaxClients` (C1 §4) |
| Client queue | 256 KiB; scrollback 64 KiB | C1 §4 |
| Password checks at once | 2 (`hashSlots`), `429` | `W/web.go` |
| Login limiter | 5 failures a minute → 30 s; 4096 keys | `auth.Limiter` |
| Minimum password | 8 bytes (`MinPassword`); hasher max 128 bytes | `W/web.go`, C1 §6 |
| Session idle / life | 12 h / 24 h; no count cap | `main.go`, `auth/session.go` |
| Session token | 32 random bytes, 64 hex characters | `auth/session.go` |
| Web connections | 64 in all, 16 per source (IPv4 address or IPv6 /64); at a limit the oldest without a login is closed for the new one | `internal/connlimit`, numbers in `cmd/con-consoled/limits.go` |
| Request header | 8 KiB (`MaxHeaderBytes`); read within 10 s | `limits.go`, `main.go` |
| Keep-alive idle | 60 s | `limits.go` |
| Go memory limit | 48 MiB (`GOMEMLIMIT` via `debug.SetMemoryLimit`) | `limits.go` |
| Shutdown | 2 s for HTTP, then open terminals are cut | `main.go` |
| TLS | 1.3 (1.2 if chosen); groups from `crypto.json`, re-read at most every 5 s; certificate re-read every 5 s | `main.go`, `cryptocfg/live.go` |
| Network rollback | 2, 4, 6, 8, 10 min (default 2), from the good settings; undone counted 10 s after the write | `netcfg`, OV `console-sync` |
| Trial id | 8 random bytes, 16 hex characters | `W/network.go`, `W/settings.go` |
| Root's round | 2 s | OV `console-sync` |
| Restart after restore | 1 s, then S70console's 5 s | `W/settings.go`, C1 §1 |
| Audit view | 2000 lines, both files | `W/web.go`, `audit.Tail` |
| Port log read | 1 MiB; search 2000 lines, 4096 bytes a line | C1 §5 |
| Notice | 2048 bytes, 20 lines | C1 §7 |
| Users | names 32 characters; port lists 1..48 | C1 §6 |
| Port number in a path | canonical decimal, 1 .. ports found | `W/web.go hubOf` |
| Front-end polls | `/api/ports` 2 s; `/api/network` 5 s (admins); `/api/me` 30 s; `/api/status` 30 s; terminal page `/api/ports` 3 s; page reload after restore 10 s | `console.js`, WT `terminal.js` |

---

## 9. Could not determine, or noted but not followed up

**Points the plan must decide (found while extracting)**: decided by plan 2's rulings (§11; R1 the WebSocket through `mod_proxy`, R7 the ping, R3 the address, R6 the caps, R4 the templates rendered in C, R8 the SLC16 texts kept; the TLS pair by S60lighttpd, §10); the crypto, network and backup points by plan 3's (§11, plan 3: R1 and R2 the network model, R3 this browser's TLS, R4 lighttpd's TLS from `crypto.json`, R5 restore across makes and the later-feature files).
- **WebSocket through lighttpd**: mod_wstunnel (spec §4.3) would turn the frames into a byte stream (the `break` text frame, close codes and reasons lost); mod_proxy with the upgrade passed through keeps them, with con-consoled doing the framing (RFC 6455 handshake, masking, fragmentation, ping/pong, close). Not verified against the lighttpd version Buildroot ships.
- **Idle WebSockets behind lighttpd**: neither the Go server nor the browsers ping; lighttpd's own idle limits on a proxied, upgraded connection (`server.max-read-idle`, 60 s by default) may close a quiet terminal. To be measured under qemu; a server ping from con-consoled would be a deliberate difference.
- **The client's address**: Go's limiter and activity record use the peer address. Which header lighttpd sets (`X-Forwarded-For`, appended or replaced, IPv4-mapped form) was not checked.
- **This browser's TLS version and group** (`GET /api/crypto` `this`, the `409` self-lockout guard of `PUT /api/crypto`) have no source behind lighttpd as it comes; since 2026-12-24 a patch of ours tells them (§5.2).
- **lighttpd's TLS settings and certificate**: who turns `crypto.json` into lighttpd's configuration and restarts it, who makes the first `tls-key.pem`/`tls-cert.pem` (Go makes them in the service), and how lighttpd reads a 0600 key owned by consoled (as root at start, inferred). A restored certificate needs a lighttpd restart too.
- **The Opengear's network model**: eth0's stock fixed-address-plus-DHCP cannot be said in `netcfg`; root's network half (trial, rollback, `network-files`, NTP, syslog) is absent from OG `console-sync`.
- **Restore across makes and of later-feature files** (`aaa*`, `mothership-policy.json`): keep, refuse or skip; C1 §9's rules for `root` and ports above 48.
- **Template pages**: render the five values in C, or change the shared HTML/JS and the SLC tests that pin the admin-only elements (§3).
- **Web terminal cap**: Go has only the 8 a port; spec §5.6 wants one for phase 4 (each web terminal can hold a 256 KiB queue).
- **Web writes to the hub**: Go writes up to 64 KiB at once; the C hub's device queue expects pieces of at most 4 KiB.
- **Session count**: Go's table has no cap; on 64 MB a cap (and its refusal text) would be a deliberate difference.
- **Texts naming the SLC16** in the Origin refusals: kept verbatim here.

**Not determined**
- How lighttpd answers what Go's mux does itself (the `307` for unclean paths, the catch-all's `303`/`404` for unknown paths, `HEAD`): which paths lighttpd forwards decides whether these stay con-consoled's. Spec §5.3's list (`/api/...`, `/login`, `/logout`, `/password`, `/ws/port/N`) leaves out `/`, `/port/N` and unknown paths.
- The exact texts after `not a settings backup: ` for broken archives come from Go's `archive/tar` and `compress/gzip`; only the `400` is tested.
- Whether HTTP/2 matters: Go offers `h2`; WebSockets then use HTTP/1.1 (Go's server does not offer RFC 8441 here, inferred). lighttpd's behaviour with h2 and WebSockets was not checked.
- Whether the Opengear has `doas` and the `wheel` rule the role text promises (§7 item 15).
- `GET /api/network`'s `addresses` order is the kernel's (Go's netlink dump, inferred).
- The `aaa`, `mothership`, `tags`, `devices`, `findspeed` and `alerts/ack` handlers were read only for their route, wrapper and not-enrolled answers (table below), not for their bodies.

**Noted, not followed up**
- WT `terminal.js:114`'s who-list index is wrong for a user who has only some ports (on the SLC too): the pop-out window shows another port's people and label. `jstest/terminal.test.js` feeds it a full list, so the test does not see it.
- `PUT /api/ports/{n}` takes trailing data after the object (`{...} {}`), unlike every other JSON route; the C port can copy or tighten it.
- `PUT /api/ports/{n}`, the disconnect and the alert acknowledgement answer the port with `access` "": the JS then treats the port as not managed until the next poll (2 s).
- A new password over 128 bytes on the password page is a `500`, not a `400`.
- The admin wrapper's refusal reads `only an administrator may manage users` on every admin route (network, audit, crypto...).
- `POST /api/users` without `ports` gives the new user every port.
- `changeUser` applies role, ports, access, keys and password one after another; a later failure leaves the earlier changes.
- The activity record has no line when a web terminal ends.
- `audit.Tail`'s search lower-cases with Unicode rules; an ASCII-only C search would differ only for non-ASCII text in the record.
- The test suite run for this note: `go test ./internal/web/ ./internal/auth/ ./internal/netcfg/ ./internal/cryptocfg/ ./internal/settings/ ./internal/notice/ ./internal/webterm/` passes (Go 1.27.4).

**Later features: the routes that must answer as unknown paths on the Opengear's first version**

17 patterns. Go registers them; the C side does not, so they get the catch-all's answer (logged in `404` `404 page not found`, not logged in `303` to `/login`). Today's Go answers, for reference:

| Method, path | Go wrapper | Go's answer on an SLC not enrolled / AAA off |
|---|---|---|
| `POST /api/ports/{n}/findspeed` | `api` + `manage` | runs (`409` `the port's speed is being found already` when busy; `200` `{"best":N,"probes":[{"baud","bytes","readable","sample"}],"line":{...}}`) |
| `POST /api/ports/{n}/alerts/ack` | `api` + `manage` | `200`, the port (body `{"seen":N}` optional, read only if `Content-Length` is not 0) |
| `POST /api/ports/{n}/tags` | `api` + `ifEnrolled` + `manage` | `404` `{"error":"the unit is not enrolled with a mothership"}` (before the Origin check) |
| `GET /api/tags` | `api` | `404` `{"error":"the unit is not enrolled with a mothership"}` |
| `GET /api/devices` | `api` | `200`, the device types `[{"key","label","default":[..],"optional":[..]}]` |
| `GET /api/mothership` | `api` + `admin` | `200` `{"configured":false}` (the C service: with `"enrolled":true,"held":"WHY"` while root keeps the link down) |
| `POST /api/mothership/join` | `api` + `admin` | (con-uplink) |
| `POST /api/mothership/leave` | `api` + `admin` | (con-uplink; the C service: a mark for root's half, which removes the enrolment, `web_mship.h`) |
| `POST /api/mothership/internet` | `api` + `admin` | (con-uplink) |
| `GET /api/mothership/policy` | `api` + `admin` | the policy (the C service: `unsaved`, a text, when the last one set could not be saved) |
| `PUT /api/mothership/policy` | `api` + `admin` | the policy |
| `GET /api/aaa` | `api` + `admin` | `200` `{"ma_optional":false,"mode":"off","secret_set":false,"server_name":"","servers":[],"timeout_s":0,"tls":{...},"transport":""}` |
| `PUT /api/aaa` | `api` + `admin` | |
| `POST /api/aaa/test` | `api` + `admin` | |
| `POST /api/aaa/request` | `api` + `admin` | |
| `PUT /api/aaa/cert` | `api` + `admin` | |
| `PUT /api/aaa/ca` | `api` + `admin` | |

The front end calls `/api/devices` at every page load and `/api/aaa` whenever the Users panel opens; both ignore a failure (`console.js:611`, `1081`). `/api/tags` is asked only when `/api/ports` carries `Tags-Version`. The others are asked only from controls §7 hides.

---

## 10. lighttpd as built (plan 2 Task 1, measured 2026-12-13)

lighttpd 1.4.84 (Buildroot 2026.08.2's), with `mod_openssl` and OpenSSL 3.6.5, nothing else of its optional parts (`BR2_PACKAGE_LIGHTTPD_PAM`, on by default beside Linux-PAM, is turned off). Configuration: OG `etc/lighttpd/lighttpd.conf`; started by OG `etc/init.d/S60lighttpd` (post-build removes the package's own `S50lighttpd`, which would start it before its TLS pair exists). Account `lighttpd`, uid 103, group `lighttpd` 103 (package `con-ng-console-c`; consoled 101, console 102, sshd 100). The shared files are installed under `/usr/share/con-ng/web/{static,term,templates}` from W/static, WT and W/templates.

Every fact below was printed by `tests/opengear/test_lighttpd.sh` (`make opengear-lighttpd` on the build VM): the image's lighttpd under `qemu-arm -cpu ti925t`, the overlay's configuration with only paths, addresses and ports rewritten (127.0.0.1 and ::1, 8443 and 8080), and `tests/opengear/web_probe.py` playing con-consoled on the Unix socket.

**What lighttpd does**
- **TLS pair**: `S60lighttpd` makes `STATE/tls-key.pem` and `tls-cert.pem` when both are missing (`openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 3650 -subj /CN=con-ng`, the image's openssl does it; the certificate is P-384, Go's is P-256), owner `consoled:console`, key 0600, certificate 0644, made in root's `RUN/tls/new` and moved in. It copies them, only regular files with one name each, never through a link, into `RUN/tls/pem` (root 0600, key then certificate) and starts lighttpd, which loads it as root and then runs as `lighttpd`. One missing, a link, a file with two names, a pair that cannot be made, lighttpd refusing to start: lighttpd is not started, the reason is logged (`logger -t web`). A new pair in the state (a restore, `con-cert install`) reaches the running lighttpd without a restart: console-sync runs `S60lighttpd reload` once it has stood still a round, which puts the pair in `RUN/tls/pem` with a newer time, readable by lighttpd's group for 150 s; lighttpd (`ssl.refresh-certs`) looks every 64 s, takes it for new connections, and keeps the pair it has when it cannot use it. A start that cannot use the pair tries `tls-key.pem.prev` and `tls-cert.pem.prev`, which `con-cert install` keeps.
- **lighttpd warns at every start** that "openssl library version is outdated and has reached end-of-life" (OpenSSL 3.6.5: lighttpd 1.4.84 names 3.5 and 4.0 as the ones still patched after 22 Oct 2026). Noted for the owner; no change made here.
- **groups**: TLS 1.3 only; each of `SecP384r1MLKEM1024`, `SecP256r1MLKEM768`, `X25519MLKEM768`, `secp384r1`, `prime256v1`, `secp521r1` connects alone (`openssl s_client -tls1_3 -groups G`, suite `TLS_AES_256_GCM_SHA384`); `X25519` alone, `TLS_CHACHA20_POLY1305_SHA256` and TLS 1.2 are refused, on IPv4 and IPv6; `TLS_AES_128_GCM_SHA256` is taken. OpenSSL 3.6.5 has every configured group: no gap. A default client (the VM's OpenSSL 3.5) gets `X25519MLKEM768`.
- **redirect-80**: `301`, `Location: https://` + host + path + query (`http://…/port/3?x=1` with `Host: con-ng.example` gives `https://con-ng.example/port/3?x=1`), with W §2.6's three headers and `Cache-Control: no-store`; a `POST` is redirected too; nothing reaches con-consoled from port 80.
- **static-headers**: `/static/…` from `/usr/share/con-ng/web/static`, `/static/term/…` from `…/term`, the file's bytes; CSP, `nosniff`, `Referrer-Policy: same-origin`; (since 2026-12-23, not yet run on the build VM) `Vary: Accept-Encoding`, `Cache-Control: no-cache` without the files' version and `public, max-age=31536000, immutable` with it (`/etc/lighttpd/assets.conf`, which the image's build writes), the gzip copy from `…/web/gz/` (same names; assets.conf names each file by its exact path, so lighttpd's own 404 or 301 is never labelled gzip; the build refuses a committed copy that is not its file, and the version covers the copies) with `Content-Encoding: gzip` to an `Accept-Encoding` that begins with `gzip`, `304` to lighttpd's own ETag; types `text/css; charset=utf-8`, `text/javascript; charset=utf-8`, `image/svg+xml` as Go's. lighttpd adds `Accept-Ranges: bytes`, `ETag`, `Last-Modified` and `Server: lighttpd/1.4.84` (Go sends none of the last three). A missing file is lighttpd's own `404` (HTML, not Go's text). `/templates/…` and `/static/../templates/…` are not served from disk: they reach con-consoled.
- **The headers on lighttpd's own answers**: lighttpd sets W §2.6's three headers on every answer (`setenv.set-response-header`, which replaces a header of the same name, so con-consoled's own are not doubled) and `Cache-Control: no-store` on every proxied path; so its own errors carry them too (**own-errors**: con-consoled not there gives lighttpd's `503` with all four).
- **backend-retry**: after a failed connection to the socket lighttpd answers `503` itself for a while: con-consoled was reached again 2.5 s after it was back. A restart of con-consoled (S70console's loop waits 5 s) shows as `503`s for those seconds. At boot S60lighttpd runs before S70console, so S70console starts lighttpd again (`S60lighttpd restart`) once the service's socket is there (a waiter in the background, at most 30 s; `test_overlay.sh` pins it): the first browser after a boot is not given these `503`s.
- **The 17th connection** (`test_e2e.sh` `web-seventeenth`, plan 2 Task 8): con-consoled closes a 17th connection from lighttpd at accept (R6). lighttpd answers **that request** with its own `500` (its log: `connection was dropped after accept() (perhaps the gw process died)`, or `response not received, but request sent` when it had written the request first) and does **not** count it as the backend failing: the next request, as soon as a place was free, reached con-consoled at once (0.0 s, no `503`s in between). So R6's cap costs only the request that meets it, never ~2.5 s of `503` for everyone.
- **proxied-host**: the `Host` header reaches con-consoled unchanged as a browser sends it (`127.0.0.1:8443` → `127.0.0.1:8443`), but lighttpd normalises it: `Con-NG.Example` → `con-ng.example`, `con-ng.example:443` → `con-ng.example` (lower case, the scheme's default port dropped). Browsers send the host in lower case, and without `:443`, in both `Host` and `Origin`, so W §2.5's exact check still holds.
- **backend-head**: what con-consoled gets for `GET /api/me?q=1` (in this order):
  `GET /api/me?q=1 HTTP/1.1`, `Host`, the browser's own headers (`Origin`, `Cookie` unchanged), then lighttpd's `Forwarded: for=127.0.0.1`, `X-Forwarded-For: 127.0.0.1`, `X-Host`, `X-Forwarded-Host`, `X-Forwarded-Proto: https`, and `Connection: close` (always: one request per connection, as Task 3 expects).
- **backend-body** (`server.stream-request-body = 2`, ruling C-31): lighttpd passes a request body on as it comes and reads it from the browser only as fast as con-consoled takes it (16 KiB a read), never whole first. **body-streamed**: a 32768-byte body sent in two parts 2 s apart reached the backend's socket, head first, before the second part was sent; it arrived whole with its `Content-Length: 32768`. A body with `Content-Length` keeps it (`Content-Length: 9` arrives as such, no `Transfer-Encoding`). A chunked body: one that has arrived whole when lighttpd starts the request (a small one sent at once) still reaches con-consoled de-chunked, with `Content-Length` (`5\r\nuser=\r\n4\r\nroot\r\n0\r\n\r\n` arrives as `Content-Length: 9`); one still coming is passed on with `Transfer-Encoding: chunked` and no `Content-Length` (`mod_proxy.c`), which con-consoled refuses `411` (§11). Browsers send `Content-Length` (`fetch` with a string body, forms), so the pages never meet the `411`. With lighttpd's default (0) a body was read whole first and always arrived with `Content-Length`.
- **big-answer** (`server.stream-response-body = 2`, controller's ruling C-23): lighttpd passes con-consoled's answers on as they come and reads from the socket only as fast as the browser takes them; it never holds an answer whole. Measured with a backend answer to a client with a 64 KiB receive buffer that reads nothing for 6 s, then slowly: 1 MiB (a port-log answer's most, §8) and 8 MiB both arrive whole; lighttpd's own memory grows by at most 150 kB and its temporary files by at most 80 kB; of the 8 MiB the backend has written only 4.4 MiB by then (the rest of the way, about 4.3 MiB, is the VM's socket buffers on loopback), so the back-pressure reaches the backend. With lighttpd's default (0) the same backend wrote all 8 MiB at once and lighttpd held 1.6 MiB of it in temporary files (in RAM on the unit) beside what the kernel took. The rest of an answer a browser does not read now waits in con-consoled's connection until lighttpd takes it: 30 s without a byte taken ends the connection (`WEBD_WRITE_MS`, started again by each send that makes progress) and 5 minutes end the answer in all (`WEBD_ANSWER_MS`, ruling C-31: a browser that reads slowly but steadily gets a 1 MiB answer whole); for port-log and activity-view answers (up to 1 MiB) the reader keeps its place meanwhile, so only one is alive at a time (ruling C-25, §11).
- **request-size**: `server.max-request-size = 64` (KiB; controller's ruling C-6), set when lighttpd still read a body whole before it forwarded the request (to RAM, then to its upload folder, `/var/tmp`, in RAM on the unit), and kept with bodies streamed (C-31). A 65536-byte body reaches con-consoled (`Content-Length: 65536`); 65537 bytes get lighttpd's own `413` and con-consoled sees no request at all (the length is checked before anything is passed on); 70000 bytes sent chunked at once got lighttpd's `413` and con-consoled saw nothing (**request-size-chunked**; a chunked body sent slowly would reach con-consoled chunked first and be refused `411`). The largest body of this plan is 16 KiB of JSON; plan 3 raises the limit only inside `$HTTP["url"] == "/api/settings/restore"` (the 1 MiB upload, W §8). con-consoled keeps its own per-route limits (W §8) below this.
- **restore-size** (plan 3, ruling R5): `server.max-request-size = 1100` inside `$HTTP["url"] == "/api/settings/restore"`: 1 126 400 bytes reach con-consoled (`Content-Length: 1126400`), 1 126 401 get lighttpd's `413`; `/api/settings/restorex` with 65 537 bytes still gets lighttpd's `413`. Between 1 MiB and 1100 KiB con-consoled answers its own `413` `{"error":"too large"}` (`test_e2e.sh` **web-backup-restore**).
- **crypto-fragment** (plan 3, ruling R4): lighttpd.conf ends with `include "/run/con-ng/tls/crypto.con[f]"` (a glob that matches nothing is no error in lighttpd 1.4.84, and `:=` replaces the value set before). `con-consoled crypto-lighttpd` writes `ssl.openssl.ssl-conf-cmd := (...)` with `MinProtocol`, `Ciphersuites`, `Options` `ServerPreference` (AES-256 first), the `Groups` in OpenSSL's names and, for TLS 1.2, a `CipherString` of Go's four suites; `lighttpd -tt` takes it beside a running lighttpd and refuses a group OpenSSL lacks (`SSL_CONF_cmd Groups nosuchgroup ... bad value`); started again, lighttpd offers only the groups chosen (P-384 alone: `secp384r1`, X25519MLKEM768 refused; TLS 1.2 with ChaCha20 refused). With no `crypto.json` there is no fragment: lighttpd.conf's own TLS lines are the defaults' (`test_cryptocfg` pins that they match).
- **xff**: lighttpd **appends** the peer to what the client sent: none sent → `127.0.0.1`; `192.0.2.99` sent → `192.0.2.99, 127.0.0.1`; two headers sent → `192.0.2.1, 192.0.2.2, 127.0.0.1` (one header). The last element is always the true peer (R3). Over IPv6 it is `::1` (no brackets); an IPv4 client is plain dotted. The configuration has separate IPv4 and IPv6 listeners and lighttpd makes an IPv6 listener with a named address (`[::]`) IPv6-only (`network.c`), so the `::ffff:a.b.c.d` form should not occur; IPv4 over the IPv6 listener was not probed, and con-consoled still writes `::ffff:a.b.c.d` as `a.b.c.d` (R3). `Forwarded` also carries the client's value first (`for="192.0.2.99", for=127.0.0.1`; IPv6 `for="[::1]"`): con-consoled reads `X-Forwarded-For`'s last element only.
- **unclean-path**: lighttpd cleans the path before it forwards it, and forwards the cleaned one: `//api/me`, `/api/../api/me`, `/api/./me`, `/static/../api/me` all reach con-consoled as `/api/me`; `/port/%33` as `/port/3` (unreserved characters decoded); `/api/me/` stays `/api/me/`. So **behind lighttpd the mux's `307` for unclean paths (W §1.1) does not happen**: the request is answered for the cleaned path. con-consoled keeps the `307` for what it is given (Task 3), which lighttpd's own traffic never triggers.
- **upgrade**: the handshake reaches con-consoled as `GET /ws/echo HTTP/1.1` with `Upgrade: websocket`, `Sec-WebSocket-Key`, `Sec-WebSocket-Version: 13`, `Origin`, lighttpd's forwarding headers, and `Connection: close, upgrade`; con-consoled's `101` (with `Sec-WebSocket-Accept`) reaches the browser, then bytes pass untouched both ways: a masked text frame `break`, a masked 300-byte binary frame, a masked close 1000 arrive byte for byte; con-consoled's own text frames and its close 1008 `logged out` reach the browser intact (R1 holds: `mod_proxy` with `proxy.header = ("upgrade" => "enable")`).
- **idle-upgraded**: a quiet upgraded connection is **closed by lighttpd after 61 s** (`server.max-read-idle`, 60 s, counts reads from the browser). With con-consoled sending a ping every 50 s and the browser answering with a pong (as browsers do), it was still open after 180 s; with the pings unanswered it closed after 61 s. **So R7's ping applies (Task 7)**: con-consoled sends a ping frame every 50 s to each web terminal; the browser's pong is what keeps lighttpd's read side alive. A deliberate difference from Go, which sends none.
- **rss**: with `server.max-connections = 32` (ruling C-26), 32 idle TLS connections add 724 kB to lighttpd's own memory (guest Pss_Dirty below 4 GiB: 3068 → 3792 kB; 23 kB a connection) and 736 kB to the qemu-arm process's VmRSS; they opened in about 1 s and were all held. (With 64, before C-26, the VmRSS grew by 1.5 to 3.6 MB in three runs, qemu's own share included.) What lighttpd takes at its connection bound, with the web terminals streaming and request bodies passing (streamed, C-31), is in spec §5.6 (about 7.6 MiB; 9.1 MiB while it held bodies whole).
- **Socket buffers** (ruling C-28): con-consoled sets `SO_SNDBUF` to 32 KiB on every connection it accepts from lighttpd (`WEBD_SNDBUF`; a web terminal keeps its connection, and so the size); the kernel doubles it for its overhead: `getsockopt` gives 65536, on the build VM under qemu-user too (`test_webd` `replies`). The image's `/etc/sysctl.d/20-con-ng-memory.conf` (applied at boot by S02sysctl) caps every TCP socket's buffers at 64 KiB each way (`net.ipv4.tcp_wmem = 4096 16384 65536`, `net.ipv4.tcp_rmem = 4096 32768 65536`), lighttpd's browser connections and sshd's alike; the kernel would otherwise size them from RAM (about 350 KiB to send at 64 MB). It also sets `net.core.wmem_default = 65536` and `net.core.rmem_default = 65536` (ruling C-30): the other sockets' buffers, unless a program sets its own, such as lighttpd's Unix sockets to con-consoled, where a web terminal's typing waits while con-consoled does not read it.
- **upgrade-inbound** (plan 2 Task 8): a browser sending 8 MiB to a terminal whose backend reads nothing: lighttpd's own memory grows by 12 to 28 kB (two runs); it stops reading the browser, and what was sent waits in the socket buffers (on the VM megabytes; on the unit 64 KiB each, C-28 and C-30). con-consoled stops reading a terminal while its typing waits for the port (8 KiB) or a pong waits to go. These take effect on the unit's kernel only (qemu-user runs on the VM's), so their memory is computed (spec §5.6).
- **Connection limits**: `server.max-connections = 32` (ruling C-26; it was 64, as Go's) holds: a 33rd connection is not served while 32 are open (lighttpd stops accepting: "sockets disabled, connection limit reached", and again when one closes). 32 leaves room for the 16 requests con-consoled takes at once and its 4 web terminals. **No per-address limit**: `mod_evasive` (Go's 16 per address, `evasive.max-conns-per-ip`) is not in lighttpd 1.4.84 (its NEWS removes deprecated modules in 1.4.64 and 1.4.68; no `mod_evasive.c` in the source). The nearest thing it has is a script of one's own for `mod_magnet`, which needs Lua (`BR2_PACKAGE_LIGHTTPD_LUA`), a lighttpd option this plan does not take; core lighttpd has no per-address setting. So one address can take all 32 connections; R6's cap of 16 connections from lighttpd to con-consoled is all lighttpd can open at once, whatever their address. Open for the owner: Lua in the image, or no per-address limit.
- **h2-off**: HTTP/2 is turned off (`server.feature-flags = ( "server.h2proto" => "disable" )`; controller's ruling, 2026-12-13): a client offering ALPN `h2,http/1.1` gets `http/1.1`. So browsers always open the terminal with the HTTP/1.1 upgrade checked above, never over HTTP/2 (RFC 8441, which lighttpd would turn into an HTTP/1.1 upgrade with a fixed `Sec-WebSocket-Key`, per its source, and which no test could reach). A deliberate difference from Go, which offers `h2`.
- **Other defaults kept**: request header 8 KiB (`server.max-request-field-size`, as Go's), keep-alive idle 5 s, read idle 60 s (above).

**What con-consoled can rely on, and what it must not**
- It listens on `/run/con-ng/web/web.sock` (con-consoled `-web-socket`; the templates from `-web-files`, `/usr/share/con-ng/web`), 0666; the folder `/run/con-ng/web` is made by S70console `consoled:lighttpd 0750`, and is what keeps everyone else out.
- Every request arrives as one HTTP/1.1 request with `Connection: close`, a cleaned path, a lower-case `Host`, a body with `Content-Length` (a chunked body only when the browser sent one chunked and it was still coming, C-31: refused `411`; browsers do not send them), and `X-Forwarded-For` whose last element is the client's address (IPv4 dotted, IPv6 without brackets).
- Everything else lighttpd adds (`Forwarded`, `X-Host`, `X-Forwarded-Host`, `X-Forwarded-Proto`, the earlier elements of `X-Forwarded-For`) is not to be trusted or used: the earlier elements and the first `for=` of `Forwarded` are the browser's own words.

---

## 11. The C port's deliberate differences from Go

What con-consoled's web side (`console-c`, plan 2) and the Opengear's lighttpd do otherwise than the Go service, on purpose, each with the ruling that made it: R1-R9 are the plan's rulings (`docs/superpowers/plans/2026-12-13-opengear-web-core.md`), C-n the controller's (its progress notes), "Task n" a difference the task's own work found and the review accepted. Everything not listed here keeps §§1-4 byte for byte. The SLC's Go service is unchanged by all of them.

**In front: lighttpd (§10)**
- **R1**: the WebSocket goes through `mod_proxy` with the upgrade passed through; con-consoled does the framing. Not a difference a browser sees.
- **TLS** (a setting since plan 3, ruling R4 below; these are its defaults): TLS 1.3 only, `TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256`, the SLC's default groups in OpenSSL's names; the certificate S60lighttpd makes is **P-384** (Go makes P-256; the crypto rule, P-384 and above). lighttpd loads the pair at its start: a new pair needs `S60lighttpd restart` (Go re-reads it every 5 s).
- **C-4**: HTTP/2 off (Go offers `h2`): the terminal always comes as the HTTP/1.1 upgrade.
- **C-5**: no per-address connection limit (Go: 16 an address); lighttpd 1.4.84 has no such setting.
- **C-26**: 32 connections in all (Go: 64), for memory (spec §5.6); a 33rd waits until one closes.
- **C-28**: at most 4 web terminals at once (R6's 8 halved; the caps below), for memory.
- **C-28**: TCP socket buffers of at most 64 KiB each way (the image's sysctl.d), for lighttpd's TLS connections and sshd's alike; Go's server runs with the kernel's sizes.
- **C-30**: 64 KiB default buffers for the other sockets (`net.core.wmem_default`, `rmem_default`), lighttpd's Unix sockets to con-consoled among them.
- **C-6**: request bodies over 64 KiB get lighttpd's own `413` before con-consoled sees anything (plan 3's R5 raises it to 1100 KiB only for `/api/settings/restore`).
- **C-31**: request bodies are streamed (`server.stream-request-body = 2`, §10 **backend-body**): lighttpd holds a body only in passing, not whole; a chunked body still coming when the request starts reaches con-consoled chunked and is refused `411` (Go takes chunked bodies; browsers send `Content-Length`).
- **C-23**: answers are streamed with back-pressure (`server.stream-response-body = 2`, §10 **big-answer**); not a difference a browser sees, but where a slow browser's answer waits (in con-consoled: the write deadline below, C-31).
- **Static files** are lighttpd's: a missing file is lighttpd's `404` page (HTML), and lighttpd adds `Accept-Ranges`, `ETag`, `Last-Modified` and `Server`.
- **Unclean paths** are cleaned by lighttpd before they reach con-consoled: the mux's `307` (§1.1) does not happen behind it (con-consoled keeps it for what it is given).
- **lighttpd's own errors**: con-consoled not there: `503`; a 17th connection closed at accept: `500` for that request (§10). Both with W §2.6's headers and `no-store`.
- **R3**: the client's address is the last element of `X-Forwarded-For` (`::ffff:a.b.c.d` written `a.b.c.d`; `-` when absent or not an address; Task 3: anything that is not an address is `-` too).
- **R7**: con-consoled pings each web terminal every 50 s (Go sends none), because lighttpd closes an upgraded connection after 61 s without a read from the browser. A pong is waited for 30 s (Task 7; Go's library gives its own close handshake 5 s).

**Caps of the C side** (memory, spec §5.6; Go has none of these)
- **R6, web terminals**: at most 4 at once, all ports together (R6 said 8; ruling C-28 lowered it to 4, for memory, spec §5.6; C-31 weighed 8 and 6 again with bodies streamed and kept 4: 6 would leave 0.6 MiB at the middle estimate); the fifth gets its `101` and then `1013` `the unit already has 4 web terminals open`. Terminals still closing count. Terminals do not count among the 16 connections below (C-11).
- **R6, sessions**: at most 64; a login at the cap ends the least recently used session.
- **R6, connections from lighttpd**: at most 16 at once; the 17th is closed at accept (lighttpd then answers that request `500`, §10).
- **Task 3, the request head**: 8192 bytes exactly and at most 64 header lines (Go allows `MaxHeaderBytes` + 4096).
- **C-12**: a deferred call (a password check, a hash, a port-log read, an activity-view read `/api/audit`) not answered in 60 s gets `500` `the password check did not finish`; the text is misleading for the two reads (noted for a later change). A read waiting behind an answer that a slow browser is still taking (C-25, up to 5 minutes since C-31) can meet it.
- **C-31, the write deadline**: an answer may be taken slowly: 30 s without a byte taken ends the connection, each send that makes progress starts the 30 s again, and 5 minutes end any answer (`WEBD_WRITE_MS`, `WEBD_ANSWER_MS`). Go has no write deadline (no `WriteTimeout`).
- **C-31, redirects**: control bytes in a redirect's location are dropped (Go writes CR and LF in a header value as spaces); no route of this plan gives a location with any.
- **C-13, C-14**: password checks and the hashing of new passwords run in the two-slot pool, off the event loop (Go hashes inline). **C-18**: so a password set by an administrator (create, reset) answers `429` `{"error":"The unit is busy. Try again in a moment."}` when both slots are busy, before anything is changed.
- **C-20**: port-log day reads (plain and search) run on one reader thread: one runs, four wait, more get `429` `{"error":"The unit is busy. Try again in a moment."}`.
- **C-29**: the activity view (`GET /api/audit`) is read on the same reader thread, with the same places and the one answer alive (C-25); when the reader is full it answers `429` `{"error":"The unit is busy. Try again in a moment."}`, JSON as the admin wrapper's refusals of that route (Go reads it on the request's goroutine and has no such answer).
- **C-25**: the reader keeps its place until the answer has been taken whole by lighttpd or its connection has ended (`web_on_end`): one port-log or activity-view answer (up to 1 MiB) alive at a time; the waiting reads are neither read nor allocated meanwhile. A browser that does not read holds the others back for up to 30 s, one that reads slowly for up to 5 minutes (the write deadline, C-31). Go reads each request on its own goroutine.
- **C-26**: a port-log or activity-view answer's buffer is handed to the reply (`web_plain_take`), not copied: one answer exists once, at most 1 MiB. **C-31**: a port-log read (no search) is read straight into that buffer, so no second 1 MiB exists while it is read either; the reader's peak, about 1.22 MiB, is an activity-view read (spec §5.6).
- **C-28**: every connection from lighttpd (web terminals included) has a 32 KiB send buffer (64 KiB as the kernel counts it), so little waits in the kernel for lighttpd; a terminal that does not read reaches the hub's drop (`1008` `dropped: not reading the device's output fast enough`) after its 256 KiB queue and about 64 KiB in the socket, where it took about 200 KiB more before.

**Requests (Task 3)**
- Any `Transfer-Encoding`: `411` `411 Length Required` (Go takes chunked bodies; lighttpd sends `Content-Length`, except for a chunked body still coming when it starts the request, §10 **backend-body**, C-31).
- A head that cannot be parsed gets a normal status line and W §2.6's headers (Go's raw answers have neither), with Go's bodies (`400 Bad Request`, `431 Request Header Fields Too Large`, `505 HTTP Version Not Supported: unsupported protocol version`).
- Refused with `400` where Go accepts: folded header lines, a path that decodes to NUL (`%00`), a target that is not origin-form, a method over 15 bytes; for version 2.x with a bad method or target, `505` where Go says `400`.
- Routes match in table order (Go takes the most specific pattern; no table of this plan has overlapping patterns), and there are no subtree patterns.
- **C-10**: a `Content-Length` over the route's limit is `413` before the route runs; routes whose Go handler checks the Origin or the rights first take up to 64 KiB and apply Go's limit in the handler after those checks. A body over the Go limit is always `413` (Go may take a short value followed by padding past it).
- `HEAD` always carries `Content-Length` (`0` for a redirect, where Go sends none); a `204` and a `304` carry none, as Go's.

**Forms and passwords (Tasks 4, 6)**
- **C-15**: a `multipart/form-data` body to `/login` or `/password` gives empty fields (Go parses it; the pages send urlencoded forms).
- **C-16**: a NUL byte: a name holding one is nobody's, a password holding one is never right, a new password holding one is refused: `500` `The password was not changed: the password holds a NUL byte` (password page), `400` `{"error":"the password holds a NUL byte"}` (users API). Go would hash it.
- **C-21**: a create or reset whose request went away while its password was being hashed still commits and writes its activity line (only the answer is skipped). When con-consoled stops, a login in flight gets no answer (Go gives HTTP 2 s), and a hash finished but not yet handed over is dropped.
- A user removed between the check and the answer (a create or reset waiting for its hash): `404` `the user is gone`. The administrator's rights are checked when the request arrives, not again when the hash is done.
- The template renderer (R4) refuses at start any construct or context the four pages do not use (Go would render it).

**Ports and status (Task 5)**
- **R5**: the Opengear of this plan offers nothing of the list: `data-offers=""` in `console.html`, `"offers":[]` in `/api/me`. (Plan 3's R7: it offers `backup crypto dhcp-server net-both network`.)
- **R9**: `/api/status` gives `uptime` and `mem_used_pct`; `bank`, `temp_c` and `logcard` only when offered (Go always gives `bank`).
- No alerts are watched: every port's `alert` is Go's zero value.
- A session id above `UINT_MAX` gets `no such session on the port (it may have ended)`, Go's answer for an id that does not exist.
- A hub text holding the bytes C0 80 is written `\u0000` where Go would write two U+FFFD (system texts and device paths: not seen in practice).

**The activity log and port logs (Task 6)**
- **C-19**: the searches of `/api/audit?q=` and `/api/ports/{n}/logs/{day}?q=` fold ASCII letters only (Go folds Unicode).
- The audit view reads no symbolic link and nothing but a plain file, and skips a file over 16 MiB (Go reads any).
- A `q` holding `%00` is cut at the NUL (Go searches for the NUL byte).

**The terminal (Task 7)**
- A refusal after the `101` (R6, port off, port full) is sent with the `101` in one write and the socket closed at once (Go waits up to 5 s for the browser's close); the browser sees the same code and reason.
- An unmasked frame gets a `1002` close (Go drops the connection without one); the `1002` reasons are Go's texts without their detail suffixes; `1009` is sent as soon as a frame's head declares more than the limit (Go reads 65537 bytes first).
- The `101` carries `Connection: Upgrade`, the `426` refusals `Connection: close` (what Go's server writes behind lighttpd, §4.1); the `101`'s headers come in webd's fixed order, without `Date`.
- Bytes after the handshake's request that came before its answer: `400` `WebSocket protocol violation: data before the handshake's answer` (Go's library would read them as the first frame, inferred; lighttpd never sends such bytes).
- A message is joined whole, as Go's, then given to the hub in pieces of at most 4096 bytes (§4.2).

**Network, crypto, backup and restore (plan 3)**

From `docs/superpowers/plans/2026-12-13-opengear-network-crypto-backup.md`: R1-R7 below are that plan's rulings (not plan 2's of the same names), D-n its controller's, "Task n" a difference its task found and the review accepted. Shared changes (Go and the front end, so the SLC too) are marked **shared**; everything else is the C port and the Opengear's root half.

- **R1, eth0's pair**: `netcfg`'s mode `both` (DHCP and the fixed address, no gateway: DHCP gives the route), offered with `net-both`. The Opengear's settings with no `network.json` are `{"hostname":"con-ng","eth0":{"mode":"both","address":"192.168.0.1/24"},"eth1":{"mode":"static","address":"192.168.250.1/24"}}` (eth1 without a DHCP server since 2026-12-22, the owner's change): `GET /api/network`'s `wanted` without a file, and what stands for `good` without a good file (an undone change then shows them), where Go gives `netcfg.Default()` (Task 4). net-apply keeps the fixed address beside the lease; the DHCP script removes it only in D-14's case below. **Shared**: on a unit without the offer, Go and C refuse `both` with the existing text; the SLC's `interfaces` never renders it (D-4).
- **R2, the emergency port** (off by default since 2026-12-22; an admin turns it on): `dhcp_server` on a `static` socket (in the files at the top, `dhcp_servers`: `netcfg.FileJSON`), offered with `dhcp-server`: BusyBox `udhcpd` on that socket, lease 1 hour, at most 254 addresses, **no router and no name server**, and `option subnet` (the socket's netmask, so that a laptop learns the prefix: D-6); forwarding pinned off (`net.ipv4.ip_forward = 0`, the image's sysctl.d). **Shared** (D-2): the SLC answers a `PUT /api/network` carrying `dhcp_server` `400` `NAME: this unit has no DHCP server` (before: the decoder's unknown-field `400`); (D-5) a restore on the SLC of a `network.json` with `dhcp_server` (an Opengear's backup) is refused with that text, where Go dropped the field before.
- **R3, this browser's TLS** (since 2026-12-24 only when lighttpd does not tell it, §5.2): `GET /api/crypto` answers an empty `this`; `PUT /api/crypto`'s `409` is `this choice would refuse the browsers in use: keep X25519MLKEM768, P-384 or P-256 chosen`, for a choice with none of those groups (TLS 1.3 cannot be turned off), where Go refuses a choice that would cut this very browser off.
- **R4, lighttpd's TLS from `crypto.json`** (§10 **crypto-fragment**): root's half, when `crypto.json` looks changed, has `con-consoled crypto-lighttpd OUT` (a C command Go lacks; a damaged file gives `the crypto settings are damaged (ERR): the web UI gets the defaults`) write lighttpd's fragment, checks the whole configuration with `lighttpd -tt` (refused: the fragment before is kept and `lighttpd refused the crypto settings: the ones before are kept` logged), and starts lighttpd again (`S60lighttpd restart`) within a round of the answer; Go's server takes a change at the next handshake. The TLS 1.2 `CipherString` is Go's four suites (ECDHE-ECDSA and ECDHE-RSA, AES-256-GCM and AES-128-GCM; Task 4). With no `crypto.json` no fragment is made. A step that fails (not made, or refused) is tried again after 10 s, then after twice as long each time up to 640 s, and is logged once; until it is done `RUN/tls-crypto.failed` says why (`con-crypto show`, `not_in_force`). `crypto-lighttpd` and `crypto-sshd` give the defaults only for a content that is damaged; a `crypto.json` that cannot be read is an error, exit 1, and OUT stays. If the lines cannot be made at a boot, or lighttpd does not start because of them, `S60lighttpd` starts it with TLS 1.3, AES-256-GCM and `SecP384r1MLKEM1024:secp384r1` alone (`secp384r1`, should OpenSSL lack the other), logged; if not even that can be written, it does not start until it can. `console-sync boot` makes it without a restart (S70console starts lighttpd again once the service is there).
- **R4, sshd's lines** (Task 4): as the SLC's `ssh_crypto`, but `sshd -t` checks both configurations (the device ports' too, which share the one host key path), and `crypto.json` is given to con-consoled only when it is a plain file with one name (otherwise logged once).
- **R5, restore**: the archive is read and checked on the reader thread (one heavy job at a time with port-log and activity reads, `429` `The unit is busy. Try again in a moment.` when it is full); the backup is made there too. The upload reaches con-consoled through lighttpd up to 1100 KiB (§10 **restore-size**); over 1 MiB con-consoled answers `413` `{"error":"too large"}` before reading it (Go reads the first 1 MiB and fails as a broken archive, `400`). Its deadline is 70 s (1 MiB at 16 KiB/s; others: 10 s). The files kept are at most 1 MiB in all: `not a settings backup: too big` (Go: a 4 MiB tar limit). `aaa.json`, `aaa-ca.pem`, `aaa-client.pem` and `mothership-policy.json` are read and skipped, not checked, and named in the activity line `settings restored (N files; skipped: A, B); the service starts again`; the answer stays `{"restart":true,"restored":N}`. The certificate and key are checked by the image's `openssl` (`x509 -pubkey` and `pkey -pubout` of the chosen PEM blocks as DER, compared), off the event loop, 30 s at most: key types Go does not take (DSA, X448) pass; the texts are Go's `x509: malformed certificate`, `tls: failed to parse private key` (without `: PKCS8 error`, also for a key with PEM headers or encrypted) and `tls: private key does not match public key` (also where Go says the key type does not match). A restored pair or `crypto.json` makes root's half start lighttpd again (the pair once it has stood still a round).
- **The outside password check (TACACS+, RADIUS), added after the first version** (`console-c/src/aaa.h`, `web_aaa.h`, `console-c/aaa/`): the routes under `/api/aaa` answer as Go's; `aaa.json`, `aaa-ca.pem` and `aaa-client.pem` are now checked and restored (R5's skipped files are the mothership's and the defined systems'). Each question to a server, and each certificate job, is a process of its own (`/usr/lib/con-ng/con-aaa`, `con-aaa-tls`; only the second links OpenSSL), at most 2 at once for each of SSH logins, web logins, and the settings' tests and jobs: more web logins or jobs are `429` `The unit is busy. Try again in a moment.`, more SSH logins wait 4 s in the PAM queue. A server's no is final however its helper ends; a yes needs a helper that ended with status 0. The setting's seconds count only the server's silence, not the unit's own work or a busy processor (7 s of real time for those, then the login is refused as busy; the unit's own password does not decide). A server after the first is asked only if the unit's own work for it (a TLS handshake, measured on the servers before it) and a short wait (1.5 s) still fit into the login's 22 s, and is waited for only as long as they last; cut short like that it counts as silent if nothing at all came from it for 1 s, else the login is refused as busy; what other programs take of the processor does not count for that. Closing the sending half of the connection, or all of it, changes nothing about who decides (`tests/opengear/test_aaa_logins.sh`, hangup). Both sshd's have `LoginGraceTime 45`, so that the unit's own password still gets its turn when every server is silent (15 s at most). TLS is stricter than the SLC's: AES-256-GCM, P-384, P-521 or SecP384r1MLKEM1024, SHA-384 or better in the handshake; a P-256 key in the server's certificate or any CA above it is refused (a CA's SHA-256 signature is not), and so is a unit key on P-256 or Ed25519. lighttpd takes up to 160 KiB on `/api/aaa/cert` and `/api/aaa/ca` alone. One login at a time is asked about for a source address (IPv6: its /64), SSH and the web apart; once somebody has logged in since the start, all sources that have not (of the last 32 that did) share one place: the web answers `429` before the try is counted, SSH waits in the PAM queue without holding up others. `PUT /api/aaa` is a `web_save`; the certificate jobs and the test look at the asker's rights once the whole body is there. `handshake_ms` in the test's answer is the unit's own work for a TLS handshake (Go's too). An answer of its own: `warning` in those of `GET`, `PUT` and the test when the last server may be left out of a login: only a TLS handshake's own work can cause that, for of the 15 s of waiting each server has its time-out once, for connecting and answering together, and 1.5 s are kept for each server still to come (`aaa_share`, Go's `share`; one table for the tests of both: `console/internal/aaa/testdata/shares.txt`). **Users' rights from the servers are not taken**: `GET /api/aaa` has no `rights`, so the page does not offer them, and an `aaa.json` that has them on (an SLC's backup) is refused.
- **R5, the archive's edges** (Task 5): a backup refuses settings over 1 MiB in all (`the settings are too big for a backup: over 1048576 bytes`; Go: 16 MiB a file, no total) and reads each file up to 1 MiB; a PAX or GNU header's data over 64 KiB is `archive/tar: header field too long` (Go: 1 MiB); a PAX sparse file is `archive/tar: invalid tar header` (Go reads it expanded); `flate: corrupt input before offset N` counts as zlib does; the gzip stream is zlib's (the tar inside is Go's byte for byte). Prepare's folder is `STATE/.restore-XXXXXX` (Go: `/tmp/con-settings-NNN`; the texts name it), and the files are renamed from it into the state; a local failure there is `500` with the C texts (`write PATH: ERR`, `rename A B: ERR`), where Go answers `400` for anything Prepare returns. `STATE/start-reason` is written but not read or removed at the next start (the C service has no event ring).
- **D-11, bodies and restores at once**: a route's wrappers (session, role, Origin) answer from the request head, before a body is read; at most one body over 64 KiB is in flight in the whole service (a second gets `429` from its head), and one restore is in hand at a time (queued or running; a second gets `429`, its upload freed). Go has neither limit. With them a restore's upload is held once: request bodies in all are at most 1 MiB + 15 × 64 KiB (spec §5.6).
- **R6, time and the remote log**: root's half runs BusyBox `ntpd -n` (a client only) on the time servers set, else those DHCP offered, else 0, 1 and 2.pool.ntp.org (owner, 2026-12-31; one server, 2026-12-23: the page says so where the unit offers `ntp-default`; factory settings name none, so the default applies), with `-S net-apply`, whose `step`/`stratum`/`periodic` events at a stratum below 16 write the RTC (`hwclock -w -u`, as the SLC's console-sync), and `syslogd -R` for the syslog server, as the SLC's root half does (`net-apply`, not ifupdown).
- **R7, offers**: the Opengear offers `backup crypto dhcp-server net-both network` (`/api/me`, the page's `data-offers`); **shared** (D-10): Go's `AllOffers` gains `con-crypto` and `fips`, so that the page words the crypto pane per unit (`data-needs="!fips"`: `AES-GCM only, not a setting`; `con-crypto` marks nothing any more: both makes have the command).
- **The front panel** (after plan 3): the Opengear also offers `accept-ra`, `ntp-default`, `panel` and `erase-button`. Its front panel is its two system LEDs and its Erase button (`con-consoled panel`, `S75panel`): `front-panel.json`, `GET`/`PUT /api/panel` and `GET /api/panel/event` are Go's (`panel.go`), with two more event states, `armed` (the first press, shown while its 30 s last) and `release` (held long enough: the reset starts when the button is let go). `erase-button` words the page's *Front panel* settings for the button and drops *Reset users*, which the button does not have (`reset_users` is kept in the file as it is). A backup holds `front-panel.json`, and a restore takes it.
- **The panel's restart** (2026-12-24, the SLC alone): kept in `front-panel-restart.json`, `{"restart":BOOL}`, made when it is first turned off, so that `front-panel.json` stays what an older con-ng knows; in a backup it is the manifest's line `front panel restart true|false`, which an older con-ng and the Opengear pass over. `GET /api/panel` of the SLC has `restart`; a `PUT` without it leaves it as it is. The Opengear has no such screen and no such member.
- **Restart and shutdown** (`power`, both makes; `power.go`, `web_power.h`): `GET /api/power` gives `{"name","state","action","error"}`, `state` being `""`, `asked`, `going` or `refused`; `POST /api/power` takes `{"action":"restart"}` or `{"action":"shutdown","name":HOST}` and answers 202 (asked), 409 with the reason, or 400. The Opengear adds `"warning"` when the settings in use are not the flash's. The service writes `RUN/console/power.request` (`ID ACTION UPTIME USER ADDRESS`); root's `con-power asked` answers in `RUN/power.answer` (`ID ok` or `ID no WHY`), and `RUN/power-now` holds the action while the unit goes down. It is there before the `ok`; an `ok` with no `power-now` is `refused` (it did not come about).
- **A UPS at a NUT server** (`ups`, both makes; `internal/web/ups.go`, `web_ups.h`, `upsmgr.h`), for administrators: `GET /api/ups` (the setting, `entries` with `now` and what is known, `down`, `starts`; on this make also `low_memory`, what an encrypted link takes), `PUT /api/ups` (the setting whole; a certificate in it counts for nothing), `PUT /api/ups/{1|2}/password` (`{"password"}`, `""` forgets it), `POST /api/ups/{1|2}/test` (once connected, what came), `POST /api/ups/{1|2}/accept` (`{"fingerprint"}`, only of the certificate that the last test showed), `POST /api/ups/shutdown/stop` and `/allow` (409 when there is nothing to stop or allow). `GET /api/status` has `ups` for everybody while one is set, without the server's address. The shutdown is asked for as above, with the word `shutdown-ups` or `shutdown-ups-again`, user and address `-`.
- **D-7, file sizes**: `network.json` and `crypto.json` are read up to 1 MiB (Go: 16 MiB), as `ports.json`.
- **D-8, the confirmation file**: root's half leaves a used `network.confirm` in the state (root never writes there); the SLC's removes it, and W §5.1 step 4's stray `network.good.json` in the state is not looked for. Trial ids are random, so an old confirmation never confirms a new trial.
- **D-9, an undo that cannot apply the good settings**: at the deadline (and at boot) good settings that are refused give way to the factory settings (R1's, `net-apply factory`), and the ALERT says so (`ALERT ...: the good settings were refused (WHY), the factory settings are applied`); a confirmation whose id is the trial's but whose settings are not the ones in force is logged and undone. The trial ends before the undoing starts. This narrows the confirm race, it does not close it: a confirmation that arrives between root's read of `network.confirm` and the removal of `RUN/net-trial` is answered `200` `{"confirmed":ID}` and then undone; the page shows `The last change was not confirmed in time and was undone. These are the settings in use.` within 10 s (the activity log has the confirmation, the unit's log the ALERT).
- **D-14, eth0's fixed address taken by the network**: on `bound` and `renew`, when the lease's router (any of them) or its DHCP server (`serverid`, checked as a dotted quad first, else the lease is refused as `a lease with a bad server id was refused`) has eth0's fixed address (and the lease's own address is not that address), the DHCP script takes the fixed address off the socket before it adds the lease's address and route, and logs (tag `dhcp`) `IFACE: the network's router or DHCP server has this socket's fixed address ADDR: the fixed address is taken off until the next change or restart`, only when it actually takes it off. The fixed address comes back when eth0's settings next change (a change on trial or its undoing) or the unit restarts. **D-15**: the fixed address is eth0's primary, so the kernel (`promote_secondaries` 0) deletes a lease in its subnet with it; the script then forgets that lease and adds it again (`ip addr replace`), so a renew from a server at the fixed address leaves the lease and its route in place. **Router advertisements** (the owner, 2026-12-22, in place of D-14's tie to the DHCP server): each socket has `accept_ra` (bool, offered with `accept-ra`; not said: on where `v6` says `auto`, else on for eth0 and off for eth1; without the offer `NAME: this unit has no router advertisement setting`). Off: no SLAAC address and no route from advertisements (`accept_ra` 0, `autoconf` 0); IPv6 stays on with its link-local and any static address. `v6` `auto` with it off is refused: `IPv6 auto needs router advertisements: turn them on, or choose static or off`. `v6` `""` follows IPv4: with IPv4 on, automatic when on and link-local only when off; with IPv4 off, off. `v6` `static` takes routes from advertisements only when on and no gateway is set. A saved file without `accept_ra` that says `v6` `auto` takes advertisements, whatever the IPv4 mode, so no older file is refused; only `auto` with `accept_ra` `false` is.
- **Task 2, the files root applies**: `network-files` writes the sockets as key=value files and udhcpd configurations (not `interfaces` and `ipv6`); `resolv.conf` only when no socket takes DHCP (`dhcp` or `both`), and a stale one is removed; lists keep their first 3 entries (more is refused before any is looked at, as Go).
- **Task 3, root's network half**: the SLC's link watcher (a new lease when a cable comes back) and its RAM copy of the good settings (`keep_good`) are not ported; S40network makes the state directory (root, 0700) when it is missing, which S70console then gives to the service.
- **Task 4, `GET /api/network`**: the trial file is read without following a link, up to 4 KiB, a NUL byte in it meaning no trial, its fields split on ASCII white space; the trial id comes from `getrandom` (its failure: `500` `no random bytes for the trial id`). The crypto settings are loaded at the first request that needs them (Go: at start); the outcome is the same.

**The recovery file server (`docs/superpowers/specs/2026-12-22-con-ng-recovery-tftp-design.md`)**

Same settings file (`recovery.json`), texts, limits, routes (`/api/recovery`, `/sftp-password`, `/sftp-keys`, `/files`, `/files/NAME`), page and `con-tftp` as the SLC; offered with `recovery-tftp`. What differs:
- **Programs**: everything but the settings is in `con-recovery` (`console-c/recovery`, one static program): the TFTP server (two processes: the one that reads the network is chrooted to the files as uid 1991, group 1990, no capabilities; the other, as the service's account, writes the log and the activity record), the device account's scp shell inside the chroot, the web's file requests (a process each, handed the connection by con-consoled once it has checked the login and the request's head: 4 at once, 2 moving files, else `429`), and root's look at the store every 2 s. con-consoled itself never touches the drive: what it says of the store's room is a RAM file (`RUN/recovery/usage`) up to 2 s old.
- **The store** is the third partition of the internal USB drive that `con-usb prepare` made con-ng's (label `con-ng-recovery`, sectors 9445376 to 17833983, 4 GiB; its ext4 file system has the size set), made when the store is first turned on, mounted on `RUN/usb/recovery` (`nosuid,nodev`): it cannot take the space of the port logs, the second image or the settings copies, nor serve them. `usr/lib/con-ng/recovery-store`, a process of its own that console-sync starts, does all of it, only while con-usb has the drive in use (`RUN/usb/up`). A drive that is not prepared, that failed (read only) or is gone: the store is off, and the system log says why. A partition with anything in it that is not con-ng's is never made over. There is no fstrim (the space is the partition's own).
- **con-usb** must run `recovery-store stop` at the end of `let_go`, after its own two partitions are unmounted (it has removed `RUN/usb/up` by then, so that none is started); it returns once the store is unmounted.
- **A file system is made** only where the partition's first 64 KiB were read, all of them, and are blank, or after a make that did not end. A drive that cannot be read is off, with the reason in the log.
- **Factory reset**: the ids of the stores used are on the flash (`/var/lib/con-ng/recovery-stores`). `recovery-store wipe` moves them to `recovery-erase` before it erases anything; what it could not erase (drive away, failing, still mounted) it says and leaves there, and that store is emptied before it is next mounted. A store whose id cannot be noted is not used.
- **Which network**: Linux takes a packet for any of its addresses on every network socket, so an address alone chooses nothing. The TFTP sockets are tied to the chosen ones (`SO_BINDTODEVICE`), a transfer takes packets only by the one its request came by, and `pam_slc` (`recovery.h` in con-ng-pam, for keys and passwords alike) refuses a login of `recovery` that came by another. It reads `RUN/recovery/ssh-gate`, which recovery-store writes; without that file nobody gets in.
- **Logins of `recovery`**: 3 at once, 2 from one source (an IPv4 address or an IPv6 /64), each only while 8 MiB of memory are available; they end after 5 minutes without a byte.
- **Web files**: con-consoled looks at the session and the right every 2 s while a file moves, and once more before an upload is kept. A file has 60 s and a second for each 16 KiB in all, 60 s without a byte. Two move at once; one that moved less than 64 KiB/s over the last 30 s is ended when a third is asked for.
- **recovery-size**: `server.max-request-size = 4194368` (KiB) inside `$HTTP["url"] == "/api/recovery/files"` alone: streamed as every body, held by no process.
- **Limits Go has not**: at most 64 device keys; changes are followed for the first 2048 files; an scp session ends after 5 minutes without progress; 30 TFTP log lines a minute.
- **con-reset** also erases the store's file system (its first MiB: the files' data stay in the flash until written over).
- `tests/opengear/test_recovery_store.sh` (stand-ins) and `test_recovery_e2e.sh` (`make opengear-recovery-e2e`: the image's programs and start scripts, a loop device as the drive, real TFTP, scp, sftp and browser clients).
