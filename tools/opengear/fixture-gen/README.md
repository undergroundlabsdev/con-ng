# console-c's Go-made fixtures

console-c (the console service in C, for the Opengear) is tested against the Go service's
own results. These programs make those results, from the Go code in `console/`:

| Generator | Output | Tests that read it |
|---|---|---|
| `users/main.go` | `console-c/tests/fixtures/users/`, `console-c/src/goprint.h` | `test_users.c`, `test_gojson.c` |
| `accounts/main.go` | `console-c/tests/fixtures/accounts/write.txt`, `transcript.txt`, `fixtures/notice/check.txt` | `test_accounts.c`, `test_consoled.c`, `test_notice.c` |
| `ports/zz_fixtures_test.go` | `console-c/tests/fixtures/ports/` | `test_portcfg.c` |
| `web/main.go` | `console-c/tests/fixtures/web/` (the four shared templates rendered by `html/template`, and `cases.txt`, their values; `ports-api.json`, `GET /api/ports` for a fixed state; `settings.txt`, `PUT /api/ports/{n}` bodies decoded, checked and recorded; `admin.txt`, the administrators' API driven through Go's handler; `logs.txt` and `audit.txt`, port logs and the activity log read as Go reads them; `netcfg.txt`, network.json files loaded by `netcfg.LoadFor` with and without the extensions' offers: the error, or what `Save`, `json.Marshal`, `NTP`, `Syslog` and `Resolv` make of them; `net.txt`, `crypto.txt`, `mothership.txt` and `recovery.txt`, the network, crypto, mothership and recovery file server's APIs driven through Go's handlers with the Opengear's offers, with `net.IPNet`'s texts and `cryptocfg`'s `Load`, `SSHDLines` and `Save`; `devices.json`, `GET /api/devices`; `tags.txt`, the tags' API, the ports and a port's page over stored databases, good and bad) | `test_tmpl.c`, `test_web_login.c`, `test_web_ports.c`, `test_portmgr.c`, `test_web_admin.c`, `test_portlog.c`, `test_netcfg.c`, `test_web_net.c`, `test_web_crypto.c`, `test_web_recovery.c`, `test_cryptocfg.c`, `test_devices.c`, `test_web_tags.c`, `test_web_mship.c` |

| `aaa/main.go` | `console-c/tests/fixtures/aaa/` (`config.txt`: aaa.json files and requests decoded, checked, named and saved by `aaa.Config`, with Go's texts) | `test_aaacfg.c` |
| `systems/main.go` | `console-c/tests/fixtures/systems/` (the defined systems' definitions, algorithms, keys, client command lines and store, as Go has them: see its header) | `test_sysdef.c`, `test_systems.c`, `test_sysmgr.c`, `test_sshkey.c` |
| `web/systems.go`, with `web/main.go` | `console-c/tests/fixtures/web/systems.txt`: the systems' API and the ports' list with systems, driven through Go's handler with stand-ins for the client (`fixtures/systems/web-ssh`, `web-probe`) | `test_web_systems.c` |
| `settings/main.go` | `console-c/tests/fixtures/settings/` (`settings.Backup` of a fixed state, the archive and its tar stream; `settings.Read` of good, damaged and tricked archives under `read/`; `Prepare`'s checks as the Opengear makes them, the mothership's systems left out, the outside password check's checked and the network loaded with its offers, in `prepare.txt`; a P-384 certificate and keys in `pki/`); with `-verify FILE`, Go's `settings.Read` of an archive console-c made | `test_settings.c`, `test_web_settings.c` |
| `mship/zz_fixtures_test.go` | `console-c/tests/fixtures/mship/` (the mothership link: certificates and databases with the verdict on each, messages, headers, addresses, the status file, the bytes of a Go yamux client, the policy file, events, the mothership socket's answers; the commands are in its header) | `tests/uplink/`, `test_mpolicy.c`, `test_evring.c`, `test_msockd.c` |

`fixtures/neigh/frames.txt` (LLDP and CDP frames, for `test_announce.c`) is made by a test of the Go
code, which also checks it: in `console/`, `NEIGH_VECTORS=write go test ./internal/neigh`.

(`fixtures/accounts/opengear-root.txt` is written by hand: Go has no Opengear root.)

To regenerate, copy a generator into `console/` as its header says and run it there with
`GOARCH=386` (Go's `int` is 32 bits there, as on the SLC's ARM), Go 1.27; for example, from
`console/`:

    mkdir cmd/zzfixtures && cp ../tools/opengear/fixture-gen/users/main.go cmd/zzfixtures/
    GOARCH=386 go run ./cmd/zzfixtures ../console-c/tests/fixtures/users
    mv ../console-c/tests/fixtures/users/goprint.h ../console-c/src/
    rm -r cmd/zzfixtures

The web fixtures are rendered from the shared templates in `console/internal/web/templates`:
regenerate them whenever a template changes (`test_tmpl.c` renders the templates themselves
and fails until the fixtures match):

    mkdir cmd/zzweb && cp ../tools/opengear/fixture-gen/web/*.go cmd/zzweb/
    GOARCH=386 go run ./cmd/zzweb ../console-c/tests/fixtures/web
    rm -r cmd/zzweb

In `net.txt`, GET /api/network's addresses are written empty whatever sockets the machine
running the generator has (`test_web_net.c` checks the addresses apart, from the `ipnet`
lines).

Every output is the same byte for byte at each run except what is random by design: the
keys and certificate of `settings/pki/` (and the `prepare.txt` lines holding them), the
keys, certificates and signatures of `mship/`, the
salts of the password hashes (`users/go-written.json`, `users/after-*.json`, `settings/prepare.txt`'s users, the masked
`root.hash` lines of `accounts/transcript.txt`) and the temporary files' names in
`transcript.txt`'s errors, which `test_consoled.c` masks. Commit a regenerated fixture only
for a change in the Go code's behaviour, not for those.
