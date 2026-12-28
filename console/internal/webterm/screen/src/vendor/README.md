# Third-party files of the locked frame

| File | From | Licence |
|---|---|---|
| `novnc.js` | noVNC 1.7.0, <https://github.com/novnc/noVNC/tree/v1.7.0>; its source archive's SHA-256 is in `tools/build-novnc.sh` | MPL 2.0 (`LICENSE.novnc`, `LICENSE.MPL-2.0`); with pako, pako 1.0.3, MIT (`LICENSE.pako`) |

`tools/build-novnc.sh OUTDIR` makes all files here but this one, always with the same bytes. It
joins noVNC's drawing part into one script. `tools/novnc-limits.patch` bounds what a hostile
server can have it do (MPL 2.0 as well). The logins' ciphers are left out, as con-ng logs in to
the device on the unit. File hashes are in `SHA256SUMS`, which the tests check.
