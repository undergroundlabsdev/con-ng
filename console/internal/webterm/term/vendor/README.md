# Third-party files shipped in the web UI

These are copied unchanged from the packages named, so that the browser terminal needs
nothing from the internet. To update one: `npm pack NAME@VERSION`, check the package's
hash, copy the files, and replace the lines below.

| File | From | Package SHA-256 |
|---|---|---|
| `xterm.js`, `xterm.css`, `LICENSE.xterm` | npm `@xterm/xterm` 6.0.0 (`lib/xterm.js`, `css/xterm.css`, `LICENSE`; MIT) | `908e66e04af6c8dc6b00dd3b54de088e2e81e5ed866284fd6c2fb3c2d1c7a3f6` |
| `addon-fit.js` | npm `@xterm/addon-fit` 0.11.0 (`lib/addon-fit.js`; MIT, same licence text) | `26003b4517a132b64e4ff228fd88a5fda3fff5e606c76093f6dcff772e9ecec0` |

File hashes are in `SHA256SUMS` and are checked by the tests.
