# The RDP viewer

| File | What |
|---|---|
| `con-ng-rdp.wasm`, `con-ng-rdp.js` | con-ng's own viewer (`tools/ironrdp/src`, GPL-2.0-only) on IronRDP's published libraries, <https://github.com/Devolutions/IronRDP>, MIT or Apache 2.0; and wasm-bindgen's part for the browser |
| `LICENCES.txt` | the licences of all crates in it and of Rust's library |

It runs in a Worker (`../../rdp-worker.js`), its memory has a maximum of 256 MB (`build.sh`). No image has
it yet: `SCREENS` is empty.

Made on the build VM from `tools/ironrdp`, always with the same bytes, the second step without a network:

    sh tools/ironrdp/build.sh fetch DL
    sh tools/ironrdp/build.sh build DL OUT

One library is changed: `0001-pdu-without-x509-cert.patch` reads the key out of a licence server's
certificate without the crate `x509-cert`, because that one brings a crate under Apache 2.0
alone, which does not go with GPL 2.0. Versions are in `tools/ironrdp/VERSION` and `Cargo.lock`,
checksums of the tools and sources in `tools/ironrdp/SHA256SUMS`, of these files in `SHA256SUMS`.
`tools/check-screen-advisories.py` compares the crates with the known security advisories.
