# Publisher signing keys

`tools/select-versions.sh` only pins a source tarball's SHA-256 after verifying the
publisher's PGP signature on the checksum file, using the keys in this directory
(`tools/verify-signed.sh`). The fingerprints are in `fingerprints.env`.

| File | Key | Fingerprint |
|---|---|---|
| `kernel-org-autosigner.asc` | Kernel.org checksum autosigner `<autosigner@kernel.org>` | `B886 8C80 BA62 A1FF FAF5  FDA9 632D 3A06 589D A6B1` |
| `buildroot-release.asc` | Arnout Vandecappelle `<arnout@rnout.be>`, signer of current Buildroot releases | `18C7 DF28 19C1 733D 822D  599E A500 D6EE 9CB0 E540` |

## How each key was checked (2026-12-01)

- **kernel.org:** fetched through kernel.org's Web Key Directory, and it is the key that
  signs `sha256sums.asc` for the v6.x kernels. The fingerprint also matches the long-standing
  autosigner fingerprint known independently of this download.
- **Buildroot:** fetched from `keyserver.ubuntu.com` by full fingerprint. It is the key that
  signs the `.sign` files of three separate releases on buildroot.org (2025.02.20, 2026.02.3,
  2026.08.2). **This is trust on first use**: no independent certification of this key was
  found (key servers no longer carry third-party signatures), and it is not the older Buildroot
  release key (Peter Korsgaard, `AB07 D806 D2CE 741F B886  EE50 B025 BA8B 59C3 6319`).
  If you have another way to confirm the Buildroot release key, check it against the
  fingerprint above.

## Replacing a key

If a publisher rotates its key, `select-versions.sh` fails with "not signed by ...". Do not
bypass it. Confirm the new fingerprint from a source other than the download itself, replace
the `.asc` file and the line in `fingerprints.env`, and record here how it was checked.
