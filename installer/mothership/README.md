# Mothership installer

This directory holds what installs the con-ng mothership (the central server for con-ng
units) on a Linux amd64 machine.

- `install.sh`: what people fetch and run as root to install, upgrade (`--upgrade`) or remove
  (`--uninstall`) mothership; it checks a release's signature with the release key it
  carries. How to use it: `docs/mothership-install.md`.
- `tools/make-release.sh`: makes a release, a package and a signed manifest.
- `tools/publish.sh`: uploads a release and `install.sh` to the download host.

In short: build the binary, make the release with `make-release.sh` (signed with the release
key), check what would be uploaded with `publish.sh -n`, then publish it with `publish.sh`.

## Making a release

Build the binary with the version stamped in, then:

    make mothership-build MOTHERSHIP_VERSION=VERSION
    installer/mothership/tools/make-release.sh VERSION BINARY SERVICE-FILE COMMIT SERIAL OUT-DIR SIGNING-KEY

- `BINARY` is the built mothership (its `version` command must print `mothership VERSION`).
- `SERVICE-FILE` is `console/cmd/mothership/mothership.service`.
- `VERSION` is letters, digits, `.` and `-`, starting with a letter or digit.
- `COMMIT` is the 40-digit commit the binary is built from; it must be in this repository.
  `SERIAL` is that commit's time in seconds (`git show -s --format=%ct COMMIT`); another
  value is refused.
- `OUT-DIR/VERSION` receives the release and must not exist: a version is made once.
- `SIGNING-KEY` is the Ed25519 private key (PEM). It is kept outside this repository, and
  never committed.

The release holds `con-ng-mothership-VERSION-linux-amd64.tar.gz` (`mothership`,
`mothership.service`, `LICENSE`; the same inputs give the same bytes), `manifest` (five lines:
format, version, commit, serial, and the package's name, size and SHA-256) and `manifest.sig`
(the Ed25519 signature of the manifest, in hex). An installer checks the signature with
`openssl pkeyutl -verify -rawin`, then the package's size and SHA-256. `make-release.sh`
checks the signature it has just made with the key's public half before it keeps the release.

## Publishing a release

    installer/mothership/tools/publish.sh -n OUT-DIR/VERSION installer/mothership/install.sh R2-ENV
    installer/mothership/tools/publish.sh OUT-DIR/VERSION installer/mothership/install.sh R2-ENV

`-n` only lists what would be uploaded. Before any upload, `publish.sh` checks the release as
`install.sh` will: the manifest's signature with `installer/slc/keys/release-signing-key.pub.pem`,
the manifest's five lines and version, and the package's size and SHA-256. It also checks
that the key inside `install.sh` is that release key, and refuses a version already on the
host. `R2-ENV` holds the upload credentials (kept outside this repository, never printed).
The release's files go up first, `latest/manifest` last.
