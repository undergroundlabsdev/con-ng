#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Makes the RDP viewer's files from source: con-ng-rdp.js, con-ng-rdp.wasm and LICENCES.txt.
# On the build VM; what comes out does not depend on the folder it was made in.
#
# build.sh fetch DL       gets the tools and all crates into DL (needs a network), and checks them
# build.sh build DL OUT   makes the files, in a network namespace of its own without any network
# build.sh rust DL DIR    only unpacks the checked Rust into DIR, for the tests
set -eu
here=$(cd "$(dirname "$0")" && pwd)
rust=1.94.1 host=x86_64-unknown-linux-gnu bindgen=0.2.129 binaryen=125 pdu=0.12.0
target=wasm32-unknown-unknown
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=0 CARGO_NET_OFFLINE=true
umask 022

usage() { sed -n 's/^# \(build\.sh .*\)/\1/p' "$0" >&2; exit 2; }
check() { (cd "$1" && sha256sum --quiet --strict -c "$here/SHA256SUMS"); }
put_rust() { # DL DIR
    mkdir -p "$2"
    for p in rustc-$rust-$host:rustc cargo-$rust-$host:cargo rust-std-$rust-$host:rust-std-$host rust-std-$rust-$target:rust-std-$target; do
        tar -xJf "$1/${p%:*}.tar.xz" -C "$2" --strip-components=2 --exclude=manifest.in "${p%:*}/${p#*:}"
    done
}
# The crate's folder as cargo wants it: our sources, and ironrdp-pdu with the patch.
put_source() { # DL DIR
    mkdir -p "$2"
    cp -R "$here/Cargo.toml" "$here/Cargo.lock" "$here/src" "$2/"
    [ ! -d "$here/tests" ] || cp -R "$here/tests" "$2/"
    tar -xzf "$1/ironrdp-pdu-$pdu.crate" -C "$2"
    mv "$2/ironrdp-pdu-$pdu" "$2/ironrdp-pdu"
    patch -s -p1 -d "$2/ironrdp-pdu" < "$here/0001-pdu-without-x509-cert.patch"
}

[ $# = 2 ] || [ $# = 3 ] || [ "$1 ${4:-}" = "build inside" ] || usage
cmd=$1
mkdir -p "$2"
dl=$(cd "$2" && pwd)
work=
trap '[ -z "$work" ] || rm -rf "$work"' EXIT
trap 'exit 1' INT TERM HUP

case $cmd in
fetch)
    [ $# = 2 ] || usage
    get() { [ -f "$dl/${1##*/}" ] || { curl -fsSL -o "$dl/${1##*/}.part" "$1" && mv "$dl/${1##*/}.part" "$dl/${1##*/}"; }; }
    for f in rustc-$rust-$host cargo-$rust-$host rust-std-$rust-$host rust-std-$rust-$target; do
        get "https://static.rust-lang.org/dist/$f.tar.xz"
    done
    get "https://github.com/wasm-bindgen/wasm-bindgen/releases/download/$bindgen/wasm-bindgen-$bindgen-x86_64-unknown-linux-musl.tar.gz"
    get "https://github.com/WebAssembly/binaryen/releases/download/version_$binaryen/binaryen-version_$binaryen-x86_64-linux.tar.gz"
    get "https://static.crates.io/crates/ironrdp-pdu/ironrdp-pdu-$pdu.crate"
    if [ ! -f "$dl/crates.tar.xz" ]; then
        (cd "$dl" && grep -v ' crates\.tar\.xz$' "$here/SHA256SUMS" | sha256sum --quiet --strict -c) # before any of it runs
        work=$(mktemp -d "$dl/work.XXXXXX")
        put_rust "$dl" "$work/rust"
        put_source "$dl" "$work/src"
        # cargo checks each crate against Cargo.lock
        (cd "$work/src" && CARGO_NET_OFFLINE=false CARGO_HOME=$work/cargo PATH=$work/rust/bin:$PATH cargo vendor --quiet --locked --versioned-dirs "$work/crates" > /dev/null)
        tar -C "$work" --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX --format=ustar -cf - crates | xz -T1 -6 > "$dl/crates.part"
        mv "$dl/crates.part" "$dl/crates.tar.xz"
    fi
    check "$dl"
    ;;
rust)
    [ $# = 3 ] || usage
    check "$dl"
    put_rust "$dl" "$3"
    ;;
build)
    [ $# -ge 3 ] || usage
    # A word in the command, not a variable that may be in somebody's environment.
    [ "${4:-}" = inside ] || exec unshare --user --map-current-user --net "$0" build "$2" "$3" inside
    check "$dl"
    mkdir -p "$3"
    out=$(cd "$3" && pwd)
    work=$(mktemp -d "$out/work.XXXXXX")
    put_rust "$dl" "$work/rust"
    put_source "$dl" "$work/src"
    tar -xJf "$dl/crates.tar.xz" -C "$work"
    tar -xzf "$dl/wasm-bindgen-$bindgen-x86_64-unknown-linux-musl.tar.gz" -C "$work" --strip-components=1
    tar -xzf "$dl/binaryen-version_$binaryen-x86_64-linux.tar.gz" -C "$work" --strip-components=1
    mkdir "$work/cargo"
    cat > "$work/cargo/config.toml" <<CONF
[source.crates-io]
replace-with = "here"
[source.here]
directory = "$work/crates"
CONF
    export CARGO_HOME=$work/cargo PATH=$work/rust/bin:$PATH
    export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS="--remap-path-prefix=$work=/build --cfg getrandom_backend=\"wasm_js\" -C link-arg=--max-memory=268435456" # 256 MB: it ends there
    cd "$work/src"
    cargo build --quiet --locked --release --target $target
    "$work/wasm-bindgen" --target no-modules --no-typescript --out-name con-ng-rdp --out-dir "$work/js" target/$target/release/con_ng_rdp.wasm
    "$work/bin/wasm-opt" -Os --strip-debug --strip-producers --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext \
        --enable-mutable-globals --enable-reference-types --enable-multivalue "$work/js/con-ng-rdp_bg.wasm" -o "$work/js/con-ng-rdp.wasm"
    tar -xJf "$dl/rustc-$rust-$host.tar.xz" -C "$work" --strip-components=1 "rustc-$rust-$host/LICENSE-MIT"
    sh "$here/licences.sh" "$work/crates" "$work/rust/share/doc/rust/COPYRIGHT-library.html" "$work/LICENSE-MIT" > "$work/LICENCES.txt"
    if grep -aq -e "$work" -e "$HOME" "$work/js/con-ng-rdp.wasm" "$work/js/con-ng-rdp.js" "$work/LICENCES.txt"; then
        echo "a folder of this machine is named in the files" >&2
        exit 1
    fi
    mv "$work/js/con-ng-rdp.wasm" "$work/js/con-ng-rdp.js" "$work/LICENCES.txt" "$out/"
    (cd "$out" && sha256sum con-ng-rdp.js con-ng-rdp.wasm LICENCES.txt)
    ;;
*) usage ;;
esac
