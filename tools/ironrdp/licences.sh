#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Writes the licences' texts of every crate that is in the RDP viewer. Fails for a crate that
# has no text, or none that goes with GPL-2.0-only (Apache-2.0 alone does not).
# In the crate's folder, with cargo: licences.sh CRATES RUST-NOTICES RUST-MIT; the last two are
# COPYRIGHT-library.html and LICENSE-MIT of the Rust package.
set -eu
crates=$1 notices=$2 mit=$3
tab=$(printf '\t')
list=$(cargo tree --quiet --locked --target wasm32-unknown-unknown -e normal,no-proc-macro --prefix none -f "{p}$tab{l}")
list=$(printf '%s\n' "$list" | sed 's/ (\*)$//; s/ ([^)]*)'"$tab/$tab/" | sort -u)

# Published without the text, though their project has it: which crate of the same project has it.
from() {
    case $1 in
    ironrdp-*) echo ironrdp-pdu ;;
    uuid-rng-internal) echo uuid ;;
    winscard) echo sspi ;;
    *) echo "$1" ;;
    esac
}

# All of an AND counts, and the loop below is content with one: somebody has to look first.
looked() {
    case $1 in
    unicode-ident) [ "$2" = "(MIT OR Apache-2.0) AND Unicode-3.0" ] ;; # both texts are in it
    *) return 1 ;;
    esac
}

cat <<'T'
The RDP viewer of con-ng (con-ng-rdp.wasm, con-ng-rdp.js) is under GPL-2.0-only. It contains the
crates below and Rust's standard library. Where a crate leaves a choice, con-ng takes it under
the licence whose text is here.
T
bad=0 n=0
while IFS=$tab read -r crate licence; do
    name=${crate%% *} version=${crate##* v}
    [ "$name" != con-ng-rdp ] || continue
    case $licence in *" AND "*)
        looked "$name" "$licence" || { echo "$name $version: \"$licence\": all of it counts, look at it" >&2; bad=1; continue; } ;;
    esac
    rest=$licence
    # "MIT/Apache-2.0" is the old way to write OR.
    takes=
    for l in MIT BSD-3-Clause BSD-2-Clause ISC Zlib Unicode-3.0; do
        case " $(printf %s "$rest" | tr '()/' '   ') " in *" $l "*) takes="$takes $l" ;; esac
    done
    if [ -z "$takes" ]; then
        echo "$name $version: \"$licence\" does not go with GPL-2.0-only" >&2
        bad=1
        continue
    fi
    source=$(from "$name")
    dir=
    for d in "$crates/$source-$version" "$crates/$source"-[0-9]* "$PWD/$source"; do [ -d "$d" ] && { dir=$d; break; }; done
    texts=
    [ -z "$dir" ] || texts=$(cd "$dir" && find . -maxdepth 1 -type f \( -iname 'licen[cs]e*' -o -iname 'copying*' -o -iname 'copyright*' \) ! -iname '*apache*' ! -iname '*0bsd*' ! -iname '*unlicense*' | sort)
    # A file that only says where the texts are, or is Apache's, is not one.
    if [ -z "$texts" ] || ! (cd "$dir" && cat $texts | tr -s ' \t\r\n' ' ') |
        grep -qi -e 'permission is hereby granted' -e 'redistribution and use in source' -e 'permission to use, copy' -e 'provided .as.is., without any express' -e 'unicode license'; then
        echo "$name $version: no licence's text" >&2
        bad=1
        continue
    fi
    n=$((n + 1))
    printf '\n==== %s %s (%s)\n' "$name" "$version" "$licence"
    for t in $texts; do
        printf '\n'
        tr -d '\r' < "$dir/$t"
    done
done <<L
$list
L
[ $n -gt 0 ] || bad=1
printf '\n==== The standard library of Rust (MIT OR Apache-2.0; its Unicode tables: Unicode-3.0, as above), with compiler-builtins from the same source tree\n\n'
cat "$mit" || bad=1
# The crates that it brings into WebAssembly.
python3 -I - "$notices" <<'P' || bad=1
import html, re, sys
page = open(sys.argv[1], encoding="utf-8").read()
for name in "cfg-if", "dlmalloc", "foldhash", "hashbrown", "rustc-demangle":
    part = re.search(rf"<h3>\S+ {name}-(\d[^<]*)</h3>(.*?)(?=<h3>|\Z)", page, re.S)
    texts = part and [t for n, t in re.findall(r"<summary><code>([^<]*)</code></summary>\s*<pre>(.*?)</pre>", part[2], re.S) if "APACHE" not in n]
    if not texts:
        sys.exit(f"{name}: not in Rust's list of notices")
    licence = html.unescape(re.search(r"<b>License:</b> ([^<]*)", part[2])[1])
    print(f"\n==== {name} {part[1]} ({licence}), in Rust's standard library")
    for t in texts:
        print("\n" + html.unescape(t).strip())
P
exit $bad
