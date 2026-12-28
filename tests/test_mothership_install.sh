#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of installer/mothership/install.sh: its usage, the machine checks, fetching a
# release and verifying it (the manifest's signature, its format and fields, the package's
# size and SHA-256), a first install, --upgrade (and its way back), --uninstall, a script cut
# off in transit, and the release key it carries.
#
# The script runs as a copy holding a test key between its key markers, with
# CON_NG_MS_ROOT=$T/root, CON_NG_MS_URL at a made-up host and TMPDIR=$T/tmp. PATH holds only
# $T/bin (stub commands that record their calls in $T/calls; wget and curl serve files from
# $T/site on disk) and $T/sysbin (links to the few real tools the script needs): no real
# systemctl, useradd, runuser, ss or network; tar is a stub that notes its calls and passes them
# to the real one (on the test's files only); sleep does not sleep. Every run must leave $T/tmp empty and every line
# it prints must start "install.sh: "; a run not meant to install or remove must leave
# $T/root as it was. The terminal the script asks on is a file (CON_NG_MS_TTY), never /dev/tty.
# Run from the repository root.
set -u
P=
script=$PWD/installer/mothership/install.sh
mkrel=$PWD/installer/mothership/tools/make-release.sh
svcfile=$PWD/console/cmd/mothership/mothership.service
relkey=$PWD/installer/slc/keys/release-signing-key.pub.pem
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'chmod -R u+w "${T:?}" 2>/dev/null; rm -rf "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
[ -f "$script" ] || { echo "FAIL: no $script"; exit 1; }
sh -n "$script" || fail "sh -n: the script does not parse"
if command -v dash > /dev/null 2>&1; then dash -n "$script" || fail "dash -n: the script does not parse"; fi

# key-is-the-release-key: the lines between the markers are the release key's PEM.
[ "$(grep -c '^# BEGIN RELEASE KEY$' "$script")" = 1 ] && [ "$(grep -c '^# END RELEASE KEY$' "$script")" = 1 ] ||
    fail "key-is-the-release-key: the markers are not there once each"
sed -n '/^# BEGIN RELEASE KEY$/,/^# END RELEASE KEY$/p' "$script" | sed '1d;$d' > "$T/key-in-script"
cmp -s "$T/key-in-script" "$relkey" || fail "key-is-the-release-key: the key in the script is not $relkey"

# The test keys, and the copy of the script that holds the first one.
openssl genpkey -algorithm ed25519 -out "$T/key.pem" 2> /dev/null
openssl pkey -in "$T/key.pem" -pubout -out "$T/pub.pem"
openssl genpkey -algorithm ed25519 -out "$T/key2.pem" 2> /dev/null
sed -e "/^# BEGIN RELEASE KEY\$/r $T/pub.pem" -e '/^# BEGIN RELEASE KEY$/,/^# END RELEASE KEY$/{/^# /!d;}' "$script" > "$T/install.sh"
sed -n '/^# BEGIN RELEASE KEY$/,/^# END RELEASE KEY$/p' "$T/install.sh" | sed '1d;$d' | cmp -s - "$T/pub.pem" ||
    fail "the test copy does not hold the test key"

# hex: the signature's hex turned into bytes, without xxd, for all 256 byte values, in every
# shell there is.
sed -n '/^    hex_to_bin() {/,/^    }$/p' "$script" > "$T/hex_to_bin.sh"
[ -s "$T/hex_to_bin.sh" ] || fail "hex: no function hex_to_bin in the script"
python3 -I -c 'import sys; sys.stdout.buffer.write(bytes(range(256)))' > "$T/all.bin"
od -An -tx1 "$T/all.bin" | tr -d ' \n' > "$T/all.hex"
for s in sh dash bash busybox; do
    command -v "$s" > /dev/null 2>&1 || continue
    case $s in busybox) set -- busybox sh ;; bash) set -- bash --posix ;; *) set -- "$s" ;; esac
    "$@" -c '. "$1"; hex_to_bin "$(cat "$2")"' x "$T/hex_to_bin.sh" "$T/all.hex" > "$T/all.out" 2> /dev/null
    cmp -s "$T/all.out" "$T/all.bin" || fail "hex: $* does not turn the 256 byte values back"
done

# The stubs, the real tools, the root, the site.
mkdir -p "$T/bin" "$T/sysbin" "$T/root/run/systemd/system" "$T/root/usr/local/bin" "$T/tmp" "$T/site"
for c in useradd chown; do
    printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\nexit 0\n' "$c" "$T" > "$T/bin/$c"
done
# systemctl: is-active fails while the file never-active is there, while there is no service
# file in etc/systemd/system unless the file other-unit is there (a service file elsewhere,
# running), and while down-until-start is there until the run's first start. Each start (start, or
# enable --now) begins an epoch (a line in epochs) and counts is-active anew (lines in actives):
# while crash-loop is there, is-active succeeds twice after the first start of a run, then fails
# for good (after later starts too while old-dies-too is there); while slow-start is there, it
# fails three times after each start, then succeeds. The first start of a run changes the state
# while start-changes is there (db gets a line, new-file appears). Each start makes the state
# directory if it is not there, as systemd does for StateDirectory=. disable --now fails while
# disable-fails is there, and notes in at-disable which of the installed files were still there.
# enable and disable say what they did, on standard error, as the real one does. daemon-reload
# fails while reload-fails is there, enable --now while enable-fails is there.
cat > "$T/bin/systemctl" <<EOT
#!/bin/sh
echo "systemctl \$*" >> "$T/calls"
case "\$*" in
"is-active --quiet mothership")
    [ -e "$T/never-active" ] && exit 3
    [ -e "$T/root/etc/systemd/system/mothership.service" ] || [ -e "$T/other-unit" ] || exit 3
    [ -e "$T/down-until-start" ] && [ ! -s "$T/epochs" ] && exit 3
    echo x >> "$T/actives"
    n=\$(wc -l < "$T/actives")
    e=\$(cat "$T/epochs" 2> /dev/null | wc -l)
    if [ -e "$T/crash-loop" ] && { [ "\$e" -le 1 ] || [ -e "$T/old-dies-too" ]; }; then
        [ "\$n" -le 2 ] || exit 3
    fi
    [ -e "$T/slow-start" ] && [ "\$n" -le 3 ] && exit 3 ;;
"daemon-reload")
    [ -e "$T/reload-fails" ] && { echo "Failed to reload daemon: Access denied" >&2; exit 1; } ;;
"start mothership" | "enable --now mothership")
    [ "\$1" = enable ] && [ -e "$T/enable-fails" ] && { echo "Failed to enable unit: Unit file mothership.service is masked." >&2; exit 1; }
    echo x >> "$T/epochs"
    : > "$T/actives"
    [ -d "$T/root/var/lib/mothership" ] || mkdir -p -m 0700 "$T/root/var/lib/mothership"
    if [ -e "$T/start-changes" ] && [ "\$(wc -l < "$T/epochs")" = 1 ]; then
        echo changed >> "$T/root/var/lib/mothership/db"
        echo new > "$T/root/var/lib/mothership/new-file"
    fi 2> /dev/null
    [ "\$1" = enable ] && echo "Created symlink /etc/systemd/system/multi-user.target.wants/mothership.service." >&2 ;;
"disable --now mothership")
    for f in usr/local/bin/mothership usr/local/bin/mothership.previous etc/systemd/system/mothership.service \\
        usr/local/share/mothership/manifest; do
        [ -e "$T/root/\$f" ] && echo "\$f"
    done > "$T/at-disable"
    [ -e "$T/disable-fails" ] && { echo "Failed to disable unit: Access denied" >&2; exit 1; }
    echo "Removed /etc/systemd/system/multi-user.target.wants/mothership.service." >&2 ;;
esac
exit 0
EOT
# ss -Hltn: the listeners in the file ss-out (none without it).
cat > "$T/bin/ss" <<EOT
#!/bin/sh
echo "ss \$*" >> "$T/calls"
cat "$T/ss-out" 2> /dev/null
exit 0
EOT
# runuser -u USER -- COMMAND...: runs COMMAND (as the test's user).
cat > "$T/bin/runuser" <<EOT
#!/bin/sh
echo "runuser \$*" >> "$T/calls"
while [ \$# -gt 0 ] && [ "\$1" != -- ]; do shift; done
shift
exec "\$@"
EOT
# getent group mothership: there while the file group-exists is there.
printf '#!/bin/sh\necho "getent $*" >> "%s/calls"\n[ "$*" = "group mothership" ] && [ -e "%s/group-exists" ] && { echo "mothership:x:997:"; exit 0; }\nexit 2\n' "$T" "$T" > "$T/bin/getent"
# tar: noted, then the real one; -c... notes its umask in tar-umask, and fails while
# tar-create-fails is there, leaving a part of its file (-cf FILE); while signal-on-tar is
# there, -c... leaves a part, sends the signal named in it to the script (once) and dies, as
# tar does on a Ctrl-C.
realtar=$(command -v tar) || { echo "no tar on this machine"; exit 2; }
cat > "$T/bin/tar" <<EOT
#!/bin/sh
echo "tar \$*" >> "$T/calls"
case "\${1:-}" in
-c*) umask > "$T/tar-umask"
    if [ -e "$T/signal-on-tar" ]; then
        [ "\$1" = -cf ] && echo partial > "\$2"
        sig=\$(cat "$T/signal-on-tar"); mv "$T/signal-on-tar" "$T/signal-on-tar.done"
        kill -s "\$sig" "\$PPID"
        exit 130
    fi
    if [ -e "$T/tar-create-fails" ]; then
        [ "\$1" = -cf ] && echo partial > "\$2"
        echo "tar: mothership: Cannot open: Permission denied" >&2
        exit 2
    fi ;;
esac
exec "$realtar" "\$@"
EOT
# sleep: returns at once (the waits are counted in checks, not in seconds); while
# signal-on-sleep is there, it first sends the signal named in it to the script (once).
cat > "$T/bin/sleep" <<EOT
#!/bin/sh
if [ -e "$T/signal-on-sleep" ]; then
    sig=\$(cat "$T/signal-on-sleep"); mv "$T/signal-on-sleep" "$T/signal-on-sleep.done"
    kill -s "\$sig" "\$PPID"
fi
exit 0
EOT
# date: a later second at each call (20261212T120001Z, 20261212T120002Z, ...).
cat > "$T/bin/date" <<EOT
#!/bin/sh
echo "date \$*" >> "$T/calls"
n=\$(cat "$T/clock" 2> /dev/null || echo 0)
n=\$((n + 1))
echo "\$n" > "$T/clock"
printf '20261212T12%04dZ\\n' "\$n"
EOT
# hostname -f: ms-default.example.
printf '#!/bin/sh\necho "hostname $*" >> "%s/calls"\necho ms-default.example\n' "$T" > "$T/bin/hostname"
# uname: Linux x86_64, unless a test says otherwise (the files uname-s, uname-m).
cat > "$T/bin/uname" <<EOT
#!/bin/sh
echo "uname \$*" >> "$T/calls"
case "\${1:-}" in
-m) cat "$T/uname-m" 2> /dev/null || echo x86_64 ;;
*) cat "$T/uname-s" 2> /dev/null || echo Linux ;;
esac
EOT
# id -u: 0 unless a test says it is somebody else (the file uid); the user mothership exists
# while the file user-exists is there; no other user exists.
cat > "$T/bin/id" <<EOT
#!/bin/sh
echo "id \$*" >> "$T/calls"
[ "\${1:-}" = -u ] && { cat "$T/uid" 2> /dev/null || echo 0; exit 0; }
[ "\${1:-}" = mothership ] && [ -e "$T/user-exists" ] && { echo "uid=998(mothership) gid=998(mothership)"; exit 0; }
exit 1
EOT
# wget -q -O FILE URL and curl -fsSL -o FILE URL: URL under the test's base, from $T/site.
U=https://downloads.example.invalid/con-ng/mothership
for c in wget curl; do
    cat > "$T/bin/$c" <<EOT
#!/bin/sh
echo "$c \$*" >> "$T/calls"
out= url=
while [ \$# -gt 0 ]; do
    case "\$1" in -O|-o) out=\$2; shift 2 ;; -*) shift ;; *) url=\$1; shift ;; esac
done
[ -n "\$out" ] || exit 2
: > "\$out"
case "\$url" in "$U"/*) f="$T/site/\${url#"$U"/}" ;; *) exit 4 ;; esac
# Not there: what each prints on a 404 with those options (wget -q nothing, curl -S a line).
[ -f "\$f" ] || { [ "$c" = curl ] && echo "curl: (22) The requested URL returned error: 404" >&2; exit 8; }
cat "\$f" > "\$out"
EOT
done
chmod +x "$T/bin/"*
for c in sh cat cp mv rm rmdir mkdir mktemp chmod sed wc tr cut head tail grep od gzip sha256sum openssl sort timeout; do
    p=$(command -v "$c") || { echo "no $c on this machine"; exit 2; }
    ln -s "$p" "$T/sysbin/$c"
done
# Variants of PATH: without wget, without wget and curl, without runuser, without openssl,
# with an old openssl.
variant() { # NAME COMMAND-TO-DROP...: $T/NAME, a copy of $T/bin and $T/sysbin without them
    d=$T/$1; shift
    mkdir "$d"; cp -P "$T/bin/"* "$T/sysbin/"* "$d/"
    for c in "$@"; do rm -f "$d/$c"; done
}
variant nowget wget
variant nofetch wget curl
variant norunuser runuser
variant noopenssl openssl
variant oldopenssl openssl
variant badmktemp mktemp
variant noss ss
variant nosbin useradd runuser
variant uninstallonly openssl wget curl useradd runuser tar gzip sha256sum getent
printf '#!/bin/sh\necho "mktemp: failed to create directory via template" >&2\nexit 1\n' > "$T/badmktemp/mktemp"
chmod +x "$T/badmktemp/mktemp"
printf '#!/bin/sh\necho "openssl $*" >> "%s/calls"\n[ "${1:-}" = version ] && echo "OpenSSL 1.1.1w  11 Sep 2023"\nexit 0\n' "$T" > "$T/oldopenssl/openssl"
chmod +x "$T/oldopenssl/openssl"

listing() { find "$T/root" -exec stat -c '%n %a %s %Y' {} + | sort; }
fresh_root() { # $T/root as a machine without mothership
    rm -rf "${T:?}/root"; mkdir -p "$T/root/run/systemd/system" "$T/root/usr/local/bin"
}
# names: $T/root's paths with mode, and size and time for all but directories (whose time
# changes when an entry goes).
names() { find "$T/root" \( -type d -printf '%p %m\n' \) -o \( ! -type d -printf '%p %m %s %T@\n' \) | sort; }
# What a run may do, set around it as P is: CHANGES=1 lets it change $T/root; GONE (paths,
# space-separated) lets it remove those and change nothing else; TTY is the terminal it asks
# on (CON_NG_MS_TTY; by default a file that is not there: no terminal); WAIT is
# CON_NG_MS_WAIT, HOLD CON_NG_MS_HOLD.
CHANGES= GONE= TTY= WAIT= HOLD=
# The script is started with INT and HUP at their defaults: a shell cannot trap a signal
# ignored when it started, and a run under nohup, or as a background job of a script (the
# build VM's runs are both), ignores them, so the interruption cases would test nothing.
# (By its path: the script's PATH is the test's stubs.)
envp=$(command -v env)
if "$envp" --default-signal=INT,HUP true 2> /dev/null; then
    dfl="$envp --default-signal=INT,HUP"
else
    dfl=
    (trap - INT HUP; trap) | grep -q . && echo "SKIP: INT and HUP may be ignored here (no env --default-signal)"
fi
run() { # NAME ARGS...: the script with ARGS; rc, $T/out (stdout and stderr), $T/calls
    n=$1; shift
    : > "$T/calls"
    rm -f "$T/epochs" "$T/actives"
    before=$(listing)
    names > "$T/names.before"
    PATH=${P:-$T/bin:$T/sysbin} CON_NG_MS_ROOT=$T/root CON_NG_MS_URL=$U TMPDIR=$T/tmp \
        CON_NG_MS_TTY=${TTY:-$T/no-tty} CON_NG_MS_WAIT=$WAIT CON_NG_MS_HOLD=$HOLD \
        $dfl /bin/sh "$T/install.sh" "$@" > "$T/out" 2>&1 < /dev/null
    rc=$?
    if [ -n "$GONE" ]; then
        for g in $GONE; do
            grep -qF -- "$g " "$T/names.before" || fail "$n: $g was not there before"
            grep -vF -- "$g " "$T/names.before" > "$T/names.want"; mv "$T/names.want" "$T/names.before"
        done
        names | cmp -s - "$T/names.before" ||
            fail "$n: not only $GONE went: $(names | diff "$T/names.before" - | grep '^[<>]')"
    elif [ -z "$CHANGES" ] && [ "$before" != "$(listing)" ]; then
        fail "$n: $T/root was changed"
    fi
    [ -z "$(ls -A "$T/tmp")" ] || { fail "$n: work files were left: $(ls -A "$T/tmp")"; rm -rf "${T:?}/tmp/"*; }
    if grep -qv '^install.sh: ' "$T/out"; then fail "$n: a line without \"install.sh: \": $(grep -v '^install.sh: ' "$T/out")"; fi
}
expect() { # NAME RC TEXT ARGS...: run, then rc is RC and the output holds TEXT
    en=$1 erc=$2 etext=$3; shift 3
    run "$en" "$@"
    [ "$rc" = "$erc" ] || fail "$en: rc $rc, not $erc: $(cat "$T/out")"
    grep -qF -- "$etext" "$T/out" || fail "$en: no \"$etext\" in: $(cat "$T/out")"
}
nofetch() { # NAME: no wget or curl call in the last run
    if grep -q '^wget\|^curl' "$T/calls"; then fail "$1: fetched: $(grep '^wget\|^curl' "$T/calls")"; fi
}
nopackage() { # NAME: only the manifest and its signature were fetched in the last run, no
    # other URL (a package under releases/ or anywhere else)
    np=$(grep -c '^wget\|^curl' "$T/calls")
    [ "$np" = 2 ] || fail "$1: $np fetches, not 2: $(grep '^wget\|^curl' "$T/calls")"
    if grep '^wget\|^curl' "$T/calls" | grep -qv ' https://[^ ]*/manifest$\| https://[^ ]*/manifest\.sig$'; then
        fail "$1: fetched more than the manifest: $(grep '^wget\|^curl' "$T/calls")"
    fi
}
refused() { # NAME TEXT ARGS...: exit 1 with TEXT, not verified
    expect "$@"
    grep -q 'verified' "$T/out" && fail "$1: verified"
}

# usage
USAGE='usage: install.sh [--upgrade | --uninstall] [--version VERSION] [--name HOST] [--help]'
for args in '--upgrade --uninstall' '--uninstall --upgrade' '--upgrade --name h.example' '--name h.example --upgrade' \
    '--uninstall --name h.example' '--name h.example --uninstall' '--bogus' 'install' '--version' '--name' \
    '--version ../x' '--version 1/2' '--upgrade --version' '--version -x' '--version --upgrade' \
    '--version ..' '--version .1' '--version -' '--uninstall --version 0.2.0' '--version 0.2.0 --uninstall'; do
    # shellcheck disable=SC2086
    expect "usage ($args)" 2 "$USAGE" $args
    [ -s "$T/calls" ] && fail "usage ($args): commands were run: $(cat "$T/calls")"
done
expect "usage (--help)" 0 "$USAGE" --help
[ -s "$T/calls" ] && fail "usage (--help): commands were run: $(cat "$T/calls")"

# The releases: 0.2.0 by the test key, 0.9 by it, 0.2.0 by another key.
COMMIT=0123456789abcdef0123456789abcdef01234567
SERIAL=1765500000
mkdir "$T/bins"
# The made-up mothership: version; -state DIR -name HOST init prints what the real one does
# in short and leaves a file in DIR, or fails while the file init-fails is there.
for v in 0.2.0 0.9 1.0 1.1; do
    cat > "$T/bins/$v" <<EOT
#!/bin/sh
[ "\${1:-}" = version ] && { echo "mothership $v"; exit 0; }
state= name=
while [ \$# -gt 1 ]; do
    case "\$1" in -state) state=\$2 ;; -name) name=\$2 ;; *) exit 2 ;; esac
    shift 2
done
[ "\${1:-}" = init ] && [ -n "\$state" ] && [ -n "\$name" ] || exit 2
[ -e "$T/init-fails" ] && { echo "mothership: init: no good" >&2; exit 1; }
echo "\$name" > "\$state/made"
echo "mothership made in \$state"
echo "Log in as admin with the password admin at once: the first login makes you change it."
EOT
    chmod +x "$T/bins/$v"
done
release() { # VERSION KEY OUT-DIR [SERIAL]
    CON_NG_RELEASE_SERIAL_ANY=1 sh "$mkrel" "$1" "$T/bins/$1" "$svcfile" "$COMMIT" "${4:-$SERIAL}" "$3" "$2" > /dev/null || fail "make-release $1 $3"
}
release 0.2.0 "$T/key.pem" "$T/rel"
release 0.9 "$T/key.pem" "$T/rel"
release 0.2.0 "$T/key2.pem" "$T/rel2"
P020=con-ng-mothership-0.2.0-linux-amd64.tar.gz
serve() { # RELEASE-DIR [AS-VERSION]: the site serves it as latest and as releases/AS-VERSION
    sv=${2:-${1##*/}}
    rm -rf "${T:?}/site"; mkdir -p "$T/site/latest" "$T/site/releases/$sv"
    cp "$1/"* "$T/site/releases/$sv/"
    cp "$1/manifest" "$1/manifest.sig" "$T/site/latest/"
}
sign() { # MANIFEST [KEY]: MANIFEST.sig, as make-release.sh makes it
    openssl pkeyutl -sign -inkey "${2:-$T/key.pem}" -rawin -in "$1" -out "$T/sig.bin"
    od -An -tx1 "$T/sig.bin" | tr -d ' \n' > "$1.sig"
    echo >> "$1.sig"
}
copyrel() { # NAME: $T/NAME, a copy of the 0.2.0 release to change
    rm -rf "${T:?}/$1"; cp -r "$T/rel/0.2.0" "$T/$1"
}

# The machine checks: refused before anything is fetched.
serve "$T/rel/0.2.0"
echo Darwin > "$T/uname-s"
refused not-linux 1 'Linux'; nofetch not-linux
rm "$T/uname-s"
echo aarch64 > "$T/uname-m"
refused not-amd64 1 'install.sh: only 64-bit x86 (amd64) is packaged; this machine is aarch64'; nofetch not-amd64
rm "$T/uname-m"
rmdir "$T/root/run/systemd/system"
refused no-systemd 1 'install.sh: this machine does not run systemd'; nofetch no-systemd
mkdir "$T/root/run/systemd/system"
echo 1000 > "$T/uid"
refused not-root 1 'root'; nofetch not-root
rm "$T/uid"
# (P is set and cleared around each run: an assignment before a function call may outlive it.)
P=$T/noopenssl; refused no-openssl 1 'openssl'; nofetch no-openssl
P=$T/norunuser; refused no-runuser 1 'runuser'; nofetch no-runuser
P=$T/nofetch; refused no-wget-or-curl 1 'wget'; nofetch no-wget-or-curl
P=$T/oldopenssl; refused old-openssl 1 'OpenSSL 3.0'; nofetch old-openssl
P=
grep -q 'OpenSSL 1.1.1w' "$T/out" || fail "old-openssl: the version found is not named: $(cat "$T/out")"

P=$T/badmktemp; refused no-work-dir 1 'install.sh: cannot make a work directory'; nofetch no-work-dir; P=
grep -q 'failed to create' "$T/out" && fail "no-work-dir: mktemp's own message printed"

# Verified (and installed): latest, then a named version; with wget, then with curl only.
# From here to the first install's tests, the terminal answers ms.example when asked the name.
echo ms.example > "$T/tty-answer"
TTY=$T/tty-answer
CHANGES=1; expect latest 0 'install.sh: verified 0.2.0'; CHANGES=; fresh_root
grep -q "^wget -q -O [^ ]* $U/latest/manifest\$" "$T/calls" || fail "latest: manifest not fetched: $(cat "$T/calls")"
grep -q "^wget -q -O [^ ]* $U/latest/manifest.sig\$" "$T/calls" || fail "latest: signature not fetched: $(cat "$T/calls")"
grep -q "^wget -q -O [^ ]* $U/releases/0.2.0/$P020\$" "$T/calls" || fail "latest: package not fetched: $(cat "$T/calls")"
CHANGES=1; expect version 0 'install.sh: verified 0.2.0' --version 0.2.0; CHANGES=; fresh_root
grep -q "^wget -q -O [^ ]* $U/releases/0.2.0/manifest\$" "$T/calls" || fail "version: not the release's manifest: $(cat "$T/calls")"
grep -q "latest" "$T/calls" && fail "version: latest fetched"
P=$T/nowget CHANGES=1; expect curl-only 0 'install.sh: verified 0.2.0'; P= CHANGES=; fresh_root
grep -q "^curl -fsSL -o [^ ]* $U/releases/0.2.0/$P020\$" "$T/calls" || fail "curl-only: not fetched with curl: $(cat "$T/calls")"
grep -q '^wget' "$T/calls" && fail "curl-only: wget called"

# Nothing to fetch.
rm -rf "${T:?}/site"; mkdir "$T/site"
refused no-release 1 'fetch'
P=$T/nowget; refused no-release-curl 1 'install.sh: curl: (22)'; P=

# The signature.
copyrel bad; sed -i 's/^serial 1/serial 2/' "$T/bad/manifest"; serve "$T/bad" 0.2.0
refused bad-signature 1 'signature'; nopackage bad-signature
grep -qx "install.sh: the manifest's signature does not verify with the con-ng release key: refused; if a release was published a minute ago, try again" "$T/out" ||
    fail "bad-signature: not the message asked for: $(cat "$T/out")"
serve "$T/rel2/0.2.0"
refused wrong-key 1 'signature'; nopackage wrong-key
for s in 'not a signature' "$(cut -c 3- "$T/rel/0.2.0/manifest.sig")" "$(tr a-f A-F < "$T/rel/0.2.0/manifest.sig")" ''; do
    copyrel bad; printf '%s\n' "$s" > "$T/bad/manifest.sig"; serve "$T/bad" 0.2.0
    refused "sig-not-hex ($s)" 1 'signature'; nopackage "sig-not-hex ($s)"
done
copyrel bad; { cat "$T/rel/0.2.0/manifest.sig"; cat "$T/rel/0.2.0/manifest.sig"; } > "$T/bad/manifest.sig"; serve "$T/bad" 0.2.0
refused "sig-not-hex (two lines)" 1 'signature'; nopackage "sig-not-hex (two lines)"

# The format, the version, the fields: each manifest signed with the test key.
copyrel bad; sed -i '1s/ 1$/ 2/' "$T/bad/manifest"; sign "$T/bad/manifest"; serve "$T/bad" 0.2.0
refused unknown-format 1 'install.sh: this release has a format this script does not know (con-ng-mothership-release 2): fetch the current install.sh'
nopackage unknown-format
serve "$T/rel/0.9" 1.0
refused version-mismatch 1 '0.9' --version 1.0; nopackage version-mismatch
grep -q '1\.0' "$T/out" || fail "version-mismatch: the version asked for is not named: $(cat "$T/out")"
# A field outside its alphabet (sed expressions on the manifest).
size=$(wc -c < "$T/rel/0.2.0/$P020" | tr -d ' ')
sha=$(sha256sum < "$T/rel/0.2.0/$P020" | cut -d' ' -f1)
for e in "s|$P020|../x|" "s|$P020|x/$P020|" "s|$P020|con-ng-mothership-0.9-linux-amd64.tar.gz|" \
    's|^version .*|version 0.2.0/x|' 's|^version .*|version |' 's|^serial .*|serial 12x|' 's|^serial .*|serial |' \
    's|^commit .*|commit 0123|' 's|^commit .*|commit 0123456789ABCDEF0123456789abcdef01234567|' \
    "s| $size | 1${size}x |" "s| $sha\$| ${sha}0|" "s| $sha\$| $(echo "$sha" | cut -c 2-)|" "s| $sha\$| $sha extra|" \
    's|^package linux-amd64 |package linux-arm64 |' '$a\
extra line' '/^commit/d' '2{h;d};3{G}'; do
    copyrel bad; sed -i "$e" "$T/bad/manifest"; sign "$T/bad/manifest"; serve "$T/bad" 0.2.0
    cmp -s "$T/bad/manifest" "$T/rel/0.2.0/manifest" && fail "field ($e): the manifest was not changed"
    refused "field ($e)" 1 'install.sh: the manifest is signed but not valid: '; nopackage "field ($e)"
done
copyrel bad; sed -i "s|$P020|../x|" "$T/bad/manifest"; sign "$T/bad/manifest"; serve "$T/bad" 0.2.0
cp "$T/bad/$P020" "$T/site/releases/x"
refused name-with-slash 1 'package'; nopackage name-with-slash
# A version that starts with neither a letter nor a digit (version and package name both).
for v in .. -x .1; do
    copyrel bad; sed -i "s|0\.2\.0|$v|g" "$T/bad/manifest"; sign "$T/bad/manifest"; serve "$T/bad" 0.2.0
    grep -q "^version $v\$" "$T/bad/manifest" || fail "version-start ($v): not set up"
    refused "version-start ($v)" 1 'install.sh: the manifest is signed but not valid: its version'
    nopackage "version-start ($v)"
done
# The manifest must be the five lines exactly: an unterminated sixth line, a trailing blank
# line, a last line without its newline.
copyrel bad; printf 'extra' >> "$T/bad/manifest"; sign "$T/bad/manifest"; serve "$T/bad" 0.2.0
[ "$(wc -l < "$T/bad/manifest")" -eq 5 ] || fail "unterminated-line: not set up"
refused unterminated-line 1 'install.sh: the manifest is signed but not valid: '; nopackage unterminated-line
copyrel bad; echo >> "$T/bad/manifest"; sign "$T/bad/manifest"; serve "$T/bad" 0.2.0
refused trailing-blank 1 'install.sh: the manifest is signed but not valid: '; nopackage trailing-blank
copyrel bad; printf '%s' "$(cat "$T/rel/0.2.0/manifest")" > "$T/bad/manifest"; sign "$T/bad/manifest"; serve "$T/bad" 0.2.0
refused no-last-newline 1 'install.sh: the manifest is signed but not valid: '; nopackage no-last-newline

# The package.
copyrel bad; head -c $((size - 1)) "$T/rel/0.2.0/$P020" > "$T/bad/$P020"; serve "$T/bad" 0.2.0
refused package-short 1 'size'
copyrel bad; head -c $((size - 1)) "$T/rel/0.2.0/$P020" > "$T/bad/$P020"
if [ "$(tail -c 1 "$T/rel/0.2.0/$P020")" = Z ]; then printf Y >> "$T/bad/$P020"; else printf Z >> "$T/bad/$P020"; fi
[ "$(wc -c < "$T/bad/$P020" | tr -d ' ')" = "$size" ] && ! cmp -s "$T/bad/$P020" "$T/rel/0.2.0/$P020" || fail "package-changed: not set up"
serve "$T/bad" 0.2.0
refused package-changed 1 'SHA-256'
rm "$T/site/releases/0.2.0/$P020"
refused package-missing 1 'fetch'
TTY=

# The first install (a plain run) and --uninstall, on $T/root made anew for each.
serve "$T/rel/0.2.0"
B=$T/root/usr/local/bin/mothership
S=$T/root/etc/systemd/system/mothership.service
M=$T/root/usr/local/share/mothership/manifest
D=$T/root/var/lib/mothership
mkdir "$T/pkg"; tar -xzf "$T/rel/0.2.0/$P020" -C "$T/pkg"
INIT_LINE='Log in as admin with the password admin at once: the first login makes you change it.'
order() { # NAME PATTERN...: each PATTERN (grep, on $T/calls) first matches after the one before
    on=$1; shift; last=0
    for pat in "$@"; do
        ln=$(grep -n -- "$pat" "$T/calls" | head -n 1 | cut -d: -f1)
        if [ -z "$ln" ]; then fail "$on: no call $pat: $(cat "$T/calls")"; return; fi
        [ "$ln" -gt "$last" ] || fail "$on: $pat is not after the call before it: $(cat "$T/calls")"
        last=$ln
    done
}
# snap FILE: $T/root but var/backups: each path's type and mode, each file's SHA-256.
snap() {
    { find "$T/root" -path "$T/root/var/backups" -prune -o -printf '%P %y %m\n'
      find "$T/root" -path "$T/root/var/backups" -prune -o -type f -exec sha256sum {} +; } | sort > "$1"
}
installs() { # NAME ARGS...: a first install with ARGS on a fresh root: done
    i_n=$1; shift
    fresh_root
    CHANGES=1; expect "$i_n" 0 'install.sh: mothership 0.2.0 is installed.' "$@"; CHANGES=
}

# fresh
installs fresh --name ms.example
order fresh '^ss -Hltn$' '^wget .*/latest/manifest$' '^useradd --system ' '^chown mothership:mothership ' \
    '^runuser -u mothership -- .* init$' '^systemctl daemon-reload$' '^systemctl enable --now mothership$' \
    '^systemctl is-active --quiet mothership$'
grep -qx "useradd --system --user-group --home-dir $D --shell /usr/sbin/nologin mothership" "$T/calls" ||
    fail "fresh: not the useradd asked for: $(grep '^useradd' "$T/calls")"
grep -qx "chown mothership:mothership $D" "$T/calls" || fail "fresh: the state not given to mothership: $(cat "$T/calls")"
grep -qx "runuser -u mothership -- $B -state $D -name ms.example init" "$T/calls" ||
    fail "fresh: not the init asked for: $(grep '^runuser' "$T/calls")"
grep -q -- '-admin' "$T/calls" && fail "fresh: an admin made apart from init: $(grep -- '-admin' "$T/calls")"
[ "$(grep -c '^runuser' "$T/calls")" = 1 ] || fail "fresh: runuser more than once: $(grep '^runuser' "$T/calls")"
cmp -s "$B" "$T/pkg/mothership" || fail "fresh: the program is not the package's"
[ "$(stat -c %a "$B")" = 755 ] || fail "fresh: the program's mode is $(stat -c %a "$B")"
cmp -s "$S" "$T/pkg/mothership.service" || fail "fresh: the service file is not the package's"
[ "$(stat -c %a "$S")" = 644 ] || fail "fresh: the service file's mode is $(stat -c %a "$S")"
cmp -s "$M" "$T/site/latest/manifest" || fail "fresh: the saved manifest is not the one served"
[ "$(stat -c %a "$D")" = 700 ] || fail "fresh: the state's mode is $(stat -c %a "$D")"
[ "$(cat "$D/made" 2> /dev/null)" = ms.example ] || fail "fresh: init did not make the state"
[ -e "$T/root/usr/local/share/mothership/LICENSE" ] || [ -e "$T/root/usr/local/bin/LICENSE" ] &&
    fail "fresh: LICENSE put beside the program"
cat > "$T/last" <<EOT
install.sh: checking that mothership 0.2.0 keeps running (10 seconds in a row, within 60)
install.sh: mothership 0.2.0 is installed.
install.sh: Web UI: https://ms.example/
install.sh: Units link to: ms.example port 7022
install.sh: Open TCP 443 and 7022 in your firewall if it has one.
install.sh: mothership made in $D
install.sh: Log in now as admin, password admin: the first login makes you change it.
EOT
tail -n 7 "$T/out" | cmp -s - "$T/last" || fail "fresh: not the last lines asked for: $(cat "$T/out")"
[ "$(grep -c 'Log in' "$T/out")" = 1 ] || fail "fresh: the admin line not said once: $(cat "$T/out")"

# already-there: each of the three signs alone; an empty state directory is not one.
for sign in program unit state; do
    fresh_root
    case $sign in
    program) echo x > "$B" ;;
    unit) mkdir -p "${S%/*}"; echo x > "$S" ;;
    state) mkdir -p "$D"; echo x > "$D/.db" ;;
    esac
    refused "already-there ($sign)" 1 \
        'install.sh: mothership is already on this machine (version unknown): run install.sh --upgrade to upgrade it' \
        --name ms.example
    nofetch "already-there ($sign)"
    grep -q '^useradd\|^runuser\|^systemctl' "$T/calls" && fail "already-there ($sign): changed something: $(cat "$T/calls")"
    grep -q '^install.sh: it is not whole .*missing:.*manifest' "$T/out" &&
        grep -q "install.sh --uninstall, then rm -rf $D " "$T/out" ||
        fail "already-there ($sign): not said it is not whole and how to remove it: $(cat "$T/out")"
done
fresh_root; echo x > "$B"; mkdir -p "${M%/*}"; cp "$T/rel/0.9/manifest" "$M"
refused already-there-version 1 'install.sh: mothership is already on this machine (0.9): run install.sh --upgrade' \
    --name ms.example
nofetch already-there-version
grep -q 'not whole' "$T/out" && fail "already-there-version: a whole install called not whole: $(cat "$T/out")"
fresh_root; mkdir -p "$D"
CHANGES=1; expect empty-state 0 'install.sh: mothership 0.2.0 is installed.' --name ms.example; CHANGES=

# port-busy: a listener on 443 or 7022 (ss -Hltn); one on another port is no matter; no ss.
for pl in '443 LISTEN 0 4096 0.0.0.0:443 0.0.0.0:*' '7022 LISTEN 0 128 [::]:7022 [::]:*' \
    '443 LISTEN 0 4096 *:443 *:*' '7022 LISTEN 0 4096 127.0.0.1%lo:7022 0.0.0.0:*'; do
    fresh_root
    printf 'LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\n%s\n' "${pl#* }" > "$T/ss-out"
    refused "port-busy (${pl#* })" 1 "port ${pl%% *}" --name ms.example
    nofetch "port-busy (${pl#* })"
done
printf 'LISTEN 0 4096 0.0.0.0:4430 0.0.0.0:*\nLISTEN 0 4096 0.0.0.0:17022 0.0.0.0:*\n' > "$T/ss-out"
installs other-ports --name ms.example
rm "$T/ss-out"
P=$T/noss; installs no-ss --name ms.example; P=
grep -q '^install.sh: .*ss' "$T/out" || fail "no-ss: no note: $(cat "$T/out")"

# bad-name: refused, nothing changed (run checks $T/root), nothing fetched; the longest
# allowed, an IPv6 address and a name from the terminal.
long253=$(printf '%0253d' 0 | tr 0 a)
for nm in 'a b' 'x;y' "${long253}a" '' 'a/b' 'a_b' "$(printf 'a\nb')" -x .x - . -name .ms.example; do
    fresh_root
    refused "bad-name ($nm)" 1 'install.sh: ' --name "$nm"
    nofetch "bad-name ($nm)"
    grep -q 'letters, digits' "$T/out" || fail "bad-name ($nm): the rule is not said: $(cat "$T/out")"
done
installs name-253 --name "$long253"
installs name-ipv6-loopback --name ::1
grep -qx 'install.sh: Web UI: https://\[::1\]/' "$T/out" || fail "name-ipv6-loopback: not the web UI's URL: $(cat "$T/out")"
installs name-ipv6 --name fd00::1
grep -qx 'install.sh: Web UI: https://\[fd00::1\]/' "$T/out" || fail "name-ipv6: not the web UI's URL: $(cat "$T/out")"
grep -qx 'install.sh: Units link to: fd00::1 port 7022' "$T/out" || fail "name-ipv6: not the link: $(cat "$T/out")"
for nm in 'a b' -x .x; do
    printf '%s\n' "$nm" > "$T/tty-bad"
    fresh_root; TTY=$T/tty-bad; refused "tty-bad-name ($nm)" 1 'letters, digits'; TTY=
    nofetch "tty-bad-name ($nm)"
done

# no-tty: standard input /dev/null, no terminal: without --name refused, with it done.
fresh_root
refused no-tty 1 'install.sh: give --name HOST (there is no terminal to ask on)'
nofetch no-tty
installs no-tty-name --name ms.example

# tty-name: the name answered on the terminal; an empty answer takes hostname -f.
echo ms2.example > "$T/tty-ms2"
TTY=$T/tty-ms2; installs tty-name; TTY=
grep -q '^runuser .* -name ms2.example init$' "$T/calls" || fail "tty-name: not init with ms2.example: $(cat "$T/calls")"
grep -q 'Name or address the units reach this machine by \[ms-default.example\]: ' "$T/tty-ms2" ||
    fail "tty-name: not asked on the terminal: $(cat "$T/tty-ms2")"
grep -q 'Name or address' "$T/out" && fail "tty-name: asked on standard error, not on the terminal"
echo > "$T/tty-empty"
TTY=$T/tty-empty; installs tty-default; TTY=
grep -q '^runuser .* -name ms-default.example init$' "$T/calls" || fail "tty-default: not init with hostname -f: $(cat "$T/calls")"

# init-fails: nothing started, the program and its service file taken away again.
touch "$T/init-fails"; fresh_root
CHANGES=1; expect init-fails 1 'install.sh: mothership: init: no good' --name ms.example; CHANGES=
rm "$T/init-fails"
grep -q '^systemctl enable' "$T/calls" && fail "init-fails: enabled: $(cat "$T/calls")"
[ -e "$B" ] || [ -e "$S" ] || [ -e "$M" ] && fail "init-fails: the program, its service file or the manifest was left"
[ -e "$D" ] || [ -e "${M%/*}" ] && fail "init-fails: the state directory or ${M%/*}, made by this run, was left"
# init-fails-kept: what was there before stays as it was: $SHARE with a file and a manifest,
# an empty state directory; a stray X.new (a link to a file elsewhere, a file) is removed,
# never written through.
fresh_root
mkdir -p "${M%/*}" "$D" "${S%/*}"
echo keep > "${M%/*}/notes"; cp "$T/rel/0.9/manifest" "$M"
echo outside > "$T/outside"; ln -s "$T/outside" "$B.new"; echo stray > "$S.new"
touch "$T/init-fails"
CHANGES=1; expect init-fails-kept 1 'mothership init failed' --name ms.example; CHANGES=
rm "$T/init-fails"
[ "$(cat "$T/outside")" = outside ] || fail "init-fails-kept: written through the link $B.new"
[ "$(cat "${M%/*}/notes" 2> /dev/null)" = keep ] || fail "init-fails-kept: a file in ${M%/*} was removed"
cmp -s "$M" "$T/rel/0.9/manifest" || fail "init-fails-kept: the manifest there before was not put back"
[ -d "$D" ] || fail "init-fails-kept: the state directory there before was removed"
for f in "$B" "$B.new" "$S" "$S.new" "$M.new"; do
    [ -e "$f" ] || [ -L "$f" ] && fail "init-fails-kept: $f was left"
done
CHANGES=1; expect init-fails-again 0 'install.sh: mothership 0.2.0 is installed.' --name ms.example; CHANGES=

# put-fails: the service file cannot be written (its directory read-only; not as root, who
# can write there all the same): the program taken away again, nothing run.
if [ "$(id -u)" != 0 ]; then
    fresh_root; mkdir -p "${S%/*}"; chmod 0555 "${S%/*}"
    CHANGES=1; expect put-fails 1 'taken away again' --name ms.example; CHANGES=
    chmod 0755 "${S%/*}"
    [ -e "$B" ] || [ -e "$B.new" ] || [ -e "$M" ] && fail "put-fails: the program or the manifest was left"
    grep -q '^runuser\|^systemctl' "$T/calls" && fail "put-fails: ran: $(cat "$T/calls")"
fi

# never-active: the service never comes up: said, with journalctl, with init's output and how to
# go on; what was installed is left.
GO_ON="install.sh: to go on: fix the cause (journalctl -u mothership), then systemctl restart mothership; or start over with install.sh --uninstall and rm -rf $D"
GO_ON_ENABLE="install.sh: to go on: fix the cause (journalctl -u mothership), then systemctl daemon-reload, then systemctl enable --now mothership; or start over with install.sh --uninstall and rm -rf $D"
touch "$T/never-active"; fresh_root
WAIT=2 CHANGES=1; expect never-active 1 'journalctl -u mothership' --name ms.example; WAIT= CHANGES=
grep -q '^systemctl enable --now mothership$' "$T/calls" || fail "never-active: not enabled: $(cat "$T/calls")"
[ "$(grep -c '^systemctl is-active --quiet mothership$' "$T/calls")" -ge 2 ] || fail "never-active: asked once only"
[ -e "$B" ] && [ -e "$S" ] && [ -e "$M" ] || fail "never-active: what was installed was taken away"
grep -q 'is installed' "$T/out" && fail "never-active: said installed"
grep -q 'did not stay up' "$T/out" || fail "never-active: not said it did not stay up: $(cat "$T/out")"
grep -qxF "$GO_ON" "$T/out" || fail "never-active: not said how to go on: $(cat "$T/out")"
grep -qx "install.sh:   mothership made in $D" "$T/out" && grep -qxF "install.sh:   $INIT_LINE" "$T/out" ||
    fail "never-active: init's output not shown: $(cat "$T/out")"
grep -q 'checking that mothership 0.2.0 keeps running' "$T/out" || fail "never-active: the check does not name 0.2.0: $(cat "$T/out")"
# never-active-again: run again, a plain install is refused (it is there, whole); --upgrade,
# still down, takes the way back (the same files, the state put back); once it can start,
# --upgrade installs 0.2.0 again through the upgrade's way (stopped, the state copied, started):
# mothership.previous is not made from it.
refused never-active-again 1 'install.sh: mothership is already on this machine (0.2.0): run install.sh --upgrade' --name ms.example
grep -q 'not whole' "$T/out" && fail "never-active-again: called not whole: $(cat "$T/out")"
snap "$T/snap.before"
WAIT=2 CHANGES=1; expect never-active-upgrade-down 1 'install.sh: 0.2.0 did not stay up; 0.2.0 as it was is back, with its state.' --upgrade; WAIT= CHANGES=
rm "$T/never-active"
grep -q 'install.sh: mothership 0.2.0 is installed but not running: installing it again' "$T/out" ||
    fail "never-active-upgrade-down: not said it installs it again: $(cat "$T/out")"
grep -q 'already' "$T/out" && fail "never-active-upgrade-down: said already: $(cat "$T/out")"
snap "$T/snap.after"
cmp -s "$T/snap.before" "$T/snap.after" || fail "never-active-upgrade-down: not put back: $(diff "$T/snap.before" "$T/snap.after")"
touch "$T/down-until-start"
cp "$D/made" "$T/made.before"
CHANGES=1; expect never-active-upgrade 0 'install.sh: mothership 0.2.0 was installed again and keeps running. The state before it is in ' --upgrade; CHANGES=
rm "$T/down-until-start"
order never-active-upgrade '^systemctl is-active --quiet mothership$' '^systemctl stop mothership$' '^tar -cf ' \
    '^systemctl daemon-reload$' '^systemctl start mothership$'
[ -e "$B.previous" ] && fail "never-active-upgrade: mothership.previous made from the same version"
cmp -s "$B" "$T/pkg/mothership" && cmp -s "$S" "$T/pkg/mothership.service" && cmp -s "$M" "$T/site/latest/manifest" ||
    fail "never-active-upgrade: not 0.2.0's files"
cmp -s "$D/made" "$T/made.before" || fail "never-active-upgrade: the state was changed"
grep -q '^runuser\|^useradd' "$T/calls" && fail "never-active-upgrade: init or useradd: $(cat "$T/calls")"
rm -rf "${T:?}/root/var/backups"
# reload-fails, enable-fails: said, with init's output and how to go on (enable it).
for f in reload enable; do
    touch "$T/$f-fails"; fresh_root
    CHANGES=1; expect "$f-fails" 1 "systemctl " --name ms.example; CHANGES=
    rm "$T/$f-fails"
    grep -qxF "$GO_ON_ENABLE" "$T/out" || fail "$f-fails: not said how to go on: $(cat "$T/out")"
    grep -qx "install.sh:   mothership made in $D" "$T/out" || fail "$f-fails: init's output not shown: $(cat "$T/out")"
    grep -q 'is installed' "$T/out" && fail "$f-fails: said installed"
    [ -e "$B" ] && [ -e "$S" ] || fail "$f-fails: what was installed was taken away"
done
grep -q '^install.sh: Failed to enable unit' "$T/out" || fail "enable-fails: systemctl's error not shown: $(cat "$T/out")"
# install-interrupted: a signal while the first install waits for it to stay up: init's output
# kept and shown, how to go on said; what was installed is left.
for sig in INT TERM; do
    fresh_root; echo "$sig" > "$T/signal-on-sleep"
    CHANGES=1; expect "install-interrupted-$sig" 1 'install.sh: interrupted; what was installed is left as it is' --name ms.example; CHANGES=
    [ -e "$T/signal-on-sleep.done" ] || fail "install-interrupted-$sig: no signal sent"
    rm -f "$T/signal-on-sleep.done"
    grep -qx "install.sh:   mothership made in $D" "$T/out" || fail "install-interrupted-$sig: init's output not shown: $(cat "$T/out")"
    grep -qxF "$GO_ON" "$T/out" || fail "install-interrupted-$sig: not said how to go on: $(cat "$T/out")"
    grep -q 'is installed\|did not stay up' "$T/out" && fail "install-interrupted-$sig: $(cat "$T/out")"
    [ -e "$B" ] && [ -e "$S" ] && [ -e "$M" ] || fail "install-interrupted-$sig: what was installed was taken away"
done
# install-crash-loop: up twice, then down for good (a restart loop): as never-active, with the
# defaults (10 seconds up in a row within 60).
touch "$T/crash-loop"; fresh_root
CHANGES=1; expect install-crash-loop 1 'journalctl -u mothership' --name ms.example; CHANGES=
rm "$T/crash-loop"
[ "$(grep -c '^systemctl is-active --quiet mothership$' "$T/calls")" -ge 60 ] ||
    fail "install-crash-loop: not asked for the whole minute: $(grep -c is-active "$T/calls") checks"
[ -e "$B" ] && [ -e "$S" ] && [ -e "$M" ] || fail "install-crash-loop: what was installed was taken away"
grep -q 'is installed' "$T/out" && fail "install-crash-loop: said installed"
# install-slow-start: down for three checks, then up: installed, after 10 checks up in a row.
touch "$T/slow-start"; installs install-slow-start --name ms.example; rm "$T/slow-start"
[ "$(grep -c '^systemctl is-active --quiet mothership$' "$T/calls")" = 14 ] ||
    fail "install-slow-start: $(grep -c is-active "$T/calls") checks, not 3 down and 11 up"

# sbin-path: useradd and runuser found in sbin and usr/sbin when PATH lacks them (su without -).
fresh_root; mkdir -p "$T/root/sbin" "$T/root/usr/sbin"
cp "$T/bin/useradd" "$T/root/sbin/"; cp "$T/bin/runuser" "$T/root/usr/sbin/"
P=$T/nosbin CHANGES=1; expect sbin-path 0 'install.sh: mothership 0.2.0 is installed.' --name ms.example; P= CHANGES=
grep -q '^useradd --system ' "$T/calls" && grep -q '^runuser -u mothership ' "$T/calls" || fail "sbin-path: not run: $(cat "$T/calls")"

# group-exists: the user made in the group there.
touch "$T/group-exists"; installs group-exists --name ms.example; rm "$T/group-exists"
grep -qx "useradd --system -g mothership --home-dir $D --shell /usr/sbin/nologin mothership" "$T/calls" ||
    fail "group-exists: not the useradd asked for: $(grep '^useradd' "$T/calls")"

# user-exists: no useradd.
touch "$T/user-exists"; installs user-exists --name ms.example; rm "$T/user-exists"
grep -q '^useradd' "$T/calls" && fail "user-exists: useradd called: $(grep '^useradd' "$T/calls")"

# uninstall: stopped and disabled first, the four things gone, the state, the backups and the
# user left (the commands to remove them said); nothing fetched.
installs uninstall-setup --name ms.example
echo old > "$B.previous"
mkdir -p "$T/root/var/backups/mothership"
GONE="$B $B.previous $S ${M%/*} $M"
expect uninstall 0 'install.sh: mothership 0.2.0 is removed.' --uninstall
GONE=
nofetch uninstall
order uninstall '^systemctl disable --now mothership$' '^systemctl daemon-reload$'
printf '%s\n' usr/local/bin/mothership usr/local/bin/mothership.previous etc/systemd/system/mothership.service \
    usr/local/share/mothership/manifest | cmp -s - "$T/at-disable" || fail "uninstall: not disabled before the removals"
for f in "$B" "$B.previous" "$S" "$T/root/usr/local/share/mothership"; do
    [ -e "$f" ] && fail "uninstall: $f is still there"
done
[ "$(cat "$D/made" 2> /dev/null)" = ms.example ] || fail "uninstall: the state was touched"
[ -d "$T/root/var/backups/mothership" ] || fail "uninstall: the backups were removed"
grep -q '^useradd\|^runuser\|^userdel' "$T/calls" && fail "uninstall: $(cat "$T/calls")"
grep -qx "install.sh:   rm -rf $D $T/root/var/backups/mothership" "$T/out" || fail "uninstall: no rm command: $(cat "$T/out")"
grep -qx 'install.sh:   userdel mothership' "$T/out" || fail "uninstall: no userdel command: $(cat "$T/out")"
grep -q '^install.sh: .*install.sh --upgrade' "$T/out" || fail "uninstall: --upgrade (to install again) not said: $(cat "$T/out")"
fresh_root
refused uninstall-nothing 1 'install.sh: mothership is not on this machine' --uninstall
nofetch uninstall-nothing
grep -q '^systemctl' "$T/calls" && fail "uninstall-nothing: systemctl called: $(cat "$T/calls")"
# The service cannot be stopped: nothing removed (run checks $T/root).
installs uninstall-setup2 --name ms.example
touch "$T/disable-fails"
refused uninstall-stuck 1 'systemctl status mothership' --uninstall
grep -q '^install.sh: Failed to disable unit: Access denied$' "$T/out" || fail "uninstall-stuck: systemctl's error not shown: $(cat "$T/out")"
# Only a state is left (no service file, so disable fails): taken as installed, done.
fresh_root; mkdir -p "$D"; echo x > "$D/db"
CHANGES=1; expect uninstall-state-only 0 'install.sh: mothership (version unknown) is removed.' --uninstall; CHANGES=
rm "$T/disable-fails"
[ -f "$D/db" ] || fail "uninstall-state-only: the state was removed"
grep -q 'Failed to disable' "$T/out" && fail "uninstall-state-only: a failure shown for a service that is not ours: $(cat "$T/out")"
# uninstall-minimal: no openssl, wget, curl, useradd, runuser, tar, gzip or sha256sum, not
# amd64: --uninstall needs none of them.
installs uninstall-setup3 --name ms.example
echo aarch64 > "$T/uname-m"
P=$T/uninstallonly GONE="$B $S ${M%/*} $M"; expect uninstall-minimal 0 'is removed.' --uninstall; P= GONE=
rm "$T/uname-m"
P=$T/uninstallonly; refused install-minimal 1 'lacks the commands' --name ms.example; P=
fresh_root

# --upgrade. Releases 0.9 (serial 50), 1.0 (100) and 1.1 (200), all served under releases/,
# the one named as latest. has_1_0 makes a whole first install of 1.0.
mkdir "$T/up" "$T/up-pkg"
release 1.0 "$T/key.pem" "$T/up" 100
release 1.1 "$T/key.pem" "$T/up" 200
release 0.9 "$T/key.pem" "$T/up" 50
for v in 1.0 1.1; do mkdir "$T/up-pkg/$v"; tar -xzf "$T/up/$v/con-ng-mothership-$v-linux-amd64.tar.gz" -C "$T/up-pkg/$v"; done
# The hand-installed mothership: no version command (it says how it is used and fails).
printf '#!/bin/sh\necho "usage: mothership -state DIR" >&2\nexit 2\n' > "$T/bins/hand"; chmod +x "$T/bins/hand"
Bk=$T/root/var/backups/mothership
UPGRADED='install.sh: mothership was upgraded from'
serve_up() { # LATEST
    rm -rf "${T:?}/site"; mkdir -p "$T/site/latest" "$T/site/releases"
    for r in "$T/up/"*; do cp -r "$r" "$T/site/releases/"; done
    cp "$T/up/$1/manifest" "$T/up/$1/manifest.sig" "$T/site/latest/"
}
has_1_0() { # NAME: $T/root with 1.0 installed (a first install), its state holding db (random
    # bytes); the site then serves 1.1 as latest
    fresh_root; serve_up 1.0
    CHANGES=1; expect "$1 (setup)" 0 'install.sh: mothership 1.0 is installed.' --name ms.example; CHANGES=
    head -c 3000 /dev/urandom > "$D/db"
    serve_up 1.1
}
upgrades() { # NAME TEXT ARGS...: --upgrade ARGS: done, saying TEXT
    u_n=$1 u_t=$2; shift 2
    CHANGES=1; expect "$u_n" 0 "$u_t" --upgrade "$@"; CHANGES=
}
copy_named() { # the state copy the last run named
    sed -n 's/^install\.sh: .* The state before it is in \(.*\) (it holds the CA.s key: keep it private)\.$/\1/p' "$T/out"
}
nosystemctl() { # NAME WHAT: no systemctl WHAT in the last run
    if grep -q "^systemctl $2" "$T/calls"; then fail "$1: systemctl $2 called: $(grep '^systemctl' "$T/calls")"; fi
}

# upgrade: 1.0 to 1.1: stopped, the state copied, the new one in place and started; the old
# program kept as mothership.previous; the state as it was; no init, no useradd.
has_1_0 upgrade
cp "$D/db" "$T/db.before"
upgrades upgrade "$UPGRADED 1.0 to 1.1. The state before it is in $Bk/state-1.0-"
order upgrade '^systemctl stop mothership$' "^tar -cf [^ ]* -C $T/root/var/lib mothership\$" '^systemctl daemon-reload$' \
    '^systemctl start mothership$' '^systemctl is-active --quiet mothership$'
cmp -s "$B" "$T/up-pkg/1.1/mothership" || fail "upgrade: the program is not 1.1"
cmp -s "$B.previous" "$T/up-pkg/1.0/mothership" || fail "upgrade: mothership.previous is not 1.0"
cmp -s "$S" "$T/up-pkg/1.1/mothership.service" || fail "upgrade: the service file is not 1.1's"
cmp -s "$M" "$T/up/1.1/manifest" || fail "upgrade: the saved manifest is not 1.1's"
[ "$(stat -c %a "$B")" = 755 ] || fail "upgrade: the program's mode is $(stat -c %a "$B")"
cmp -s "$D/db" "$T/db.before" || fail "upgrade: the state's db was changed"
grep -q '^runuser\|^useradd\|init' "$T/calls" && fail "upgrade: init or useradd: $(cat "$T/calls")"
grep -q '^systemctl enable\|^systemctl disable' "$T/calls" && fail "upgrade: enabled or disabled: $(grep '^systemctl' "$T/calls")"
cp1=$(copy_named)
case ${cp1##*/} in state-1.0-20261212T12[0-9][0-9][0-9][0-9]Z.tar) ;; *) fail "upgrade: the copy's name: $cp1" ;; esac
[ "$(ls -A "$Bk")" = "${cp1##*/}" ] || fail "upgrade: not the one copy in $Bk: $(ls -A "$Bk")"
[ "$(stat -c %a "$cp1")" = 600 ] || fail "upgrade: the copy's mode is $(stat -c %a "$cp1")"
[ "$(stat -c %a "$Bk")" = 700 ] || fail "upgrade: $Bk's mode is $(stat -c %a "$Bk")"
[ "$(cat "$T/tar-umask" 2> /dev/null)" = 0077 ] || fail "upgrade: the copy not made with umask 077: $(cat "$T/tar-umask" 2> /dev/null)"
grep -qx "chown 0:0 $Bk" "$T/calls" || fail "upgrade: $Bk not given to root: $(grep '^chown' "$T/calls")"
rm -rf "${T:?}/x"; mkdir "$T/x"; "$realtar" -xf "$cp1" -C "$T/x"
cmp -s "$T/x/mothership/db" "$T/db.before" || fail "upgrade: the copy does not hold the state"
[ "$(stat -c %a "$T/x/mothership")" = 700 ] || fail "upgrade: the copy's state directory is not 0700"

# same-version: 1.1 again: nothing done (run checks $T/root).
expect same-version 0 'install.sh: mothership is already 1.1' --upgrade
nosystemctl same-version stop

# older-serial: 0.9 (serial 50) as latest over 1.0 (serial 100): refused; named, done.
has_1_0 older-serial; serve_up 0.9
expect older-serial 1 'install.sh: the release offered (0.9, serial 50) is older than what is installed (1.0, serial 100); to install it all the same, name it: --upgrade --version 0.9' --upgrade
nosystemctl older-serial stop
upgrades older-serial-named "$UPGRADED 1.0 to 0.9." --version 0.9
cmp -s "$M" "$T/up/0.9/manifest" || fail "older-serial-named: the saved manifest is not 0.9's"

# not-installed: refused before anything is fetched.
fresh_root
expect not-installed 1 'install.sh: mothership is not on this machine: run install.sh without --upgrade to install it' --upgrade
nofetch not-installed

# with-name: --name is for a first install.
expect with-name 2 "$USAGE" --upgrade --name x
[ -s "$T/calls" ] && fail "with-name: commands were run: $(cat "$T/calls")"

# hand-installed: as the service file's old comment said, with a program that has no version
# command and no saved manifest: version unknown, serial 0, upgraded.
fresh_root; mkdir -p "${S%/*}" "$D"
cp "$T/bins/hand" "$B"; cp "$svcfile" "$S"; echo hand > "$D/db"; serve_up 1.1
upgrades hand-installed "$UPGRADED unknown to 1.1."
cmp -s "$B.previous" "$T/bins/hand" || fail "hand-installed: mothership.previous is not the hand-installed program"
cmp -s "$M" "$T/up/1.1/manifest" || fail "hand-installed: the saved manifest is not 1.1's"
[ "$(cat "$D/db")" = hand ] || fail "hand-installed: the state was changed"
case $(copy_named) in "$Bk"/state-unknown-*.tar) ;; *) fail "hand-installed: the copy's name: $(copy_named)" ;; esac

# crash-loop: 1.1 up twice, then down for good, and it changes the state when it starts:
# stopped; the program, mothership.previous, the service file (with a local line), the saved
# manifest and the state as they were; 1.0 started again, last.
has_1_0 crash-loop
echo '# a local line' >> "$S"; echo older > "$B.previous"
snap "$T/snap.before"
touch "$T/crash-loop" "$T/start-changes"
CHANGES=1; expect crash-loop 1 'install.sh: 1.1 did not stay up; 1.0 is back, with its state. See journalctl -u mothership.' --upgrade; CHANGES=
rm "$T/crash-loop" "$T/start-changes"
snap "$T/snap.after"
cmp -s "$T/snap.before" "$T/snap.after" || fail "crash-loop: not put back: $(diff "$T/snap.before" "$T/snap.after")"
[ -e "$D/new-file" ] && fail "crash-loop: the state's new file stayed"
[ "$(grep '^systemctl' "$T/calls" | grep -v 'is-active' | tail -n 1)" = 'systemctl start mothership' ] ||
    fail "crash-loop: the last systemctl call is not start: $(grep '^systemctl' "$T/calls")"
[ "$(grep -c '^systemctl start mothership$' "$T/calls")" = 2 ] || fail "crash-loop: not started twice: $(grep '^systemctl' "$T/calls")"
[ "$(grep -c '^systemctl stop mothership$' "$T/calls")" = 2 ] || fail "crash-loop: not stopped twice: $(grep '^systemctl' "$T/calls")"
grep -q 'did not stay up either' "$T/out" && fail "crash-loop: the old one said to be down"
grep -q '^install.sh: checking that mothership 1.1 keeps running' "$T/out" &&
    grep -q '^install.sh: checking that mothership 1.0 keeps running' "$T/out" ||
    fail "crash-loop: the checks do not name 1.1, then 1.0: $(cat "$T/out")"
[ -n "$(ls -A "$Bk" 2> /dev/null)" ] || fail "crash-loop: the copy of the state is gone"
grep -q 'is upgraded\|was upgraded' "$T/out" && fail "crash-loop: said upgraded"
# crash-loop-old-too: the old one does not stay up either: put back all the same, and said.
has_1_0 crash-loop-old-too
snap "$T/snap.before"
touch "$T/crash-loop" "$T/old-dies-too" "$T/start-changes"
CHANGES=1; expect crash-loop-old-too 1 'install.sh: 1.1 did not stay up; 1.0 is back, with its state.' --upgrade; CHANGES=
rm "$T/crash-loop" "$T/old-dies-too" "$T/start-changes"
grep -q '1\.0 did not stay up either' "$T/out" || fail "crash-loop-old-too: not said: $(cat "$T/out")"
snap "$T/snap.after"
cmp -s "$T/snap.before" "$T/snap.after" || fail "crash-loop-old-too: not put back: $(diff "$T/snap.before" "$T/snap.after")"

# backup-fails: the state cannot be copied: nothing replaced, 1.0 started again, no part left.
has_1_0 backup-fails
snap "$T/snap.before"
touch "$T/tar-create-fails"
CHANGES=1; expect backup-fails 1 'install.sh: tar: mothership: Cannot open: Permission denied' --upgrade; CHANGES=
rm "$T/tar-create-fails"
snap "$T/snap.after"
cmp -s "$T/snap.before" "$T/snap.after" || fail "backup-fails: changed: $(diff "$T/snap.before" "$T/snap.after")"
order backup-fails '^systemctl stop mothership$' '^tar -c' '^systemctl start mothership$'
[ -z "$(ls -A "$Bk" 2> /dev/null)" ] || fail "backup-fails: left in $Bk: $(ls -A "$Bk")"
grep -q 'nothing was replaced' "$T/out" || fail "backup-fails: not said nothing was replaced: $(cat "$T/out")"

# other-unit: the service file is in lib/systemd/system, and mothership runs: stopped before
# the copy, started (not enabled) after; its way back starts it again, last.
has_1_0 other-unit
mkdir -p "$T/root/lib/systemd/system"; mv "$S" "$T/root/lib/systemd/system/"; touch "$T/other-unit"
cp "$D/db" "$T/db.before"
upgrades other-unit "$UPGRADED 1.0 to 1.1."
order other-unit '^systemctl is-active --quiet mothership$' '^systemctl stop mothership$' "^tar -cf " \
    '^systemctl daemon-reload$' '^systemctl start mothership$'
nosystemctl other-unit enable
cmp -s "$D/db" "$T/db.before" || fail "other-unit: the state was changed"
has_1_0 other-unit-crash
mkdir -p "$T/root/lib/systemd/system"; mv "$S" "$T/root/lib/systemd/system/"
snap "$T/snap.before"
touch "$T/crash-loop" "$T/start-changes"
CHANGES=1; expect other-unit-crash 1 'install.sh: 1.1 did not stay up; 1.0 is back, with its state.' --upgrade; CHANGES=
rm "$T/crash-loop" "$T/start-changes" "$T/other-unit"
snap "$T/snap.after"
cmp -s "$T/snap.before" "$T/snap.after" || fail "other-unit-crash: not put back: $(diff "$T/snap.before" "$T/snap.after")"
order other-unit-crash '^systemctl stop mothership$' "^tar -cf " '^systemctl start mothership$'
nosystemctl other-unit-crash 'enable\|disable'
[ "$(grep '^systemctl' "$T/calls" | grep -v 'is-active' | tail -n 1)" = 'systemctl start mothership' ] ||
    fail "other-unit-crash: the old one not started last: $(grep '^systemctl' "$T/calls")"
grep -q 'nothing was started' "$T/out" && fail "other-unit-crash: said nothing was started: $(cat "$T/out")"

# three-copies: five upgrades in a row (1.1, 1.0, 1.1, 1.0, 1.1) leave the three newest copies.
has_1_0 three-copies
: > "$T/copies"
for v in 1.1 1.0 1.1 1.0 1.1; do
    upgrades "three-copies ($v)" "to $v." --version "$v"
    copy_named >> "$T/copies"
done
[ "$(wc -l < "$T/copies")" = 5 ] || fail "three-copies: not five copies named: $(cat "$T/copies")"
tail -n 3 "$T/copies" | sed 's|.*/||' | sort > "$T/copies.want"
ls -A "$Bk" | sort | cmp -s - "$T/copies.want" || fail "three-copies: $(ls -A "$Bk"), not $(cat "$T/copies.want")"

# interrupted: a signal while the new one is watched (Ctrl-C, a dropped SSH session, kill):
# the way back is taken whole, and said; the copy's path was said before.
for sig in INT HUP TERM; do
    has_1_0 "interrupted-$sig"
    snap "$T/snap.before"
    echo "$sig" > "$T/signal-on-sleep"; touch "$T/start-changes"
    CHANGES=1; expect "interrupted-$sig" 1 'install.sh: 1.1 was interrupted; 1.0 is back, with its state. See journalctl -u mothership.' --upgrade; CHANGES=
    mv "$T/start-changes" "$T/start-changes.done"
    [ -e "$T/signal-on-sleep.done" ] || fail "interrupted-$sig: no signal sent"
    snap "$T/snap.after"
    cmp -s "$T/snap.before" "$T/snap.after" || fail "interrupted-$sig: not put back: $(diff "$T/snap.before" "$T/snap.after")"
    [ "$(grep '^systemctl' "$T/calls" | grep -v 'is-active' | tail -n 1)" = 'systemctl start mothership' ] ||
        fail "interrupted-$sig: the old one not started last: $(grep '^systemctl' "$T/calls")"
    grep -q "^install.sh: the state is copied to $Bk/state-1.0-.*keep it private)\$" "$T/out" ||
        fail "interrupted-$sig: the copy's path not said: $(cat "$T/out")"
    grep -q 'did not stay up' "$T/out" && fail "interrupted-$sig: said it did not stay up: $(cat "$T/out")"
done
# interrupted-copy: a signal while the state is copied (tar dies of it): no part left, nothing
# replaced, the old one started again.
for sig in INT HUP; do
    has_1_0 "interrupted-copy-$sig"
    snap "$T/snap.before"
    echo "$sig" > "$T/signal-on-tar"
    CHANGES=1; expect "interrupted-copy-$sig" 1 'install.sh: 1.1 was interrupted; 1.0 is back, with its state.' --upgrade; CHANGES=
    [ -e "$T/signal-on-tar.done" ] || fail "interrupted-copy-$sig: no signal sent"
    snap "$T/snap.after"
    cmp -s "$T/snap.before" "$T/snap.after" || fail "interrupted-copy-$sig: changed: $(diff "$T/snap.before" "$T/snap.after")"
    [ -z "$(ls -A "$Bk" 2> /dev/null)" ] || fail "interrupted-copy-$sig: left in $Bk: $(ls -A "$Bk")"
    order "interrupted-copy-$sig" '^systemctl stop mothership$' '^tar -c' '^systemctl start mothership$'
    grep -q '^systemctl start mothership$' "$T/calls" || fail "interrupted-copy-$sig: the old one not started again"
done
# leftover: a STATE.restore or STATE.failed (a way back cut short): refused before anything is
# fetched or changed (run checks $T/root), never removed.
for left in restore failed; do
    has_1_0 "leftover-$left"
    mkdir "$D.$left"; echo good > "$D.$left/db"
    expect "leftover-$left" 1 "install.sh: $D.$left is there: left by an upgrade whose way back was cut short" --upgrade
    nofetch "leftover-$left"
    nosystemctl "leftover-$left" stop
    [ "$(cat "$D.$left/db" 2> /dev/null)" = good ] || fail "leftover-$left: $D.$left was touched"
    mv "$D.$left" "$T/leftover-$left.done"
done

# reinstall: --uninstall (the state kept), then --upgrade: the program, its service file (made
# to start at boot again) and its manifest back; the state as it was, byte for byte.
has_1_0 reinstall
echo x > "$D/.hidden"; chmod 0640 "$D/.hidden"
rm -rf "${T:?}/state.before"; cp -a "$D" "$T/state.before"
CHANGES=1; expect reinstall-uninstall 0 'is removed.' --uninstall; CHANGES=
upgrades reinstall "$UPGRADED unknown to 1.1."
cmp -s "$B" "$T/up-pkg/1.1/mothership" && cmp -s "$S" "$T/up-pkg/1.1/mothership.service" &&
    cmp -s "$M" "$T/up/1.1/manifest" || fail "reinstall: the program, its service file or its manifest is not 1.1's"
[ -e "$B.previous" ] && fail "reinstall: a mothership.previous made from nothing"
diff -r "$T/state.before" "$D" > /dev/null || fail "reinstall: the state was changed"
(cd "$T/state.before" && find . -printf '%p %m\n' | sort) > "$T/modes.before"
(cd "$D" && find . -printf '%p %m\n' | sort) | cmp -s - "$T/modes.before" || fail "reinstall: the state's modes were changed"
nosystemctl reinstall stop
grep -q '^systemctl enable --now mothership$' "$T/calls" || fail "reinstall: not enabled: $(grep '^systemctl' "$T/calls")"
order reinstall '^tar -cf ' '^systemctl daemon-reload$' '^systemctl enable --now mothership$'

# state-only: a state and nothing else: upgraded; and its way back leaves just the state.
fresh_root; mkdir -p "$D"; head -c 3000 /dev/urandom > "$D/db"; chmod 0700 "$D"
cp "$D/db" "$T/db.before"
upgrades state-only "$UPGRADED unknown to 1.1."
cmp -s "$D/db" "$T/db.before" || fail "state-only: the state was changed"
[ -e "$B" ] && [ -e "$S" ] && [ -e "$M" ] || fail "state-only: not installed"
# (etc/systemd/system, usr/local/share and var/lib are there, as on a real machine.)
fresh_root; mkdir -p "$D" "${S%/*}" "$T/root/usr/local/share"; head -c 3000 /dev/urandom > "$D/db"; chmod 0700 "$D"
snap "$T/snap.before"
touch "$T/crash-loop" "$T/start-changes"
CHANGES=1; expect state-only-crash 1 'install.sh: 1.1 did not stay up; ' --upgrade; CHANGES=
rm "$T/crash-loop" "$T/start-changes"
snap "$T/snap.after"
cmp -s "$T/snap.before" "$T/snap.after" || fail "state-only-crash: not put back: $(diff "$T/snap.before" "$T/snap.after")"
grep -q '^systemctl disable --now mothership$' "$T/calls" || fail "state-only-crash: not disabled again: $(grep '^systemctl' "$T/calls")"
[ "$(grep -c '^systemctl start\|^systemctl enable' "$T/calls")" = 1 ] || fail "state-only-crash: started again: $(grep '^systemctl' "$T/calls")"

# program-only: a program and nothing else: its version asked (it answers), no state to copy;
# upgraded; and its way back leaves just the program.
fresh_root; cp "$T/up-pkg/1.0/mothership" "$B"
upgrades program-only "$UPGRADED 1.0 to 1.1."
cmp -s "$B.previous" "$T/up-pkg/1.0/mothership" || fail "program-only: mothership.previous is not the program there before"
[ -e "$Bk" ] && fail "program-only: a copy of a state that is not there: $(ls -A "$Bk")"
grep -q 'no state' "$T/out" || fail "program-only: not said there was no state: $(cat "$T/out")"
fresh_root; mkdir -p "${S%/*}" "$T/root/usr/local/share" "$T/root/var/lib"; cp "$T/up-pkg/1.0/mothership" "$B"
snap "$T/snap.before"
touch "$T/crash-loop"
CHANGES=1; expect program-only-crash 1 'install.sh: 1.1 did not stay up; 1.0 is back' --upgrade; CHANGES=
rm "$T/crash-loop"
snap "$T/snap.after"
cmp -s "$T/snap.before" "$T/snap.after" || fail "program-only-crash: not put back: $(diff "$T/snap.before" "$T/snap.after")"
fresh_root

# truncated: the script cut at the end of 20 evenly spaced lines, run as a file and piped to
# sh, runs no command.
serve "$T/rel/0.2.0"
lines=$(wc -l < "$T/install.sh")
i=1
while [ "$i" -le 20 ]; do
    k=$((i * (lines - 1) / 20))
    head -n "$k" "$T/install.sh" > "$T/cut.sh"
    : > "$T/calls"
    PATH=$T/bin:$T/sysbin CON_NG_MS_ROOT=$T/root CON_NG_MS_URL=$U TMPDIR=$T/tmp CON_NG_MS_TTY=$T/tty-answer \
        /bin/sh "$T/cut.sh" --name ms.example > /dev/null 2>&1 < /dev/null
    PATH=$T/bin:$T/sysbin CON_NG_MS_ROOT=$T/root CON_NG_MS_URL=$U TMPDIR=$T/tmp CON_NG_MS_TTY=$T/tty-answer \
        /bin/sh < "$T/cut.sh" > /dev/null 2>&1
    head -n "$k" "$T/install.sh" | PATH=$T/bin:$T/sysbin CON_NG_MS_ROOT=$T/root CON_NG_MS_URL=$U TMPDIR=$T/tmp \
        CON_NG_MS_TTY=$T/tty-answer /bin/sh > /dev/null 2>&1
    [ -s "$T/calls" ] && fail "truncated after line $k of $lines: commands ran: $(cat "$T/calls")"
    i=$((i + 1))
done
# The whole script piped to sh, as wget -O- URL | sudo sh runs it: the name is asked on the
# terminal (standard input is the script); with no terminal refused; with sh -s -- --name, done.
piped() { # NAME TTY ARGS...: the script piped to sh -s -- ARGS
    pn=$1 pt=$2; shift 2
    : > "$T/calls"
    PATH=$T/bin:$T/sysbin CON_NG_MS_ROOT=$T/root CON_NG_MS_URL=$U TMPDIR=$T/tmp CON_NG_MS_TTY=$pt \
        /bin/sh -s -- "$@" < "$T/install.sh" > "$T/out" 2>&1
    rc=$?
    [ -z "$(ls -A "$T/tmp")" ] || fail "$pn: work files were left: $(ls -A "$T/tmp")"
}
fresh_root
piped piped "$T/tty-ms2"
[ "$rc" = 0 ] && grep -q 'install.sh: mothership 0.2.0 is installed.' "$T/out" || fail "piped: not installed: $(cat "$T/out")"
grep -q '^runuser .* -name ms2.example init$' "$T/calls" || fail "piped: not the name from the terminal: $(cat "$T/calls")"
fresh_root; pb=$(listing)
piped piped-no-tty "$T/no-tty"
[ "$rc" = 1 ] && grep -q 'install.sh: give --name HOST' "$T/out" || fail "piped-no-tty: not refused: $(cat "$T/out")"
[ "$pb" = "$(listing)" ] || fail "piped-no-tty: $T/root was changed"
piped piped-name "$T/no-tty" --name ms.example
[ "$rc" = 0 ] && grep -q 'install.sh: mothership 0.2.0 is installed.' "$T/out" || fail "piped-name: not installed: $(cat "$T/out")"

[ "$failures" = 0 ] && echo "test_mothership_install: ok" || { echo "$failures failure(s)"; exit 1; }
