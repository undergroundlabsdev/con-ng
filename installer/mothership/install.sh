#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Install, upgrade or remove the con-ng mothership (the central server for con-ng units) on a
# Linux amd64 machine that runs systemd. Run it as root:
#
#   wget https://downloads.undergroundlabs.dev/con-ng/mothership/install.sh
#   sudo sh install.sh
#
# or: wget -O- https://downloads.undergroundlabs.dev/con-ng/mothership/install.sh | sudo sh
#
# Usage: install.sh [--upgrade | --uninstall] [--version VERSION] [--name HOST] [--help]
#
# It fetches the release's manifest and its signature, checks the signature with the con-ng
# release key (below, between its markers), the manifest's fields, and the package's size and
# SHA-256, before it changes anything on this machine.
#
# A first install asks the name the units reach this machine by, on the terminal (/dev/tty
# when standard input is not one, as when the script is piped to sh); with no terminal, give
# --name HOST.
#
# The whole script is the function main, called on its last line: a script cut off in transit
# runs nothing. For tests, CON_NG_MS_ROOT is put before every path the script uses on this
# machine and CON_NG_MS_URL replaces the download base; the signature is what is trusted, not
# the URL. CON_NG_MS_TTY replaces /dev/tty; CON_NG_MS_HOLD and CON_NG_MS_WAIT replace the 10
# seconds in a row the service must keep running, within 60, to be judged up.
#
# --upgrade stops mothership, copies its state to /var/backups/mothership (the three newest
# copies are kept), keeps the program as mothership.previous and puts the new one in place; if
# the new one does not stay up, the program, its service file, the saved manifest and the state
# are put back and the old one is started again. The release that is installed is installed
# again the same way if mothership is not running (a first install that did not stay up).
#
# A first install that fails once its service is to start (or is interrupted then) leaves what
# it installed, shows what mothership init said, and says how to go on.
#
# Exit codes: 0 done, 1 refused or failed, 2 wrong usage.

main() {
    set -u
    LC_ALL=C
    export LC_ALL
    umask 022
    ROOT=${CON_NG_MS_ROOT:-}
    # useradd and runuser are in /usr/sbin or /sbin, not in the PATH of su without -.
    PATH=$PATH:$ROOT/usr/sbin:$ROOT/sbin
    export PATH
    BASE=${CON_NG_MS_URL:-https://downloads.undergroundlabs.dev/con-ng/mothership}
    TTY=${CON_NG_MS_TTY:-/dev/tty}
    WAIT=${CON_NG_MS_WAIT:-60}
    case $WAIT in '' | *[!0-9]* | ??????*) WAIT=60 ;; esac
    HOLD=${CON_NG_MS_HOLD:-10}
    case $HOLD in '' | *[!0-9]* | ??????*) HOLD=10 ;; esac
    [ "$HOLD" -le "$WAIT" ] || WAIT=$HOLD
    # What is installed where (each under ROOT).
    PROGRAM=$ROOT/usr/local/bin/mothership
    PREVIOUS=$ROOT/usr/local/bin/mothership.previous
    UNIT=$ROOT/etc/systemd/system/mothership.service
    STATE=$ROOT/var/lib/mothership
    SHARE=$ROOT/usr/local/share/mothership
    SAVED=$SHARE/manifest
    BACKUPS=$ROOT/var/backups/mothership
    USAGE='install.sh [--upgrade | --uninstall] [--version VERSION] [--name HOST] [--help]'
    work=
    fetcher=
    interrupted=

    say() { printf 'install.sh: %s\n' "$*"; }
    err() { printf 'install.sh: %s\n' "$*" >&2; }
    refuse() { err "$@"; exit 1; }
    usage_error() { # MESSAGE: it, the usage, exit 2
        err "$1"
        err "usage: $USAGE"
        exit 2
    }
    show_help() {
        say "usage: $USAGE"
        say "  (no switch)  install mothership on this machine (refused where it is installed)"
        say "  --upgrade    replace the installed mothership with the latest release (put back"
        say "               if it does not stay up); also installs it again over a kept state,"
        say "               or the same release again where mothership is not running"
        say "  --uninstall  remove the program and its service; its state and its user stay"
        say "  --version    take release VERSION, not the latest"
        say "  --name       the host name people reach this server by (first install only)"
        say "  --help       this text"
    }

    # valid_version V: letters, digits, . and -, the first a letter or a digit (so never an
    # option, . or ..: it is put in URLs and paths).
    valid_version() {
        case $1 in
        '' | *[!A-Za-z0-9.-]* | [!A-Za-z0-9]*) return 1 ;;
        esac
        return 0
    }

    # valid_name N: what --name and the answer to the question may be: letters, digits, ., -
    # and : (an IPv6 address), 1 to 253 characters, not starting with - or . (so never taken
    # for an option; :: starts an IPv6 address and is allowed).
    valid_name() {
        case $1 in
        '' | *[!A-Za-z0-9.:-]* | [-.]*) return 1 ;;
        esac
        [ "${#1}" -le 253 ]
    }
    NAME_RULE='letters, digits, ., - and : only, not starting with - or ., 1 to 253 characters'

    # The arguments: mode (install, upgrade, uninstall), want_version, name.
    parse_args() {
        mode=install want_version= name= name_given=
        while [ $# -gt 0 ]; do
            case $1 in
            --upgrade)
                [ "$mode" = uninstall ] && usage_error "--upgrade and --uninstall do not go together"
                mode=upgrade ;;
            --uninstall)
                [ "$mode" = upgrade ] && usage_error "--upgrade and --uninstall do not go together"
                mode=uninstall ;;
            --version)
                [ $# -ge 2 ] || usage_error "--version needs a VERSION"
                valid_version "$2" ||
                    usage_error "--version $2: letters, digits, . and -, starting with a letter or digit"
                want_version=$2
                shift ;;
            --name)
                [ $# -ge 2 ] || usage_error "--name needs a HOST"
                name=$2 name_given=1
                shift ;;
            --help | -h)
                show_help
                exit 0 ;;
            *)
                usage_error "unknown word: $1" ;;
            esac
            shift
        done
        if [ -n "$name_given" ] && [ "$mode" != install ]; then
            usage_error "--name is for a first install, not with --$mode"
        fi
        if [ -n "$want_version" ] && [ "$mode" = uninstall ]; then
            usage_error "--version is not for --uninstall (it fetches nothing)"
        fi
        if [ -n "$name_given" ] && ! valid_name "$name"; then
            refuse "--name: $NAME_RULE: refused"
        fi
    }

    # The machine: Linux, amd64, systemd, root, the commands, OpenSSL 3. Changes nothing.
    # --uninstall fetches and makes nothing: it needs Linux, systemd, root and systemctl only.
    check_machine() {
        os=$(uname -s 2> /dev/null)
        [ "$os" = Linux ] || refuse "mothership is packaged for Linux only; this machine runs ${os:-an unknown system}"
        if [ "$mode" != uninstall ]; then
            arch=$(uname -m 2> /dev/null)
            [ "$arch" = x86_64 ] || refuse "only 64-bit x86 (amd64) is packaged; this machine is ${arch:-unknown}"
        fi
        [ -d "$ROOT/run/systemd/system" ] || refuse "this machine does not run systemd"
        [ "$(id -u 2> /dev/null)" = 0 ] || refuse "run me as root: sudo sh install.sh"
        if [ "$mode" = uninstall ]; then
            command -v systemctl > /dev/null 2>&1 ||
                refuse "this machine lacks the commands: systemctl; install them and run me again"
            return 0
        fi
        missing=
        for c in openssl tar gzip sha256sum systemctl useradd id runuser; do
            command -v "$c" > /dev/null 2>&1 || missing="$missing $c"
        done
        if command -v wget > /dev/null 2>&1; then
            fetcher=wget
        elif command -v curl > /dev/null 2>&1; then
            fetcher=curl
        else
            missing="$missing wget(or curl)"
        fi
        [ -z "$missing" ] || refuse "this machine lacks the commands:$missing; install them and run me again"
        ossl=$(openssl version 2> /dev/null)
        case $ossl in
        "OpenSSL "[3-9].* | "OpenSSL "[1-9][0-9]*.*) ;;
        *) refuse "needs OpenSSL 3.0 or later; this machine has ${ossl:-an openssl that does not run}" ;;
        esac
    }

    # fetch URL FILE: with wget, or curl where there is no wget. What the fetcher says on
    # failure is passed on, each line starting "install.sh: ".
    fetch() {
        if [ "$fetcher" = wget ]; then
            wget -q -O "$2" "$1" 2> "$work/fetch.err"
        else
            curl -fsSL -o "$2" "$1" 2> "$work/fetch.err"
        fi && return 0
        while IFS= read -r _l; do err "$_l"; done < "$work/fetch.err"
        return 1
    }

    # hex_to_bin HEX: the bytes of HEX (an even number of hex digits) on standard output, as
    # octal escapes for printf (no xxd; dash's printf has no \x).
    hex_to_bin() {
        _h=$1 _e=
        while [ -n "$_h" ]; do
            _r=${_h#??}
            _v=$((0x${_h%"$_r"}))
            _e="$_e\\$((_v / 64))$((_v / 8 % 8))$((_v % 8))"
            _h=$_r
        done
        printf "$_e"
    }

    # release_key FILE: the con-ng release key (Ed25519, public), as PEM.
    release_key() {
        cat > "$1" << 'END_OF_KEY'
# BEGIN RELEASE KEY
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA7BYwpanpZZFAx2q7jqA9ekPykQIlQxTTjuK/9waHQv8=
-----END PUBLIC KEY-----
# END RELEASE KEY
END_OF_KEY
    }

    # fetch_verified: fetch the manifest (latest, or that of --version) and its signature, and
    # the package it names, into $work. Returns 0 with $work/manifest verified, $work/package
    # the verified package, and m_version, m_serial, m_commit set; 1 after a message.
    fetch_verified() {
        if [ -n "$want_version" ]; then where=releases/$want_version; else where=latest; fi
        if ! fetch "$BASE/$where/manifest" "$work/manifest" ||
            ! fetch "$BASE/$where/manifest.sig" "$work/manifest.sig"; then
            err "cannot fetch the release's manifest and signature from $BASE/$where/"
            return 1
        fi
        # The signature: 64 bytes, as 128 lower-case hex digits and a newline.
        sig=$(cat "$work/manifest.sig")
        case $sig in '' | *[!0-9a-f]*) sig= ;; esac
        if [ "${#sig}" != 128 ]; then
            err "the manifest's signature is not 128 hex digits: refused"
            return 1
        fi
        hex_to_bin "$sig" > "$work/manifest.sig.bin"
        release_key "$work/release-key.pem"
        if ! openssl pkeyutl -verify -pubin -inkey "$work/release-key.pem" -rawin \
            -in "$work/manifest" -sigfile "$work/manifest.sig.bin" > /dev/null 2>&1; then
            err "the manifest's signature does not verify with the con-ng release key: refused; if a release was published a minute ago, try again"
            return 1
        fi
        # The format.
        line=$(sed -n 1p "$work/manifest")
        if [ "$line" != "con-ng-mothership-release 1" ]; then
            err "this release has a format this script does not know ($line): fetch the current install.sh"
            return 1
        fi
        # The fields, each line in its place: version, commit, serial, package.
        m_version= m_commit= m_serial= m_name= m_size= m_sha=
        line=$(sed -n 2p "$work/manifest")
        case $line in "version "*) m_version=${line#version } ;; esac
        line=$(sed -n 3p "$work/manifest")
        case $line in "commit "*) m_commit=${line#commit } ;; esac
        line=$(sed -n 4p "$work/manifest")
        case $line in "serial "*) m_serial=${line#serial } ;; esac
        line=$(sed -n 5p "$work/manifest")
        case $line in
        "package linux-amd64 "*)
            rest=${line#package linux-amd64 }
            m_name=${rest%% *}
            rest=${rest#"$m_name"}
            rest=${rest# }
            m_size=${rest%% *}
            rest=${rest#"$m_size"}
            m_sha=${rest# } ;;
        esac
        if [ -n "$want_version" ] && [ "$m_version" != "$want_version" ]; then
            err "asked for release $want_version, but its manifest is of release ${m_version:-(none)}: refused"
            return 1
        fi
        bad=
        valid_version "$m_version" || bad="its version"
        case $m_serial in '' | *[!0-9]*) bad="its serial" ;; esac
        case $m_commit in *[!0-9a-f]*) bad="its commit" ;; esac
        [ "${#m_commit}" = 40 ] || bad="its commit"
        [ "$m_name" = "con-ng-mothership-$m_version-linux-amd64.tar.gz" ] || bad="its package name"
        case $m_size in '' | *[!0-9]*) bad="its package size" ;; esac
        case $m_sha in *[!0-9a-f]*) bad="its package SHA-256" ;; esac
        [ "${#m_sha}" = 64 ] || bad="its package SHA-256"
        # The manifest is exactly the five lines its fields make: nothing before, after or
        # between them (an unterminated or a blank extra line included).
        if [ -z "$bad" ]; then
            printf 'con-ng-mothership-release 1\nversion %s\ncommit %s\nserial %s\npackage linux-amd64 %s %s %s\n' \
                "$m_version" "$m_commit" "$m_serial" "$m_name" "$m_size" "$m_sha" > "$work/manifest.canonical"
            # (compared by SHA-256: sha256sum is needed anyway, cmp is not)
            [ "$(sha256sum < "$work/manifest.canonical")" = "$(sha256sum < "$work/manifest")" ] ||
                bad="its form (not exactly five lines)"
        fi
        if [ -n "$bad" ]; then
            err "the manifest is signed but not valid: $bad: refused"
            return 1
        fi
        # The package.
        if ! fetch "$BASE/releases/$m_version/$m_name" "$work/package"; then
            err "cannot fetch the package from $BASE/releases/$m_version/$m_name"
            return 1
        fi
        size=$(wc -c < "$work/package" | tr -d ' ')
        if [ "$size" != "$m_size" ]; then
            err "the package's size is $size bytes, its manifest says $m_size: refused"
            return 1
        fi
        sha=$(sha256sum < "$work/package" | cut -d' ' -f1)
        if [ "$sha" != "$m_sha" ]; then
            err "the package's SHA-256 is not the one in its manifest: refused"
            return 1
        fi
        return 0
    }

    # installed: returns 0 when mothership is on this machine: its program, its service file
    # or a non-empty state directory (any one of them). Changes nothing.
    installed() {
        [ -e "$PROGRAM" ] || [ -L "$PROGRAM" ] || [ -e "$UNIT" ] || [ -L "$UNIT" ] && return 0
        [ -d "$STATE" ] || return 1
        for _f in "$STATE"/* "$STATE"/.[!.]* "$STATE"/..?*; do
            [ -e "$_f" ] || [ -L "$_f" ] && return 0
        done
        return 1
    }

    # installed_version: what is installed: i_version (empty: unknown), i_serial (0 unless the
    # saved manifest gives it) and i_whole (1 when the program, its service file and a valid
    # saved manifest are all there). With a program and a valid saved manifest, the manifest's
    # version and serial; with a program and no such manifest (installed by hand), the
    # program's answer to "version" if it is "mothership X" (given 10 seconds where there is
    # timeout); with no program, unknown. Changes nothing.
    installed_version() {
        i_version= i_serial=0 i_whole=
        [ -e "$PROGRAM" ] || return 0
        _l=$(sed -n 2p "$SAVED" 2> /dev/null)
        case $_l in "version "*) _l=${_l#version } ;; *) _l= ;; esac
        if [ -f "$SAVED" ] && valid_version "$_l"; then
            i_version=$_l
            _l=$(sed -n 4p "$SAVED" 2> /dev/null)
            case $_l in "serial "*) _l=${_l#serial } ;; *) _l= ;; esac
            case $_l in '' | *[!0-9]*) ;; *) i_serial=$_l ;; esac
            [ -e "$UNIT" ] && i_whole=1
            return 0
        fi
        [ -f "$PROGRAM" ] && [ -x "$PROGRAM" ] || return 0
        if command -v timeout > /dev/null 2>&1; then
            _o=$(timeout 10 "$PROGRAM" version < /dev/null 2> /dev/null) || _o=
        else
            _o=$("$PROGRAM" version < /dev/null 2> /dev/null) || _o=
        fi
        case $_o in "mothership "*) _o=${_o#mothership } ;; *) _o= ;; esac
        valid_version "$_o" && i_version=$_o
        return 0
    }

    # serial_lt A B: returns 0 when A < B (digit strings, of any length).
    serial_lt() {
        _a=$1 _b=$2
        while [ "${#_a}" -gt 1 ] && [ "${_a#0}" != "$_a" ]; do _a=${_a#0}; done
        while [ "${#_b}" -gt 1 ] && [ "${_b#0}" != "$_b" ]; do _b=${_b#0}; done
        [ "$_a" != "$_b" ] || return 1
        [ "${#_a}" -lt "${#_b}" ] && return 0
        [ "${#_a}" -gt "${#_b}" ] && return 1
        [ "$(printf '%s\n%s\n' "$_a" "$_b" | sort | head -n 1)" = "$_a" ]
    }

    # stays_up WHAT: returns 0 when systemctl is-active --quiet mothership holds for HOLD
    # seconds in a row within WAIT seconds (asked once a second), 1 when it does not (a service
    # that starts and dies, as in a restart loop, included) or when the run is interrupted (a
    # signal trap sets interrupted). WHAT names what is checked ("mothership 1.1").
    stays_up() {
        say "checking that $1 keeps running ($HOLD seconds in a row, within $WAIT)"
        _t=0 _since=
        while :; do
            [ -z "$interrupted" ] || return 1
            if systemctl is-active --quiet mothership; then
                [ -n "$_since" ] || _since=$_t
                [ $((_t - _since)) -ge "$HOLD" ] && return 0
            else
                _since=
            fi
            [ "$_t" -ge "$WAIT" ] && return 1
            sleep 1
            _t=$((_t + 1))
        done
    }

    # quietly COMMAND...: run COMMAND with its output kept apart; if it fails, its output is
    # passed on, each line starting "install.sh: ". Returns COMMAND's status.
    quietly() {
        "$@" > "$work/cmd.out" 2>&1 && return 0
        _rc=$?
        while IFS= read -r _l; do err "$_l"; done < "$work/cmd.out"
        return "$_rc"
    }

    # put_program: install the verified package's mothership (0755) and mothership.service
    # (0644), each put in place whole (copied beside it as X.new, after anything already at
    # that name is removed, then renamed over it), and save the verified manifest as $SAVED.
    # Needs fetch_verified's $work/package and $work/manifest.
    # Touches nothing else: not the state, the user or the service (no daemon-reload).
    # Returns 1 after a message.
    put_program() {
        rm -rf "$work/pkg"
        if ! mkdir "$work/pkg" ||
            ! tar -xzf "$work/package" -C "$work/pkg" mothership mothership.service 2> "$work/tar.err"; then
            while IFS= read -r _l; do err "$_l"; done < "$work/tar.err"
            err "cannot unpack the package"
            return 1
        fi
        for _f in mothership mothership.service; do
            if [ ! -f "$work/pkg/$_f" ] || [ -L "$work/pkg/$_f" ]; then
                err "the package holds no file $_f: refused"
                return 1
            fi
        done
        if ! quietly mkdir -p "${PROGRAM%/*}" "${UNIT%/*}" "$SHARE" ||
            ! quietly rm -f "$PROGRAM.new" "$UNIT.new" "$SAVED.new" ||
            ! quietly cp "$work/pkg/mothership" "$PROGRAM.new" || ! quietly chmod 0755 "$PROGRAM.new" ||
            ! quietly mv -f "$PROGRAM.new" "$PROGRAM" ||
            ! quietly cp "$work/pkg/mothership.service" "$UNIT.new" || ! quietly chmod 0644 "$UNIT.new" ||
            ! quietly mv -f "$UNIT.new" "$UNIT" ||
            ! quietly cp "$work/manifest" "$SAVED.new" || ! quietly chmod 0644 "$SAVED.new" ||
            ! quietly mv -f "$SAVED.new" "$SAVED"; then
            rm -f "$PROGRAM.new" "$UNIT.new" "$SAVED.new"
            err "cannot put the program, its service file and its manifest in place"
            return 1
        fi
        return 0
    }

    # check_ports: refuse if something listens on 443 or 7022 (ss -Hltn); no ss: a note.
    check_ports() {
        if ! command -v ss > /dev/null 2>&1; then
            say "note: no ss on this machine: not checked that ports 443 and 7022 are free"
            return 0
        fi
        _ls=$(ss -Hltn 2> /dev/null) || {
            say "note: ss -Hltn failed: not checked that ports 443 and 7022 are free"
            return 0
        }
        _busy=
        while read -r _ _ _ _local _; do
            case $_local in
            *:443) _busy=443 ;;
            *:7022) _busy=7022 ;;
            esac
            [ -n "$_busy" ] && break
        done << EOT
$_ls
EOT
        [ -z "$_busy" ] ||
            refuse "port $_busy is in use on this machine (ss -Hltn lists a listener on it); mothership needs 443 and 7022: free it and run me again"
    }

    # ask_name: name, from the terminal: standard input if it is one (the question on standard
    # error), else $TTY (the question written to it); refused if there is none, or the answer
    # is not a valid name. An empty answer takes hostname -f.
    ask_name() {
        _def=$(hostname -f 2> /dev/null) || _def=
        valid_name "$_def" || _def=
        if [ -n "$_def" ]; then
            _q="Name or address the units reach this machine by [$_def]: "
        else
            _q="Name or address the units reach this machine by: "
        fi
        _a=
        if [ -t 0 ]; then
            printf 'install.sh: %s' "$_q" >&2
            read -r _a || [ -n "$_a" ] || refuse "no answer: give --name HOST"
        elif (: < "$TTY") 2> /dev/null; then
            # (appended: the terminal is a device; a test's file keeps its answer first)
            printf 'install.sh: %s' "$_q" 2> /dev/null >> "$TTY"
            read -r _a < "$TTY" || [ -n "$_a" ] || refuse "no answer: give --name HOST"
        else
            refuse "give --name HOST (there is no terminal to ask on)"
        fi
        [ -n "$_a" ] || _a=$_def
        valid_name "$_a" || refuse "the name answered: $NAME_RULE: refused"
        name=$_a
    }

    # undo_first_install: take away what this first install put in place before it started the
    # service, so that install.sh can be run again once the cause is fixed: the program and
    # its service file (not there before: installed was false), the saved manifest (put back
    # if there was one), $SHARE and the state directory only if this run made them (the state
    # only if it is still empty). The user stays. Uses made_share, made_state, had_saved.
    undo_first_install() {
        rm -f "$PROGRAM" "$PROGRAM.new" "$UNIT" "$UNIT.new" "$SAVED.new"
        if [ -n "$had_saved" ]; then
            quietly cp "$work/saved.before" "$SAVED.new" && quietly mv -f "$SAVED.new" "$SAVED"
        else
            rm -f "$SAVED"
        fi
        [ -z "$made_share" ] || rm -rf "$SHARE"
        [ -z "$made_state" ] || rmdir "$STATE" 2> /dev/null
        if [ -n "$made_state" ] && [ -d "$STATE" ]; then
            err "nothing was started and the program was taken away again; $STATE holds what init left: look at it, and empty it before you run install.sh again"
        else
            err "nothing was started and the program was taken away again (the user mothership stays)"
        fi
    }

    # install_failed WHAT [enable]: a first install that failed once the service was to be
    # started (or was interrupted then: WHAT is replaced): WHAT, init's output (kept: it is
    # not made again), and how to go on; exit 1. With enable, the service may be neither
    # loaded nor enabled, so the way on enables it.
    install_failed() {
        trap 'exit 1' HUP INT TERM
        if [ -n "$interrupted" ]; then
            err "interrupted; what was installed is left as it is (mothership may be running)"
        else
            err "$1"
        fi
        err "what mothership init said:"
        while IFS= read -r _l; do err "  $_l"; done < "$work/init.out"
        if [ "${2:-}" = enable ]; then
            _how="systemctl daemon-reload, then systemctl enable --now mothership"
        else
            _how="systemctl restart mothership"
        fi
        err "to go on: fix the cause (journalctl -u mothership), then $_how; or start over with install.sh --uninstall and rm -rf $STATE"
        exit 1
    }

    # do_install: a first install (a plain run).
    do_install() {
        if installed; then
            installed_version
            err "mothership is already on this machine (${i_version:-version unknown}): run install.sh --upgrade to upgrade it"
            if [ ! -f "$SAVED" ] || [ ! -e "$PROGRAM" ]; then
                # Not a whole install: cut short, or made by hand.
                _have= _lack=
                [ -e "$PROGRAM" ] && _have="$_have $PROGRAM" || _lack="$_lack $PROGRAM"
                [ -e "$UNIT" ] && _have="$_have $UNIT" || _lack="$_lack $UNIT"
                [ -f "$SAVED" ] && _have="$_have $SAVED" || _lack="$_lack $SAVED"
                [ -d "$STATE" ] && _have="$_have $STATE"
                err "it is not whole (an install cut short, or one made by hand): present:$_have; missing:$_lack"
                err "install.sh --upgrade puts the latest release in place over it, keeping the state; or remove it: install.sh --uninstall, then rm -rf $STATE (the CA and its key, the units, the users: gone for good)"
            fi
            exit 1
        fi
        check_ports
        [ -n "$name_given" ] || ask_name
        fetch_verified || exit 1
        say "verified $m_version"
        # Only now is this machine changed.
        # What was there before, so that a failure takes away only what this run made.
        made_state= made_share= had_saved=
        [ -d "$STATE" ] || made_state=1
        [ -d "$SHARE" ] || made_share=1
        if [ -f "$SAVED" ]; then
            quietly cp "$SAVED" "$work/saved.before" || refuse "cannot keep a copy of $SAVED"
            had_saved=1
        fi
        if ! id mothership > /dev/null 2>&1; then
            # A group mothership already there (left by a user removed without it): the user
            # joins it; else useradd makes it.
            if getent group mothership > /dev/null 2>&1; then
                set -- -g mothership
            else
                set -- --user-group
            fi
            quietly useradd --system "$@" --home-dir "$STATE" --shell /usr/sbin/nologin mothership ||
                refuse "cannot make the system user mothership (useradd failed)"
        fi
        if ! { quietly mkdir -p "$STATE" && quietly chmod 0700 "$STATE" && quietly chown mothership:mothership "$STATE"; }; then
            err "cannot make the state directory $STATE, 0700, owned by mothership"
            undo_first_install
            exit 1
        fi
        if ! put_program; then
            undo_first_install
            exit 1
        fi
        if ! runuser -u mothership -- "$PROGRAM" -state "$STATE" -name "$name" init > "$work/init.out" 2>&1; then
            while IFS= read -r _l; do err "$_l"; done < "$work/init.out"
            err "mothership init failed (above)"
            undo_first_install
            exit 1
        fi
        # From here a signal (Ctrl-C, a dropped SSH session, kill) only sets interrupted: the
        # step under way is let finish, then install_failed says how to go on.
        trap 'interrupted=1' HUP INT TERM
        quietly systemctl daemon-reload || install_failed "systemctl daemon-reload failed" enable
        [ -z "$interrupted" ] || install_failed "" enable
        quietly systemctl enable --now mothership ||
            install_failed "systemctl enable --now mothership failed: see systemctl status mothership and journalctl -u mothership -n 20" enable
        [ -z "$interrupted" ] || install_failed "" enable
        stays_up "mothership $m_version" ||
            install_failed "mothership did not stay up (running $HOLD seconds in a row, within $WAIT): see journalctl -u mothership -n 20; what was installed is left for you to look at"
        _h=$name
        case $_h in *:*) _h="[$_h]" ;; esac
        say "mothership $m_version is installed."
        say "Web UI: https://$_h/"
        say "Units link to: $name port 7022"
        say "Open TCP 443 and 7022 in your firewall if it has one."
        # init's output, but its admin line: said once, last
        while IFS= read -r _l; do
            case $_l in "Log in as admin"*) continue ;; esac
            say "$_l"
        done < "$work/init.out"
        say "Log in now as admin, password admin: the first login makes you change it."
        exit 0
    }

    # do_uninstall: stop and remove the program and its service; the state, the backups and
    # the user stay. Fetches nothing.
    do_uninstall() {
        installed || refuse "mothership is not on this machine"
        installed_version
        if [ -e "$UNIT" ]; then
            quietly systemctl disable --now mothership ||
                refuse "systemctl disable --now mothership failed (above): nothing removed; see systemctl status mothership"
        else
            # No service file of ours: stopped if one is loaded from elsewhere, else nothing.
            systemctl disable --now mothership > /dev/null 2>&1 || :
        fi
        rm -f "$PROGRAM" "$PREVIOUS" "$UNIT" || refuse "cannot remove the program and its service file"
        rm -rf "$SHARE" || refuse "cannot remove $SHARE"
        quietly systemctl daemon-reload || say "note: systemctl daemon-reload failed"
        say "mothership ${i_version:-(version unknown)} is removed."
        say "Left in place: $STATE (its state: the CA and its key, the units, the users), $BACKUPS and the user mothership. To remove them too:"
        say "  rm -rf $STATE $BACKUPS"
        say "  userdel mothership"
        say "Or, to install mothership again with this state: install.sh --upgrade"
        exit 0
    }

    # prune_copies: keep the three newest state copies in $BACKUPS (by the time in their
    # names, state-FROM-YYYYMMDDTHHMMSSZ.tar), never the one just made ($copy). Other files are
    # left alone.
    prune_copies() {
        _list=$(for _f in "$BACKUPS"/state-*.tar; do
            [ -f "$_f" ] && [ ! -L "$_f" ] || continue
            _b=${_f##*/}
            case $_b in *[!A-Za-z0-9.-]*) continue ;; esac
            case ${_b##*-} in
            [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z.tar) ;;
            *) continue ;;
            esac
            printf '%s %s\n' "${_b##*-}" "$_b"
        done | sort -r)
        _k=0
        while read -r _ _b; do
            [ -n "$_b" ] || continue
            _k=$((_k + 1))
            [ "$_k" -le 3 ] || [ "$BACKUPS/$_b" = "$copy" ] || rm -f "${BACKUPS:?}/${_b:?}"
        done << EOT
$_list
EOT
    }

    # copy_state: the state directory, stopped, as a tar file $copy in $BACKUPS (a 0700
    # directory owned by root), 0600 from the start, made beside it as .part and renamed;
    # then prune_copies. Returns 1 after a message, with nothing left of the copy.
    copy_state() {
        copy=
        if ! { quietly mkdir -p "$BACKUPS" && quietly chmod 0700 "$BACKUPS" && quietly chown 0:0 "$BACKUPS"; }; then
            err "cannot make $BACKUPS, 0700, owned by root"
            return 1
        fi
        _n=0
        while :; do
            _st=$(date -u +%Y%m%dT%H%M%SZ 2> /dev/null) || _st=
            case $_st in
            [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z) ;;
            *) err "date -u gave no time for the copy's name"; return 1 ;;
            esac
            _c=$BACKUPS/state-$from-$_st.tar
            [ -e "$_c" ] || [ -L "$_c" ] || [ -e "$_c.part" ] || [ -L "$_c.part" ] || break
            _n=$((_n + 1))
            [ "$_n" -lt 3 ] || { err "$_c is there already"; return 1; }
            sleep 1
        done
        _um=$(umask)
        umask 077
        quietly tar -cf "$_c.part" -C "${STATE%/*}" "${STATE##*/}"
        _rc=$?
        umask "$_um"
        if [ "$_rc" != 0 ] || ! quietly chmod 0600 "$_c.part" || ! quietly mv -f "$_c.part" "$_c"; then
            rm -f "${_c:?}.part"
            return 1
        fi
        copy=$_c
        prune_copies
        return 0
    }

    # restore_state: the state directory replaced by the one in $copy: unpacked beside it first
    # (STATE.restore), the current one moved aside (STATE.failed) and removed only once the
    # copy's is in place. Returns 1 with the current one left, if it cannot.
    # Never removes a STATE.restore or STATE.failed it did not make (do_upgrade refuses to start
    # while one is there): one left by a way back cut short may be the only good state.
    restore_state() {
        _r=${STATE:?}.restore _x=${STATE:?}.failed _n=${STATE##*/}
        if [ -e "$_r" ] || [ -L "$_r" ] || [ -e "$_x" ] || [ -L "$_x" ]; then
            err "$_r or $_x is there: not touched"
            return 1
        fi
        if ! quietly mkdir -m 0700 "$_r" || ! quietly tar -xpf "$copy" -C "$_r" ||
            [ ! -d "$_r/$_n" ] || [ -L "$_r/$_n" ]; then
            rm -rf "${_r:?}"
            return 1
        fi
        if [ -e "$STATE" ] || [ -L "$STATE" ]; then
            quietly mv "$STATE" "$_x" || { rm -rf "${_r:?}"; return 1; }
        fi
        if ! quietly mv "$_r/$_n" "$STATE"; then
            [ -e "$_x" ] && quietly mv "$_x" "$STATE"
            rm -rf "${_r:?}"
            return 1
        fi
        rm -rf "${_r:?}" "${_x:?}"
        return 0
    }

    # put_back NAME FILE: FILE as it was (kept as $work/NAME.before when had_NAME is set), or
    # removed if it was not there. Returns 1 if it cannot.
    put_back() {
        eval "_had=\$had_$1"
        if [ -n "$_had" ]; then
            rm -f "${2:?}.new"
            quietly cp -pP "$work/$1.before" "$2.new" && quietly mv -f "$2.new" "$2"
        else
            rm -f "${2:?}" "${2:?}.new"
        fi
    }

    # undo_upgrade: the way back: the new one stopped (and disabled again where there was no
    # service to stop and start); the program, mothership.previous, the service file and the
    # saved manifest as they were; the state from the copy if the new one was started (none
    # before: none again); daemon-reload; the old one started if it was stopped (svc). What
    # could not be put back is listed in undo_bad.
    undo_upgrade() {
        undo_bad=
        if [ -n "$started" ]; then
            if [ -n "$svc" ]; then
                quietly systemctl stop mothership || undo_bad="$undo_bad (stopping $m_version)"
            else
                quietly systemctl disable --now mothership || undo_bad="$undo_bad (stopping $m_version)"
            fi
        fi
        rm -f "${PROGRAM:?}.new"
        if [ -n "$moved" ]; then
            if quietly mv -f "$PREVIOUS" "$PROGRAM"; then
                [ -z "$had_previous" ] || put_back previous "$PREVIOUS" || undo_bad="$undo_bad $PREVIOUS"
            else
                undo_bad="$undo_bad $PROGRAM (the old one is $PREVIOUS)"
            fi
        elif [ -n "$reinstall" ] && [ -n "$had_program" ]; then
            put_back program "$PROGRAM" || undo_bad="$undo_bad $PROGRAM"
        elif [ -z "$had_program" ]; then
            rm -f "${PROGRAM:?}" || undo_bad="$undo_bad $PROGRAM"
        fi
        put_back unit "$UNIT" || undo_bad="$undo_bad $UNIT"
        put_back saved "$SAVED" || undo_bad="$undo_bad $SAVED"
        [ -z "$made_share" ] || rm -rf "${SHARE:?}"
        if [ -n "$started" ]; then
            if [ -n "$had_state" ]; then
                restore_state || undo_bad="$undo_bad $STATE (from $copy)"
            else
                # (made by systemd for the new one: StateDirectory=)
                rm -rf "${STATE:?}" || undo_bad="$undo_bad $STATE"
            fi
        fi
        quietly systemctl daemon-reload || undo_bad="$undo_bad (daemon-reload)"
        if [ -n "$svc" ]; then
            quietly systemctl start mothership || undo_bad="$undo_bad (starting $from)"
        fi
    }

    # upgrade_failed WHAT: the way back, and what came of it said; exit 1. WHAT: what went
    # wrong with the new one ("was interrupted" when a signal came, whatever failed with it).
    # HUP, INT and TERM are ignored until the way back is done, so that it is done whole;
    # after that they end the run (the check that the old one stays up is all that is left).
    upgrade_failed() {
        trap '' HUP INT TERM
        [ -z "$interrupted" ] || set -- "was interrupted"
        undo_upgrade
        interrupted=
        trap 'exit 1' HUP INT TERM
        if [ -n "$reinstall" ]; then
            _fl="$i_version as it was" _what="mothership $i_version"
        elif [ -n "$i_version" ]; then
            _fl=$i_version _what="mothership $i_version"
        else
            _fl="the mothership there before (version unknown)" _what="the mothership there before"
        fi
        if [ -n "$undo_bad" ]; then
            err "$m_version $1; putting $_fl back failed for:$undo_bad"
            [ -z "$copy" ] || err "the state before the upgrade is in $copy"
            err "See journalctl -u mothership."
            exit 1
        fi
        _w=
        [ -z "$had_state" ] || _w=", with its state"
        err "$m_version $1; $_fl is back$_w. See journalctl -u mothership."
        if [ -z "$svc" ]; then
            err "(it had no service file: nothing was started)"
        elif ! stays_up "$_what"; then
            err "$_fl did not stay up either: see systemctl status mothership and journalctl -u mothership -n 20${copy:+; the state before the upgrade is in $copy}"
        fi
        exit 1
    }

    # do_upgrade: --upgrade. The release (latest, or --version) in place of what is installed
    # (also of an install that is not whole: after --uninstall, or cut short), the previous
    # program kept as mothership.previous and the state copied first; both put back if the new
    # one does not stay up. The state, the user and the name are never otherwise touched.
    do_upgrade() {
        installed || refuse "mothership is not on this machine: run install.sh without --upgrade to install it"
        if [ -L "$STATE" ] || { [ -e "$STATE" ] && [ ! -d "$STATE" ]; }; then
            refuse "$STATE is not a directory (a symbolic link, or a file): nothing changed"
        fi
        if [ -L "$BACKUPS" ] || { [ -e "$BACKUPS" ] && [ ! -d "$BACKUPS" ]; }; then
            refuse "$BACKUPS is not a directory (a symbolic link, or a file): nothing changed"
        fi
        for _f in "$STATE.restore" "$STATE.failed"; do
            if [ -e "$_f" ] || [ -L "$_f" ]; then
                err "$_f is there: left by an upgrade whose way back was cut short; it may hold the only good copy of the state (.restore: the state before that upgrade, unpacked; .failed: the state the new one left)"
                err "look at it and at the copies in $BACKUPS, put the right state in place as $STATE, move $_f out of ${STATE%/*}, then run install.sh --upgrade again"
                refuse "nothing changed"
            fi
        done
        installed_version
        from=${i_version:-unknown}
        fetch_verified || exit 1
        say "verified $m_version"
        # The same release: nothing to do if it runs; installed again if it does not (a first
        # install that did not stay up, for example).
        reinstall=
        if [ -n "$i_whole" ] && [ "$m_version" = "$i_version" ]; then
            if systemctl is-active --quiet mothership; then
                say "mothership is already $m_version"
                exit 0
            fi
            say "mothership $m_version is installed but not running: installing it again"
            reinstall=1
        fi
        if [ -z "$reinstall" ] && [ -z "$want_version" ] && serial_lt "$m_serial" "$i_serial"; then
            refuse "the release offered ($m_version, serial $m_serial) is older than what is installed ($from, serial $i_serial); to install it all the same, name it: --upgrade --version $m_version"
        fi
        # Only now is this machine changed. What is there now, so that the way back puts
        # back exactly that.
        had_program= had_previous= had_unit= had_saved= had_state= made_share= moved= started= copy= svc=
        [ -e "$PROGRAM" ] || [ -L "$PROGRAM" ] && had_program=1
        [ -e "$PREVIOUS" ] || [ -L "$PREVIOUS" ] && had_previous=1
        [ -e "$UNIT" ] || [ -L "$UNIT" ] && had_unit=1
        [ -f "$SAVED" ] && had_saved=1
        [ -d "$STATE" ] && had_state=1
        [ -d "$SHARE" ] || made_share=1
        # svc: a service to stop first and start again on the way back: ours, or one whose
        # service file is elsewhere (/lib/systemd/system, say) that is running.
        svc=$had_unit
        [ -n "$svc" ] || ! systemctl is-active --quiet mothership || svc=1
        if ! { { [ -z "$reinstall" ] || [ -z "$had_program" ] || quietly cp -pP "$PROGRAM" "$work/program.before"; } &&
            { [ -z "$had_previous" ] || quietly cp -pP "$PREVIOUS" "$work/previous.before"; } &&
            { [ -z "$had_unit" ] || quietly cp -pP "$UNIT" "$work/unit.before"; } &&
            { [ -z "$had_saved" ] || quietly cp -pP "$SAVED" "$work/saved.before"; }; }; then
            refuse "cannot keep a copy of the files there now (in $work): nothing changed"
        fi
        # From here a signal (Ctrl-C, a dropped SSH session, kill) only sets interrupted: each
        # step is let finish, then the way back is taken.
        trap 'interrupted=1' HUP INT TERM
        # (no service to stop: nothing of ours runs)
        if [ -n "$svc" ] && ! quietly systemctl stop mothership; then
            [ -z "$interrupted" ] || upgrade_failed "was interrupted"
            refuse "systemctl stop mothership failed (above): nothing changed"
        fi
        [ -z "$interrupted" ] || upgrade_failed "was interrupted"
        if [ -n "$had_state" ] && ! copy_state; then
            [ -z "$interrupted" ] || upgrade_failed "was interrupted"
            err "the state could not be copied: nothing was replaced"
            if [ -n "$svc" ]; then
                if quietly systemctl start mothership; then
                    err "$from is started again"
                else
                    err "and $from did not start again: see systemctl status mothership"
                fi
            fi
            exit 1
        fi
        [ -z "$copy" ] || say "the state is copied to $copy (it holds the CA's key: keep it private)"
        [ -z "$interrupted" ] || upgrade_failed "was interrupted"
        # (installed again: mothership.previous stays the one before; the program is kept in
        # $work for the way back)
        if [ -n "$had_program" ] && [ -z "$reinstall" ]; then
            quietly mv -f "$PROGRAM" "$PREVIOUS" ||
                upgrade_failed "was not put in place ($PROGRAM could not be moved to $PREVIOUS)"
            moved=1
        fi
        put_program || upgrade_failed "was not put in place"
        [ -z "$interrupted" ] || upgrade_failed "was interrupted"
        quietly systemctl daemon-reload || upgrade_failed "was not started (systemctl daemon-reload failed)"
        [ -z "$interrupted" ] || upgrade_failed "was interrupted"
        started=1
        # (no service before: none was enabled; it is now, to start at boot)
        if [ -n "$svc" ]; then
            quietly systemctl start mothership || upgrade_failed "did not start"
        else
            quietly systemctl enable --now mothership || upgrade_failed "did not start"
        fi
        # (stays_up returns 1 at once once interrupted: upgrade_failed says which it was)
        stays_up "mothership $m_version" || upgrade_failed "did not stay up"
        if [ -n "$reinstall" ]; then
            _did="mothership $m_version was installed again and keeps running."
        else
            _did="mothership was upgraded from $from to $m_version."
        fi
        if [ -n "$copy" ]; then
            say "$_did The state before it is in $copy (it holds the CA's key: keep it private)."
        else
            say "$_did There was no state to copy (no $STATE)."
        fi
        exit 0
    }

    parse_args "$@"
    check_machine
    work=$(mktemp -d 2> /dev/null) || refuse "cannot make a work directory (mktemp -d failed)"
    [ -n "$work" ] && [ -d "$work" ] || refuse "cannot make a work directory"
    trap 'rm -rf "$work"' EXIT
    trap 'exit 1' HUP INT TERM
    case $mode in
    install) do_install ;;
    upgrade) do_upgrade ;;
    uninstall) do_uninstall ;;
    esac
    exit 1
}
main "$@"
