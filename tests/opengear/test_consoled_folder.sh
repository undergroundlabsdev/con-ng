#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Root and the console service's own folders (console/, logs/) in the Opengear's con-usb, con-flash
# and con-reset: that account may put a link anywhere in them, at any moment. Whatever it does,
# nothing of root's gets into a copy, into the flash or into its folder, and nothing outside its
# folders is deleted. Run in a user namespace of its own, with a real root (0) and a real consoled
# (101): no root needed; skipped where there are no user namespaces.
# Run from the repository root.
set -u
if [ "${1:-}" != inside ]; then
    unshare -Urmp --fork --map-auto true 2> /dev/null || { echo "SKIP: test_consoled_folder: no user namespaces here"; exit 0; }
    exec timeout -k 5 150 unshare -Urmp --fork --map-auto --mount-proc sh "$0" inside
fi
O=$PWD/br-external/board/opengear-im42xx/rootfs-overlay
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
T=$(mktemp -d /tmp/consoled-folder.XXXXXX) && [ -d "$T" ] || exit 2
chmod 755 "$T"
trap 'kill $(cat "$T/pids" 2> /dev/null) 2> /dev/null; rm -rf "${T:?}"' EXIT
mkdir -p "$T/bin" "$T/root-only/sub" "$T/run" "$T/etc"
# setuidgid, chown and install by name, with consoled 101 and console 102
printf '#!/bin/sh\n[ "$1" = consoled ] || { echo "setuidgid: unknown user $1" >&2; exit 111; }\nshift\nexec setpriv --reuid=101 --regid=102 --clear-groups --no-new-privs "$@"\n' > "$T/bin/setuidgid"
# (the unit's su writes a line in the log each time)
printf '#!/bin/sh\necho "su: $*" >> %s/syslog\nexit 1\n' "$T" > "$T/bin/su"
printf '#!/bin/sh\nw=$1; shift; case "$w" in -h) w="-h $1"; shift ;; esac\nw=$(echo "$w" | sed "s/consoled/101/; s/console/102/")\nexec /usr/bin/chown $w "$@"\n' > "$T/bin/chown"
printf '#!/bin/sh\nfor d; do :; done\nmkdir -p "$d" && /usr/bin/chown 101:102 "$d" && chmod 700 "$d"\n' > "$T/bin/install"
printf '#!/bin/sh\n[ "$1 ${2:-}" = "-u consoled" ] && { echo 101; exit; }\nexec /usr/bin/id "$@"\n' > "$T/bin/id"
for n in logger reboot s70 keygen consoled con-second nothing; do printf '#!/bin/sh\nexit 0\n' > "$T/bin/$n"; done
chmod 755 "$T/bin"/*
SET=$T/set
echo ROOTSECRET > "$T/root-only/key"; echo ROOTSECRET > "$T/root-only/sub/key"; chmod 600 "$T/root-only/key" "$T/root-only/sub/key"; chmod 700 "$T/root-only"
fresh() {
    rm -rf "${SET:?}" "$T/run"; mkdir -p "$SET/console/d" "$SET/logs/port-01" "$SET/ssh" "$T/run/usb"
    echo '{"users":["amy"]}' > "$SET/console/users.json"; echo x > "$SET/console/d/key"; echo hostkey > "$SET/ssh/k"; echo log > "$SET/logs/port-01/a.log"
    /usr/bin/chown -R 101:102 "$SET/console" "$SET/logs"; chmod 700 "$SET/console"; chmod 755 "$SET"
}
E() {
    env PATH="$T/bin:$PATH" CON_NG_SETTINGS_DIR="$SET" CON_NG_STATE_DIR="$SET/console" CON_NG_LOGS_DIR="$SET/logs" CON_NG_RUN="$T/run" \
        CON_NG_SSH_KEYDIR="$SET/ssh" CON_NG_ROOT_HASH="$SET/root.hash" CON_NG_NET_GOOD="$SET/network.good.json" CON_NG_SEED_DIR="$SET/seedrng" \
        CON_NG_S70="$T/bin/s70" CON_NG_REBOOT="$T/bin/reboot" CON_NG_KEYGEN="$T/bin/keygen" CON_NG_CON_USB="$T/bin/none" CON_NG_CON_FLASH="$T/bin/nothing" \
        CON_NG_SECOND="$T/bin/con-second" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_CONSOLE="$T/console" CON_NG_FOLDER_LIB="$O/usr/lib/con-ng/consoled-folder" "$@"
}
u() { E sh -c 'set -- --lib; . "$0"; '"$1" "$O/usr/sbin/con-usb"; }
f() { E env CON_NG_CMDLINE="$T/etc/cmdline" sh -c 'set -- --lib; . "$0"; '"$1" "$O/usr/sbin/con-flash"; }
leaked() { grep -rql ROOTSECRET "$@" 2> /dev/null; }
whole() { [ "$(cat "$T/root-only/key" "$T/root-only/sub/key" 2> /dev/null | grep -c ROOTSECRET)" = 2 ]; }

# ---- it works at all: what goes in comes out, with owners and modes, but for what is left out ----
fresh; echo S > "$SET/console/systems-secrets.json"; /usr/bin/chown 101:102 "$SET/console/systems-secrets.json"; chmod 600 "$SET/console/systems-secrets.json"; chmod 640 "$SET/console/users.json"
a=$(u "contents x"); [ -n "$a" ] || fail "contents: nothing"
u "pack '$T/run/a.tar'" || fail "pack failed"
[ "$(tar -xOf "$T/run/a.tar" ./console.tar | tar -xOf - ./systems-secrets.json)" = S ] || fail "systems-secrets.json is not in the copy"
echo other > "$SET/console/users.json"; echo S2 > "$SET/console/systems-secrets.json"; echo late > "$SET/console/late.json"
u "put_in_place '$SET' '$T/run/a.tar'" || fail "put_in_place failed"
[ "$(u "contents x")" = "$a" ] || fail "put in place is not what was packed: $(ls -lanR "$SET")"
[ "$(cat "$SET/console/systems-secrets.json")" = S ] && [ "$(stat -c '%u %a' "$SET/console/systems-secrets.json")" = "101 600" ] || fail "the copy's systems-secrets.json is not in place"
[ ! -e "$SET/console/late.json" ] || fail "put in place: an older file stays"
# ... what a copy has is taken from it, what it has not is the unit's own (this account cannot get to the unpacked copy by path)
own() { echo "$1" > "$SET/console/usb-consoles.json"; echo "$1" > "$SET/console/systems-secrets.json"; /usr/bin/chown 101:102 "$SET/console/"*.json; }
fresh; own copy; u "pack '$T/run/b.tar'"; own unit; u "put_in_place '$SET' '$T/run/b.tar'"
[ "$(cat "$SET/console/usb-consoles.json" "$SET/console/systems-secrets.json" | tr '\n' ' ')" = "copy copy " ] || fail "put in place: the unit's own over the copy's: $(cat "$SET/console/usb-consoles.json" "$SET/console/systems-secrets.json")"
fresh; u "pack '$T/run/b.tar'"; own unit; u "put_in_place '$SET' '$T/run/b.tar'"
[ "$(cat "$SET/console/usb-consoles.json" "$SET/console/systems-secrets.json" | tr '\n' ' ')" = "unit unit " ] || fail "put in place, a copy without them: the unit's own are lost"
# ... and whether a copy is this unit's is found out by its unit-id
fresh; echo ffeeddccbbaa99887766554433221100 > "$SET/console/unit-id"; /usr/bin/chown 101:102 "$SET/console/unit-id"
( umask 077; mkdir "$SET/.new" ); cp -a "$SET/console" "$SET/.new/"
u "chosen=yes; own_by_id '$SET/.new'" || fail "a copy with this unit's id is not known as its own"
echo 00112233445566778899aabbccddeeff > "$SET/.new/console/unit-id"
u "chosen=yes; own_by_id '$SET/.new'" && fail "a copy with another id is taken for this unit's"
rm -rf "${SET:?}/.new"

# as_consoled: arguments, umask and groups arrive as they should, whatever is in them
[ "$(u 'umask 027; as_consoled "printf \"%s|\" \"\$1\" \"\$2\" \"\$3\"; umask; id -u; id -G" "a  b*" "-x \$HOME" ""' | tr '\n' ' ')" = 'a  b*|-x $HOME||0027 101 102 ' ] || fail "as_consoled: $(u 'umask 027; as_consoled "printf \"%s|\" \"\$1\" \"\$2\" \"\$3\"; umask; id -u; id -G" "a  b*" "-x \$HOME" ""')"
# an idle unit's rounds write nothing in the log, and look at systems.json only when something changed
fresh; : > "$T/syslog"; mkdir -p "$T/run/usb/logs/port-logs"
cat > "$T/bin/setuidgid.count" << END
#!/bin/sh
echo x >> "$T/runs"
exec "$T/bin/setuidgid.real" "\$@"
END
chmod 755 "$T/bin/setuidgid.count"; chmod 666 "$T/syslog"
cp "$T/bin/setuidgid" "$T/bin/setuidgid.real"; cp "$T/bin/setuidgid.count" "$T/bin/setuidgid"; : > "$T/runs"
u 'logs_mounted() { true; }; copying() { true; }; copy_now() { return 0; }; marked=; q=$(quick); done_q=$q; log_marks; for i in 1 2 3 4 5; do copy_step; log_marks; done' > /dev/null 2>&1
[ ! -s "$T/syslog" ] || fail "idle rounds write in the log: $(sort "$T/syslog" | uniq -c | cut -c1-100 | head -3)"
[ "$(wc -l < "$T/runs")" -le 8 ] || fail "five idle rounds: consoled's account was used $(wc -l < "$T/runs") times, not once a round"
cp "$T/bin/setuidgid.real" "$T/bin/setuidgid"
# two at the same moment do not spoil each other's work files
fresh; a=$(u "contents")
u 'n=0; while [ $n -lt 25 ]; do pack "$BASE/busy.tar" > /dev/null 2>&1; contents > /dev/null; n=$((n + 1)); done' & p=$!
n=0; while kill -0 $p 2> /dev/null; do b=$(u contents); [ "$b" = "$a" ] || n=$((n + 1)); u 'pack "$BASE/two.tar"' || n=$((n + 1)); [ "$(tar -tf "$T/run/usb/two.tar" 2> /dev/null | grep -c "console.tar\|ssh/k")" = 2 ] || n=$((n + 1)); done
wait $p; [ $n = 0 ] || fail "two con-usb at the same moment spoil each other's look or copy ($n times)"

# ---- systems.json, the keys and the secrets in a copy are of one moment ----
# (the service writes them one after the other, the folder held: systems_change_write)
fresh; sync_files="systems.json system-keys.json systems-secrets.json"
setpriv --reuid=101 --regid=102 --clear-groups sh -c 'cd "$1" || exit; n=0; while :; do n=$((n + 1)); (flock -x 3; for f in $2; do echo $n > "$f.new"; mv "$f.new" "$f"; sleep 0.05; done) 3< .; sleep 0.4; done' sh "$SET/console" "$sync_files" & p=$!
sleep 1; mixed=0 done=0 i=0
while [ $i -lt 40 ]; do
    if u "pack '$T/run/m.tar'"; then
        done=$((done + 1)); tar -xOf "$T/run/m.tar" ./console.tar > "$T/run/m2.tar"
        [ "$(for f in $sync_files; do tar -xOf "$T/run/m2.tar" "./$f"; done | sort -u | wc -l)" = 1 ] || mixed=$((mixed + 1))
    fi
    i=$((i + 1))
done
kill $p; wait $p 2> /dev/null
[ $mixed = 0 ] && [ $done -ge 30 ] || fail "$mixed of $done copies hold the systems and their passwords from two moments (of $i)"

# ---- links there: never followed as root ----
fresh; ln -s "$T/root-only/key" "$SET/console/systems-secrets.json"; ln -s "$T/root-only" "$SET/console/dir"; ln -s "$T/root-only/key" "$SET/console/systems.json"
u "pack '$T/run/b.tar'; pack '$T/run/all.tar' all; put_in_place '$SET' '$T/run/b.tar'; systems_now > '$T/run/sys'; contents x > /dev/null"
leaked "$SET" "$T/run" && fail "a link in console/ led root to a file of its own: $(grep -rl ROOTSECRET "$SET" "$T/run")"
whole || fail "a link in console/ led to a deletion"

# ---- a folder swapped for a link, over and over, while root's scripts work ----
swap() { # swap DIR: DIR/d a folder, then a link to root's
    setpriv --reuid=101 --regid=102 --clear-groups sh -c 'cd "$1" || exit; while :; do mv d d.real; ln -s "$2" d; rm d; mv d.real d; done' sh "$1" "$T/root-only" > /dev/null 2>&1 &
    echo $! > "$T/pids"
}
unswap() { kill "$(cat "$T/pids")" 2> /dev/null; wait 2> /dev/null; }
fresh; swap "$SET/console"
i=0; while [ $i -lt 25 ]; do u "pack '$T/run/c$i.tar'; contents x > /dev/null"; i=$((i + 1)); done
unswap
leaked "$T/run" && fail "a folder swapped for a link brought root's files into a copy"
# the same, without luck: nothing root itself runs has a path in there
mkdir -p "$T/spy"
# (a stand-in for each program, which notes a path in there when it is root that runs it)
for n in tar find rm cp cat stat sha256sum mv ls head; do
    cat > "$T/spy/$n" << END
#!/bin/sh
if [ "\$(/usr/bin/id -u)" = 0 ]; then
    case "\$(/usr/bin/pwd)/ \$* " in
    *" -path ./console "*) ;; # (left out by find)
    *"$SET/console/"* | *" ./console/"* | *" ./console "*) echo "$n in \$(/usr/bin/pwd): \$*" >> "$T/spied" ;;
    esac
fi
PATH=\${PATH#"$T/bin:"} # (then as without this stand-in)
exec $n "\$@"
END
done
chmod 755 "$T/spy"/*
: > "$T/spied"; chmod 666 "$T/spied"
fresh; echo S > "$SET/console/systems-secrets.json"
OLD=$PATH; cp "$T/spy"/* "$T/bin/"
u "quick > /dev/null; contents x > /dev/null; pack '$T/run/s.tar'; put_in_place '$SET' '$T/run/s.tar'; systems_now"
[ ! -s "$T/spied" ] || fail "root itself went into consoled's folder: $(cut -c1-160 "$T/spied" | sort | uniq | head -8)"
: > "$T/spied"; fresh; mkdir -p "$T/probe"
f "probe='$T/probe'; copy_settings"
[ -f "$T/probe/console/users.json" ] && [ -f "$T/probe/ssh/k" ] || fail "con-flash: the settings were not copied: $(ls -R "$T/probe")"
[ ! -s "$T/spied" ] || fail "con-flash: root itself went into consoled's folder: $(cut -c1-160 "$T/spied" | sort | uniq | head -8)"
: > "$T/spied"; fresh; ln -s "$T/root-only" "$SET/console/link"
E sh "$O/usr/sbin/con-reset" -y > "$T/out" 2>&1 || fail "con-reset: $(cat "$T/out")"
[ -d "$SET/console" ] && [ -z "$(/bin/ls -A "$SET/console" "$SET/logs" | grep -v ":$" | grep .)" ] || fail "con-reset: not emptied: $(/bin/ls -AR "$SET")"
whole || fail "con-reset followed a link"
[ ! -s "$T/spied" ] || fail "con-reset: root itself went into consoled's folder: $(cut -c1-160 "$T/spied" | sort | uniq | head -8)"
for n in tar find rm cp cat stat sha256sum mv ls head; do rm -f "$T/bin/$n"; done

# ---- emptied: users.json goes first (pam_slc: users and no aaa.json is "no outside check") ----
fresh; for n in aaa.json a.json ports.json z.json; do echo x > "$SET/console/$n"; done; /usr/bin/chown 101:102 "$SET/console/"*.json
cat > "$T/bin/rm" << 'END'
#!/bin/sh
# (one name at a time, and after each: users without the outside check's setting?)
for a; do
    case "$a" in -*) continue ;; esac
    /usr/bin/rm -rf -- "$a"
    [ -e "$LOOK/aaa.json" ] || [ ! -e "$LOOK/users.json" ] || echo "after $a" >> "$LOOKED"
done
END
chmod 755 "$T/bin/rm"; : > "$T/looked"; chmod 666 "$T/looked"
LOOK="$SET/console" LOOKED="$T/looked" u "folder_empty '$SET/console'" || fail "folder_empty failed"
/usr/bin/rm -f "$T/bin/rm"
[ -z "$(ls -A "$SET/console")" ] || fail "folder_empty: left are $(ls -A "$SET/console")"
[ ! -s "$T/looked" ] || fail "folder_empty: users.json was there without aaa.json: $(head -n 1 "$T/looked")"

# ---- deleting while a process of the account swaps the folder and writes more ----
fresh; swap "$SET/console"
E sh "$O/usr/sbin/con-reset" -y > "$T/out" 2>&1
[ -z "$(ls -A "$SET/console")" ] || fail "con-reset with a process of the account at work: left are $(ls -A "$SET/console")"
kill -0 "$(cat "$T/pids")" 2> /dev/null && fail "con-reset: a process of the account goes on"
unswap; whole || fail "con-reset: a folder swapped for a link: root's files are deleted"
fresh; u "pack '$T/run/p.tar'"; swap "$SET/console"
u "put_in_place '$SET' '$T/run/p.tar'" || fail "put_in_place with a process of the account at work: failed"
unswap; whole || fail "put_in_place: a folder swapped for a link: root's files are deleted"
[ -f "$SET/console/users.json" ] || fail "put_in_place with a process of the account at work: $(ls -A "$SET/console")"

[ $failures = 0 ] && echo "test_consoled_folder: all passed" || { echo "test_consoled_folder: $failures failure(s)"; exit 1; }
