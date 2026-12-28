#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the Opengear's flash plumbing (br-external/board/opengear-im42xx): con-flash and
# S10settings, on the workstation, with file-backed fakes: /proc/mtd, the mtd devices (plain
# files of the partitions' sizes), flash_eraseall (fills a file with 0xff; with -j on the
# settings partition it "formats" a fake JFFS2), mount and umount (a fake JFFS2 kept as a
# directory, its mounts listed in a fake /proc/mounts), the kernel's held image
# (/sys/firmware/con-ng), con-consoled's audit, S70console, reboot. The images are made here:
# a con-ng image.bin (header, an XZ cpio payload, a stub with its words, a fake zImage) and a
# stock whole-chip copy.
#
# Checked: the offset guard (the U-Boot and boot-config partitions, unknown names, a kernel
# partition of another size, lengths, a layout outside 0x040000-0xfe0000); each of the image
# checks refuses what it must; the stock copy's checks; status; install, update and
# restore-stock end to end (what lands in which partition, the rest untouched, the held image
# released, the settings partition prepared with this system's settings but not the port
# logs, the activity lines, the restart); the refusals (wrong boot, bad image, "yes" not
# typed); a partition that does not keep what is written; S10settings' decisions.
# Run from the repository root, under sh, then again with BusyBox's applets first in PATH
# (the unit's userland) if busybox is installed.
set -u
# A detached run (tools/vm.sh run: nohup, in the background) ignores HUP, INT and QUIT, and a
# shell cannot trap a signal ignored when it started: con-flash's signal cases need them back.
[ -n "${SIGNALS_RESET:-}" ] || SIGNALS_RESET=1 exec env --default-signal=HUP,INT,QUIT,TERM sh "$0" "$@"
B=$PWD/br-external/board/opengear-im42xx
O=$B/rootfs-overlay
CF=$O/usr/sbin/con-flash
S10=$O/etc/init.d/S10settings
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'chmod -R u+w "$T" 2> /dev/null; rm -rf "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
calls() { cat "$T/calls" 2> /dev/null; }

for f in "$CF" "$S10"; do
    [ -x "$f" ] || fail "$f is not executable"
    sh -n "$f" || fail "$f does not parse (sh)"
    if command -v dash > /dev/null 2>&1; then dash -n "$f" || fail "$f does not parse (dash)"; fi
done

# ---- the images ----
python3 -I - "$T" << 'PY'
import lzma, os, struct, sys
t = sys.argv[1]

def newc(entries):
    out = b""
    ino = 1
    for name, mode, data in entries + [("TRAILER!!!", 0, b"")]:
        nb = name.encode() + b"\0"
        f = [ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(nb), 0]
        h = b"070701" + b"".join(b"%08X" % v for v in f) + nb
        h += b"\0" * ((4 - len(h) % 4) % 4)
        out += h + data + b"\0" * ((4 - len(data) % 4) % 4)
        ino += 1
    return out

def image(entries, version=b"con-ng 0123456789abcdef", zlen=4096, xzbytes=None):
    cpio = newc(entries)
    xz = xzbytes if xzbytes is not None else lzma.compress(cpio, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32,
                                                         filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20}])
    xz += b"\0" * ((4 - len(xz) % 4) % 4)
    size = 8 + len(xz)
    zoff = 0x800
    kpart = zoff + zlen
    stub = bytearray(zoff)
    struct.pack_into("<9I", stub, 0, 0xEA00002A, 0x42534E43, 0x01000000, 0x00800000, zoff, 0x03FFE000, kpart, 0x01800000, 3)
    stub[84:84 + len(version)] = version
    z = bytearray(os.urandom(zlen))
    z[-1] = 0  # (the tests turn a byte into "X")
    struct.pack_into("<3I", z, 0x24, 0x016F2818, 0, zlen)
    return b"\x45\x3d\xcd\x28" + struct.pack("<I", size) + xz + bytes(stub) + bytes(z)

good = [("init", 0o100755, b"#!/bin/sh\n"), ("sbin", 0o40755, b""), ("sbin/init", 0o100755, b"x"),
        ("dev", 0o40755, b""), ("dev/console", 0o20600, b"")]
open(t + "/good.bin", "wb").write(image(good))
open(t + "/good2.bin", "wb").write(image(good, version=b"con-ng fedcba9876543210", zlen=8192))
# 1 MiB of padding after the archive's trailer: cpio is gone long before xz has written it.
pad = lzma.compress(newc(good) + b"\0" * (1 << 20), format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)
open(t + "/padded.bin", "wb").write(image(good, xzbytes=pad))
# the same, wrong only at its end: the stream's CRC of the data, which follows all of it
bad = bytearray(pad)
bad[-12 - 4 * ((bad[-8] | bad[-7] << 8) + 1) - 1] ^= 0xFF
open(t + "/padbad.bin", "wb").write(image(good, xzbytes=bytes(bad)))
open(t + "/noinit.bin", "wb").write(image([e for e in good if e[0] != "init"]))
# A stock whole-chip copy: U-Boot's block (the fake unit's), sector 1, a configuration, the
# image header at 0x240000 (cramfs magic, size 0xb57000), a kernel that is no con-ng stub,
# zeros to 0xfeffff.
uboot = bytes((i * 31 + 7) & 0xFF for i in range(0x20000))
open(t + "/uboot.bin", "wb").write(uboot)
chip = bytearray(b"\0" * 0xFF0000)
chip[0:0x20000] = uboot
chip[0x20000:0x40000] = b"\x11" * 0x20000
chip[0x40000:0x240000] = bytes((i * 7) & 0xFF for i in range(0x200000))
chip[0x240000:0x240008] = b"\x45\x3d\xcd\x28" + struct.pack("<I", 0xB57000)
chip[0x240008:0xF20000] = bytes((i * 13 + 1) & 0xFF for i in range(0xF20000 - 0x240008))
chip[0x240000 + 0xB57000:0x240000 + 0xB57000 + 8] = b"\x0f\x00\x00\xea\x00\x00\x00\x00"
open(t + "/stock.bin", "wb").write(bytes(chip))
PY
[ -s "$T/good.bin" ] && [ -s "$T/stock.bin" ] || { echo "FAIL: the test images were not made"; exit 1; }

# mutate SRC DST OFFSET HEXBYTES: a copy of SRC with bytes changed at OFFSET.
mutate() {
    cp "$1" "$2"
    hx=$4 out=""
    while [ -n "$hx" ]; do
        out="$out\\$(printf '%03o' "0x${hx%"${hx#??}"}")"
        hx=${hx#??}
    done
    printf "$out" | dd of="$2" bs=1 seek="$3" conv=notrunc 2> /dev/null
}
size_of() { wc -c < "$1" | tr -d ' '; }
u32() { od -An -tu4 -j "$2" -N4 "$1" | tr -d ' \n'; }
hsize=$(u32 "$T/good.bin" 4) # the good image's header size: the stub is there

# ---- the fakes ----
mkdir -p "$T/bin" "$T/dev" "$T/sys" "$T/jffs2/content" "$T/settings" "$T/tmp" "$T/run"
# hooks: what a case wants the stand-ins to do, one word a line ("none" in a fresh unit).
hook() { echo "$1" >> "$T/hooks"; }
# sig WHERE: with the hook WHERE:SIGNAL, the signal goes to con-flash (the topmost process with
# its path as an argument) and to the stand-in itself, as a terminal's Ctrl-C reaches both. At
# s70-stop the pid of con-flash is also left in cfpid.
cat > "$T/bin/sig" << EOF
#!/bin/sh
p=\$PPID top=""
while [ "\${p:-0}" -gt 1 ]; do
    tr '\\000' '\\n' < /proc/\$p/cmdline 2> /dev/null | grep -qxF "$CF" && top=\$p
    p=\$(sed -n 's/^PPid:[^0-9]*//p' /proc/\$p/status 2> /dev/null)
done
[ "\$1" = s70-stop ] && echo "\$top" > "$T/cfpid"
sg=\$(sed -n "s/^\$1://p" "$T/hooks")
[ -z "\$sg" ] || kill -"\$sg" \$top \$PPID
exit 0
EOF
cat > "$T/bin/flash_eraseall" << EOF
#!/bin/sh
echo "flash_eraseall \$*" >> "$T/calls"
"$T/bin/sig" erase
[ ! -e "$T/run/boot-guard" ] && ! flock -n "$T/run/restart.lock" true || echo "erased with the guard open" >> "$T/calls"
grep -qx drive-dies "$T/hooks" && rm -rf "$T/drive/images"
case "\$*" in *mtd3) grep -qx erase-fails-mtd3 "$T/hooks" && exit 1 ;; esac
j=""
for a; do case "\$a" in -j) j=yes ;; -q) ;; *) d=\$a ;; esac; done
[ -f "$T/erase-fails" ] && exit 1
[ -f "$T/change-src" ] && printf 'X' | dd of="\$(cat "$T/change-src")" bs=1 seek=20 conv=notrunc 2> /dev/null
n=\$(wc -c < "\$d" 2> /dev/null | tr -d ' ')
if [ -c "\$d" ]; then exit 0; fi
head -c "\$n" /dev/zero | tr '\000' '\377' > "\$d.new" && cat "\$d.new" > "\$d" && rm -f "\$d.new"
if [ -n "\$j" ] && [ "\$d" = "$T/dev/mtd2" ]; then
    grep -qx jffs2-errors "$T/hooks" && echo "og-im42xx-flash: buffer write error (status timeout)" >> "$T/dmesg"
    rm -rf "$T/jffs2/content"; mkdir -p "$T/jffs2/content"; touch "$T/jffs2/formatted"
fi
EOF
cat > "$T/bin/mount" << EOF
#!/bin/sh
echo "mount \$*" >> "$T/calls"
case "\$*" in
*remount,ro*) [ -f "$T/remount-fails" ] && exit 1; exit 0 ;;
*remount,rw*) [ -f "$T/remount-rw-fails" ] && { echo "mount: Read-only file system (fake)" >&2; exit 1; }; exit 0 ;;
*remount*) exit 0 ;;
*"-t tmpfs"*) exit 0 ;;
*"-t jffs2"*)
    [ -f "$T/jffs2/formatted" ] || { echo "mount: mounting mtd:con-ng-settings failed: Input/output error (fake)" >&2; exit 32; }
    for a; do dir=\$a; done
    cp -a "$T/jffs2/content/." "\$dir/"
    echo "mtd:con-ng-settings \$dir jffs2 rw 0 0" >> "$T/mounts"
    exit 0 ;;
esac
exit 1
EOF
cat > "$T/bin/umount" << EOF
#!/bin/sh
echo "umount \$*" >> "$T/calls"
grep -qx umount-fails "$T/hooks" && exit 1
grep -qx mem-umounted "$T/hooks" && cp "$T/mem-umounted" "$T/meminfo"
dir=\$1
[ "\$1" = -l ] && dir=\$2
grep -q " \$dir jffs2" "$T/mounts" 2> /dev/null || exit 1
rm -rf "$T/jffs2/content"; mkdir -p "$T/jffs2/content"
cp -a "\$dir/." "$T/jffs2/content/"
n=0; while [ -e "\$dir.unmounted.\$n" ]; do n=\$((n + 1)); done
mv "\$dir" "\$dir.unmounted.\$n" && mkdir "\$dir"
grep -v " \$dir jffs2" "$T/mounts" > "$T/mounts.new"; mv "$T/mounts.new" "$T/mounts"
EOF
cat > "$T/bin/mountpoint" << EOF
#!/bin/sh
for a; do d=\$a; done
grep -q " \$d " "$T/mounts" 2> /dev/null
EOF
# seedrng: a creditable seed with the hook seed-ready (the generator is ready), another without.
cat > "$T/bin/seedrng" << EOF
#!/bin/sh
echo "seedrng \$*" >> "$T/calls"
[ ! -e "\$2/../.con-ng-settings" ] || echo "seedrng: marked" >> "$T/calls"
[ "\$1" = -d ] || exit 1
mkdir -p "\$2" && rm -f "\$2"/seed.*
if grep -qx seed-ready "$T/hooks"; then echo s > "\$2/seed.credit"; else echo s > "\$2/seed.no-credit"; fi
EOF
printf '#!/bin/sh\nfor d; do :; done\nmkdir -p "$d"\n' > "$T/bin/install"
printf '#!/bin/sh\n' > "$T/bin/chown"
for n in consoled reboot logger s15 s60 s50crond netapply killall; do
    printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\n' "$n" "$T" > "$T/bin/$n"
done
# con-usb's stand-in: with $T/drive, a drive in use; "use-copy" gives the number in use-copy.
cat > "$T/bin/conusb" << EOF
#!/bin/sh
echo "conusb \$*" >> "$T/calls"
case "\$1" in
system-dir) [ -d "$T/drive" ] && echo "$T/drive" ;;
use-copy) [ -f "$T/use-copy" ] && cat "$T/use-copy" ;;
esac
EOF
# con-second itself, for this machine (its record in the fake partition con-ng-bootrec).
${CC:-cc} -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -O1 -Iconsole-c/src -o "$T/bin/consecond" \
    console-c/src/con-second.c console-c/src/bootrec.c console-c/src/kexecimg.c console-c/src/sha256.c ||
    { echo "FAIL: con-second does not build"; exit 1; }
# S70console's stand-in: stopping it frees the memory in mem-after (if there is one).
cat > "$T/bin/s70" << EOF
#!/bin/sh
echo "s70 \$*" >> "$T/calls"
[ "\$1" = start ] && [ -e /proc/self/fd/9 ] && echo "s70 has the lock" >> "$T/calls"
[ "\$1" = start ] && sed -n 's/^SigIgn:[^0-9a-f]*//p' /proc/self/status > "$T/sigign"
[ "\$1" = stop ] && "$T/bin/sig" s70-stop
[ "\$1" = stop ] && [ -f "$T/mem-after" ] && cp "$T/mem-after" "$T/meminfo"
exit 0
EOF
cat > "$T/bin/pidof" << EOF
#!/bin/sh
[ "\$1" = con-consoled ] || grep -qx "\$1" "$T/running" 2> /dev/null
EOF
# dd: while dd-fails counts above 0, a write to the image partition stops after 64 bytes with an
# error and the kernel's line, as on the unit. With the hook slow-dd it takes 41 s of the fake
# clock.
REALDD=$(command -v dd)
cat > "$T/bin/dd" << EOF
#!/bin/sh
case " \$* " in *" of=$T/dev/mtd3 "*)
    n=\$(cat "$T/dd-fails")
    grep -qx slow-dd "$T/hooks" && echo "51.00 1.00" > "$T/uptime"
    if [ "\$n" -gt 0 ]; then
        echo \$((n - 1)) > "$T/dd-fails"
        i="" k=0 s=0
        for w; do case "\$w" in if=*) i=\$w ;; skip=*) k=\${w#skip=} ;; seek=*) s=\${w#seek=} ;; esac; done
        "$REALDD" "\$i" of="$T/dev/mtd3" bs=64 skip=\$((k * 64)) seek=\$((s * 64)) count=1 conv=notrunc 2> /dev/null
        echo "[  400.000000] og-im42xx-flash: buffer write error (status timeout)" >> "$T/dmesg"
        echo "dd: error writing '$T/dev/mtd3': Connection timed out" >&2
        exit 1
    fi ;;
*" of=$T/drive/images/"*) ! grep -qx drive-full "$T/hooks" || exit 1 ;;
esac
exec "$REALDD" "\$@"
EOF
cat > "$T/bin/nice" << EOF
#!/bin/sh
flock -n "$T/run/con-flash.lock" true || echo "nice: con-flash.lock is held" >> "$T/calls"
shift 2
exec "\$@"
EOF
cat > "$T/bin/dmesg" << EOF
#!/bin/sh
cat "$T/dmesg"
EOF
# con-power's: refused with the hook power-refuses; a restart needs con-flash's lock, as the real one's.
cat > "$T/bin/power" << EOF
#!/bin/sh
echo "power \$* (\$CON_NG_POWER_FROM)" >> "$T/calls"
grep -qx "power-refuses-\$1" "$T/hooks" && { echo "con-power: not now: the settings are being copied" >&2; exit 1; }
flock -n "$T/run/con-flash.lock" true || { echo "con-power: not now: the flash is being written" >&2; exit 1; }
[ "\$1" != restart ] || echo "reboot by con-power" >> "$T/calls"
EOF
chmod +x "$T/bin"/*
UP=/proc/uptime
grant() { echo $(($(cut -d. -f1 /proc/uptime) + 3000)) > "$T/run/no-way-back"; }

# A fresh unit: the partitions as files (U-Boot's the fake's, the others erased), the boot
# source, nothing mounted, no held image, a RAM settings directory with a state and a log.
PROCMTD='dev:    size   erasesize  name
mtd0: 00020000 00020000 "u-boot"
mtd1: 00020000 00020000 "boot-config"
mtd2: 00200000 00020000 "con-ng-settings"
mtd3: 00d40000 00020000 "con-ng-image"
mtd4: 00040000 00020000 "con-ng-key"
mtd5: 00020000 00020000 "con-ng-bootrec"'
ff() { head -c "$1" /dev/zero | tr '\000' '\377'; }
# The master key's partition: bytes of its own, looked at after every case. No command may ever
# change one of them.
{ printf 'a fake key'; head -c 262134 /dev/zero | tr '\000' '\245'; } > "$T/key.bin"
key_kept() { [ ! -f "$T/dev/mtd4" ] || cmp -s "$T/dev/mtd4" "$T/key.bin" || fail "the master key's partition was changed: $(calls)"; }
fresh() {
    key_kept
    rm -rf "$T/dev"/* "$T/sys"/* "$T/jffs2" "$T/settings" "$T/tmp"/* "$T/run"/* "$T/calls" "$T/mounts" \
        "$T/erase-fails" "$T/remount-fails" "$T/remount-rw-fails" "$T/change-src" "$T/sysmtd" "$T/running" \
        "$T/mem-after" "$T/drop_caches" "$T/drive" "$T/use-copy"
    mkdir -p "$T/jffs2/content" "$T/settings/console" "$T/settings/logs"
    echo "$PROCMTD" > "$T/proc-mtd"
    for f in hooks cfpid rc sigign; do echo none > "$T/$f"; done
    echo 0 > "$T/oom"
    echo 0 > "$T/dd-fails"
    : > "$T/dmesg"
    # The kernel's partitions as /sys/class/mtd shows them (flags: 0x800 NOR, 0x400 writable).
    sysmtd mtd0 u-boot 0 131072 0x800
    sysmtd mtd1 boot-config 131072 131072 0x800
    sysmtd mtd2 con-ng-settings 262144 2097152 0xc00
    sysmtd mtd3 con-ng-image 2359296 13893632 0xc00
    sysmtd mtd4 con-ng-key 16252928 262144 0xc00
    sysmtd mtd5 con-ng-bootrec 16515072 131072 0xc00
    mkdir -p "$T/sysmtd/mtd0ro" && echo con-ng-image > "$T/sysmtd/mtd0ro/name"
    printf 'MemTotal:          45000 kB\nMemFree:           20000 kB\nMemAvailable:      20480 kB\n' > "$T/meminfo"
    cp "$T/uboot.bin" "$T/dev/mtd0"
    head -c 131072 /dev/zero | tr '\000' '\021' > "$T/dev/mtd1"
    ff 2097152 > "$T/dev/mtd2"
    ff 13893632 > "$T/dev/mtd3"
    cp "$T/key.bin" "$T/dev/mtd4"
    ff 131072 > "$T/dev/mtd5"
    echo "console=ttyAM0,115200 mem=48M con-ng.boot=${1:-net} initrd=0x01000000,8M" > "$T/cmdline"
    : > "$T/mounts"
    # (a confirmed start; without a drive an update needs an administrator's word: the cases of that are below)
    case "${1:-net}" in flash) : > "$T/run/boot-confirmed"; echo flash > "$T/run/image-running"; grant ;; esac
    echo '{"users": ["admin"]}' > "$T/settings/console/users.json"
    echo "a port log" > "$T/settings/logs/port1.log"
    echo '{"good": 1}' > "$T/settings/network.good.json"
    mkdir "$T/settings/uplink"; echo KEY > "$T/settings/uplink/mothership-key.pem"; echo x > "$T/settings/uplink/else"
}
# sysmtd MTD NAME OFFSET SIZE FLAGS: a fake /sys/class/mtd/MTD.
sysmtd() {
    mkdir -p "$T/sysmtd/$1"
    echo "$2" > "$T/sysmtd/$1/name"
    echo "$3" > "$T/sysmtd/$1/offset"
    echo "$4" > "$T/sysmtd/$1/size"
    echo 131072 > "$T/sysmtd/$1/erasesize"
    echo "$5" > "$T/sysmtd/$1/flags"
}
# Copying con-uplink's files is its own account's work: the stand-ins for that.
printf '#!/bin/sh\necho "uplink-files $*" >> "%s/calls"\n[ "$1" = copy ] && cp "$2/mothership-key.pem" "$3/"\n' "$T" > "$T/bin/uplink-files"
printf '#!/bin/sh\necho "install $*" >> "%s/calls"\nfor d; do :; done\nmkdir -p "$d"\n' "$T" > "$T/bin/install"
chmod +x "$T/bin/uplink-files" "$T/bin/install"
hold() { mkdir -p "$T/sys/con-ng"; cp "$1" "$T/sys/con-ng/image"; : > "$T/sys/con-ng/release"; }
# At most CF_LIMIT seconds: one that calls itself again and again ignores TERM. (con-flash's path
# goes in by the environment: "sig" takes the topmost process with it as an argument for con-flash.)
CF_LIMIT=${CF_LIMIT:-400}
# The console service is known by its command line: the front panel's program (S75panel) and
# con-users are con-consoled too, and always or often there.
cf() {
    rm -rf "$T/proc"; mkdir -p "$T/proc/42" "$T/proc/43" "$T/proc/44"
    printf '%s\0' /usr/sbin/con-consoled -state /var/lib/con-ng/console panel > "$T/proc/43/cmdline"
    printf '%s\0' /usr/sbin/con-consoled -state /var/lib/con-ng/console -accounts-out /run/x passwd bob > "$T/proc/44/cmdline"
    if grep -qx con-consoled "$T/running" 2> /dev/null; then
        printf '%s\0' /usr/sbin/con-consoled -state /var/lib/con-ng/console -ports x -attach-socket y > "$T/proc/42/cmdline"
    fi
    CF_RUN=${CF_RUN:-$CF} env PATH="$T/bin:$PATH" CON_NG_PROC_MTD="$T/proc-mtd" CON_NG_PROC_MOUNTS="$T/mounts" CON_NG_CMDLINE="$T/cmdline" \
        CON_NG_DEV="$T/dev" CON_NG_IMAGE_SYSFS="$T/sys/con-ng" CON_NG_ERASEALL="$T/bin/flash_eraseall" \
        CON_NG_SETTINGS_DIR="$T/settings" CON_NG_STATE_DIR="$T/settings/console" CON_NG_CONSOLED="$T/bin/consoled" \
        CON_NG_S70="$T/bin/s70" CON_NG_UPLINK_FILES="$T/bin/uplink-files" CON_NG_TMP="$T/tmp" CON_NG_RUN="$T/run" CON_NG_REBOOT="$T/bin/reboot" CON_NG_POWER="$T/bin/power" CON_NG_POWER_WAIT=0 \
        CON_NG_SYS_MTD="$T/sysmtd" CON_NG_MEMINFO="$T/meminfo" CON_NG_S60="$T/bin/s60" \
        CON_NG_S50CROND="$T/bin/s50crond" CON_NG_NET_APPLY="$T/bin/netapply" CON_NG_PIDOF="$T/bin/pidof" CON_NG_PROC="$T/proc" \
        CON_NG_OOM="$T/oom" CON_NG_UPTIME="$UP" CON_NG_KILLALL="$T/bin/killall" CON_NG_DROP_CACHES="$T/drop_caches" \
        CON_NG_CON_USB="$T/bin/conusb" CON_NG_SECOND="$T/bin/consecond" CON_NG_S15="$T/bin/s15" \
        CON_NG_OWNERS="$(id -u)" CON_NG_AS_CONSOLED=1 CON_NG_FOLDER_LIB="$O/usr/lib/con-ng/consoled-folder" CON_NG_ROOT_ONLY=no SSH_CLIENT="192.0.2.9 50000 22" \
        timeout -s KILL "$CF_LIMIT" sh -c 'sh=$1; shift; exec $sh "$CF_RUN" "$@"' limited "$SH" "$@"
}
# region FILE OFFSET LEN: its sha256.
region() { dd if="$1" bs=65536 skip=$(($2 / 65536)) count=$((($3 + 65535) / 65536)) 2> /dev/null | head -c "$3" | sha256sum | cut -d' ' -f1; }
sum() { sha256sum "$1" | cut -d' ' -f1; }
erased() { [ "$(region "$1" 0 "$(size_of "$1")")" = "$(ff "$(size_of "$1")" | sha256sum | cut -d' ' -f1)" ]; }

# ---- from an image made before the master key had its place ----
# The last such image's own con-flash and con-second (from git; without its history, or with
# the commit not in it, these cases are left out and that is said), and the flash as its kernel
# shows it: con-ng-image goes to 0xfe0000, its last block is the boot record.
OLD=114e8280
old=""
if git cat-file -e "$OLD^{commit}" 2> /dev/null; then
    mkdir -p "$T/old/src" "$T/old/usr/sbin" "$T/old/usr/lib/con-ng"
    git show "$OLD:br-external/board/opengear-im42xx/rootfs-overlay/usr/sbin/con-flash" > "$T/old/usr/sbin/con-flash" && git show "$OLD:br-external/board/opengear-im42xx/rootfs-overlay/usr/lib/con-ng/consoled-folder" > "$T/old/usr/lib/con-ng/consoled-folder" &&
        for f in con-second.c bootrec.c bootrec.h kexecimg.c kexecimg.h sha256.c sha256.h; do git show "$OLD:console-c/src/$f" > "$T/old/src/$f" || exit 1; done &&
        ${CC:-cc} -std=c11 -D_GNU_SOURCE -O1 -I"$T/old/src" -o "$T/old/consecond" "$T"/old/src/*.c && old=yes || { echo "FAIL: $OLD's con-flash and con-second"; exit 1; }
else
    echo "NOTE: no commit $OLD here: the update from an image before the master key's place is not tested"
fi
# old_kernel, new_kernel: the same chip under the other kernel's partitions.
old_kernel() {
    cat "$T/dev/mtd3" "$T/dev/mtd4" "$T/dev/mtd5" > "$T/dev/all" && mv "$T/dev/all" "$T/dev/mtd3"
    rm -rf "$T/dev/mtd4" "$T/dev/mtd5" "$T/sysmtd/mtd4" "$T/sysmtd/mtd5"; sysmtd mtd3 con-ng-image 2359296 14286848 0xc00
    cp "$T/bin/consecond" "$T/new-consecond"; cp "$T/old/consecond" "$T/bin/consecond"
}
new_kernel() {
    mv "$T/dev/mtd3" "$T/dev/all"
    head -c 13893632 "$T/dev/all" > "$T/dev/mtd3"; tail -c +13893633 "$T/dev/all" | head -c 262144 > "$T/dev/mtd4"; tail -c 131072 "$T/dev/all" > "$T/dev/mtd5"
    rm -f "$T/dev/all"
    sysmtd mtd3 con-ng-image 2359296 13893632 0xc00; sysmtd mtd4 con-ng-key 16252928 262144 0xc00; sysmtd mtd5 con-ng-bootrec 16515072 131072 0xc00
    cp "$T/new-consecond" "$T/bin/consecond"
}
old_cf() { ( CF_RUN=$T/old/usr/sbin/con-flash; cf "$@" ); }
from_before_the_key() {
    [ -n "$old" ] || return 0
    # the unit as it is today: the old system from the flash, its image on the drive as the second
    # one too, a record of starts and of settings changed on a copy, an earlier test-write
    drive flash; ff 262144 > "$T/dev/mtd4"
    old_kernel
    old_cf second > /dev/null 2>&1; rec add S; rec add C; rec add U 7
    old_cf test-write -y > "$T/out" 2>&1 && grep -q "block 107: " "$T/out" || fail "$OLD's test-write: $(cat "$T/out")"
    # its own con-flash writes the first new image
    old_cf update -y "$T/good2.bin" > "$T/out" 2>&1 || fail "the update by $OLD: exit $?: $(cat "$T/out")"
    new_kernel
    [ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good2.bin")")" = "$g2sum" ] || fail "the update by $OLD: the image"
    erased "$T/dev/mtd4" || fail "the update by $OLD: the master key's place is not erased"
    rec show > "$T/out"
    grep -qx starts=0 "$T/out" && grep -qx changed=7 "$T/out" && grep -qx entries=1 "$T/out" && grep -qx torn=0 "$T/out" || fail "the update by $OLD: the boot record as the new system reads it: $(cat "$T/out")"
    cf confirm-image > /dev/null 2>&1
    is_image second "$g2sum" && is_image previous "$gsum" || fail "the update by $OLD: the images on the drive: $(ls "$T/drive/images")"
    # a key is made; the older image starts from the drive after three starts that failed
    cp "$T/key.bin" "$T/dev/mtd4"
    mv "$T/drive/images/previous.bin" "$T/drive/images/second.bin"; mv "$T/drive/images/previous.sha256" "$T/drive/images/second.sha256"
    for k in 1 2 3; do rec add S; done
    [ "$(rec decide)" = second ] && rec check "$T/drive/images/second.bin" "$gsum" > /dev/null || fail "the older second image: not to be started: $(rec show)"
    rec add F 0
    echo "con-ng.second=failover con-ng.boot=net" > "$T/cmdline"; echo failover > "$T/run/image-running"
    old_kernel
    rec show | grep -qx second_fails=1 || fail "the older second image: the boot record as it reads it: $(rec show)"
    rec add H 0 || fail "the older second image: its start is not recorded"
    old_cf status 2>&1 | grep -q "^image:    con-ng .* bytes" || fail "the older second image: status: $(old_cf status 2>&1)"
    old_cf test-write -y > "$T/out" 2>&1 && grep -q "block 105: " "$T/out" || fail "the older second image: its test-write does not go round the key: $(cat "$T/out")"
    # (its boot record full: emptied and begun again, in its block alone)
    python3 -c 'import sys; f = open(sys.argv[1], "r+b"); f.seek(14286848 - 131072 + 8); f.write(b"S\0\xac\xff" * 32766)' "$T/dev/mtd3"
    rec add H 0 || fail "the older second image: a full boot record: $(rec show)"
    new_kernel
    cmp -s "$T/dev/mtd4" "$T/key.bin" || fail "the older second image: the master key's place was changed"
    [ "$(rec decide)" = second ] && rec show | grep -qx prefer=yes || fail "after the older second image: the boot record: $(rec show)"
    echo "con-ng.boot=flash" > "$T/cmdline"; echo flash > "$T/run/image-running"
    cf use-flash > /dev/null 2>&1 && [ "$(rec decide)" = flash ] || fail "after the older second image: use-flash: $(rec show)"
    cf update -y "$T/good.bin" > "$T/out" 2>&1 || fail "the update after that: $(cat "$T/out")"
    cmp -s "$T/dev/mtd4" "$T/key.bin" || fail "the update after that: the master key's place was changed"
    # and what cannot be helped: an update that the older image itself runs erases the key (the
    # rule against that is in who may start and write what: the design, sections 5 and 6)
    old_kernel
    old_cf update -y "$T/good2.bin" > /dev/null 2>&1; new_kernel
    erased "$T/dev/mtd4" || fail "an update run by the older image: this test expects the key gone"
    cp "$T/key.bin" "$T/dev/mtd4"
}

run_suite() {
SH=$1
echo "-- con-flash and S10settings under $SH${2:+ ($2)}"

# ---- the guard and the checks, as functions ----
lib() {
    env PATH="$T/bin:$PATH" CON_NG_SYS_MTD="$T/sysmtd" CON_NG_DEV="$T/dev" CON_NG_TMP="$T/tmp" CON_NG_MEMINFO="$T/meminfo" $SH -c '
        set -- --lib; . "$0"; '"$1" "$CF"
}
fresh net
for p in u-boot boot-config con-ng-key con-ng-bootrec other ""; do
    lib "guard '$p' 100" > /dev/null && fail "guard: $p may be written"
done
lib 'guard con-ng-image 13893632' | grep -qx "$T/dev/mtd3" || fail "guard: the whole image partition: $(lib 'guard con-ng-image 13893632')"
lib 'guard con-ng-settings 1' | grep -qx "$T/dev/mtd2" || fail "guard: the settings partition"
lib 'guard con-ng-image 13893633' > /dev/null && fail "guard: one byte past the image partition"
lib 'guard con-ng-image 0' > /dev/null && fail "guard: nothing to write"
lib 'layout() { echo 196608 2097152; }; guard con-ng-settings 1' > /dev/null && fail "guard: a layout starting at 0x30000 (sector 1)"
lib 'layout() { echo 2359296 14024704; }; guard con-ng-image 1' > /dev/null && fail "guard: a layout reaching the master key"
v=$(lib 'layout() { echo 2359296 14024704; }; guard con-ng-image 1')
case "$v" in *"outside 0x40000-0xf80000"*) ;; *) fail "guard: the reason: $v" ;; esac
# The kernel's own description of the target and of the read-only partitions.
gneg() { # WHAT WORDS: guard con-ng-image refused, its reason holding WORDS; then a fresh unit
    v=$(lib 'guard con-ng-image 1')
    case "$v" in "$T/dev/"*) fail "guard: $1 accepted" ;; *"$2"*) ;; *) fail "guard: $1: '$v'" ;; esac
    fresh net
}
echo 14417920 > "$T/sysmtd/mtd3/size"; gneg "a kernel partition of another size" "bytes, not 0xd40000"
echo 2490368 > "$T/sysmtd/mtd3/offset"; gneg "a kernel partition at another offset" "at offset 2490368, not 0x240000"
echo 65536 > "$T/sysmtd/mtd3/erasesize"; gneg "64 KiB erase blocks" "not 128 KiB"
echo 0x800 > "$T/sysmtd/mtd3/flags"; gneg "a read-only target" "is not writable"
echo 0xc00 > "$T/sysmtd/mtd0/flags"; gneg "a writable u-boot" "u-boot partition (mtd0, flags 0xc00) is writable"
echo 0xc00 > "$T/sysmtd/mtd1/flags"; gneg "a writable boot-config" "boot-config partition (mtd1, flags 0xc00) is writable"
echo garbage > "$T/sysmtd/mtd0/flags"; gneg "unreadable u-boot flags" "writable or unreadable"
rm -r "$T/sysmtd/mtd1"; gneg "no boot-config partition" "no boot-config partition"
v=$(lib 'guard con-ng-settings 1'); case "$v" in "$T/dev/mtd2") ;; *) fail "guard settings: $v" ;; esac
fresh net
rm -r "$T/sysmtd/mtd3"
lib 'guard con-ng-image 1' > /dev/null; [ $? = 3 ] || fail "guard: no partition is not 3"
fresh net
rm "$T/dev/mtd3"
lib 'guard con-ng-image 1' > /dev/null && fail "guard: no device"

fresh net
check() { lib "image_check '$1' ${2:-} && echo OK"; }
[ "$(check "$T/good.bin")" = OK ] || fail "image_check: the good image: $(check "$T/good.bin")"
for i in 1 2 3 4 5; do # cpio ends at the trailer, xz still writing the padding
    [ "$(check "$T/padded.bin")" = OK ] || fail "image_check: padding after the archive ($i): $(check "$T/padded.bin")"
done
[ "$(check "$T/good.bin" "$(sum "$T/good.bin" | tr 'a-f' 'A-F')")" = OK ] || fail "image_check: its sha256 (upper case)"
expect() { # NAME FILE WORDS [SHA]: refused, the reason holding WORDS
    v=$(check "$2" "${4:-}")
    case "$v" in OK) fail "image_check: $1 accepted" ;; *"$3"*) ;; *) fail "image_check: $1: '$v'" ;; esac
}
expect "a wrong sha256" "$T/good.bin" "its sha256 is" 0000
mutate "$T/good.bin" "$T/m.bin" 0 00; expect "no magic" "$T/m.bin" "no image.bin header"
cp "$T/good.bin" "$T/m.bin"; printf '\002\000\000\000' | dd of="$T/m.bin" bs=1 seek=4 conv=notrunc 2> /dev/null
expect "a size of 2" "$T/m.bin" "leaves no payload"
v=$((hsize + 2)); printf "$(printf '\\%03o\\%03o\\%03o\\%03o' $((v & 255)) $((v >> 8 & 255)) $((v >> 16 & 255)) 0)" > "$T/le"
cp "$T/good.bin" "$T/m.bin"; dd if="$T/le" of="$T/m.bin" bs=1 seek=4 conv=notrunc 2> /dev/null
expect "a size not a multiple of 4" "$T/m.bin" "leaves no payload"
mutate "$T/good.bin" "$T/m.bin" $((hsize + 4)) 00000000; expect "no stub magic" "$T/m.bin" "no con-ng boot stub"
mutate "$T/good.bin" "$T/m.bin" $((hsize + 24)) 00000000; expect "a wrong kernel-part length" "$T/m.bin" "kernel-part length"
mutate "$T/good.bin" "$T/m.bin" $((hsize + 2048 + 36)) 00000000; expect "no zImage magic" "$T/m.bin" "no zImage"
mutate "$T/good.bin" "$T/m.bin" $((hsize + 2048 + 44)) 00000000; expect "a zImage length" "$T/m.bin" "the zImage says"
mutate "$T/good.bin" "$T/m.bin" $((hsize + 84)) 00; expect "no version" "$T/m.bin" "version"
mutate "$T/good.bin" "$T/m.bin" 8 00; expect "a payload not XZ" "$T/m.bin" "not XZ"
mutate "$T/good.bin" "$T/m.bin" 40 a5a5a5a5; expect "a damaged XZ stream" "$T/m.bin" "does not decompress"
expect "a payload wrong only at its end" "$T/padbad.bin" "does not decompress"
expect "no /init" "$T/noinit.bin" "has no /init"
{ cat "$T/good.bin"; head -c 14300000 /dev/zero; } > "$T/m.bin"
# (the extra bytes follow the zImage: caught as the length's mismatch or the partition's size)
expect "too long for the partition" "$T/m.bin" "more than the image partition"
head -c 100 "$T/good.bin" > "$T/m.bin"; expect "a short file" "$T/m.bin" "leaves no payload"

stockck() { lib "stock_check '$1' && echo OK"; }
[ "$(stockck "$T/stock.bin")" = OK ] || fail "stock_check: the stock copy: $(stockck "$T/stock.bin")"
sexpect() {
    v=$(stockck "$2")
    case "$v" in OK) fail "stock_check: $1 accepted" ;; *"$3"*) ;; *) fail "stock_check: $1: '$v'" ;; esac
}
head -c 16711679 "$T/stock.bin" > "$T/s.bin"; sexpect "one byte short" "$T/s.bin" "not a whole-chip copy"
mutate "$T/stock.bin" "$T/s.bin" 100 00; sexpect "another U-Boot" "$T/s.bin" "not this unit's"
mutate "$T/stock.bin" "$T/s.bin" 2359296 00; sexpect "no header at 0x240000" "$T/s.bin" "no image header"
mutate "$T/stock.bin" "$T/s.bin" 2359300 0000ff00; sexpect "a kernel past the image partition" "$T/s.bin" "past 0xf80000"
mutate "$T/stock.bin" "$T/s.bin" 2359300 0000d400; sexpect "a kernel at the master key" "$T/s.bin" "past 0xf80000"
for at in 0xf80000 0xfbffff 0xfc0000 0xfdffff; do mutate "$T/stock.bin" "$T/s.bin" $((at)) 01; sexpect "data at $at" "$T/s.bin" "0xf80000-0xfdffff holds data"; done
{ head -c $((0xf80000)) "$T/stock.bin"; ff $((0x70000)); } > "$T/s.bin"
[ "$(stockck "$T/s.bin")" = OK ] || fail "stock_check: erased behind the image: $(stockck "$T/s.bin")"
mutate "$T/stock.bin" "$T/s.bin" $((0x240000 + 0xb57000 + 4)) 434e5342; sexpect "con-ng's image" "$T/s.bin" "con-ng's, not stock's"
mutate "$T/stock.bin" "$T/s.bin" $((0xfe0000 + 5)) 01; sexpect "data at 0xfe0000" "$T/s.bin" "0xfe0000-0xfeffff holds data"

# ---- status ----
fresh net
v=$(cf status 2>&1)
for w in "booted:   from RAM, image.bin by network recovery" "mtd3 con-ng-image, chip 0x240000-0xf7ffff, 13568 KiB" "mtd4 con-ng-key, chip 0xf80000-0xfbffff, 256 KiB" "mtd5 con-ng-bootrec, chip 0xfc0000-0xfdffff, 128 KiB" \
    "mtd0 u-boot, chip 0x0-0x1ffff, 128 KiB, read only" "image:    none (erased)" "settings: in RAM" "held:     no booted image"; do
    echo "$v" | grep -qF "$w" || fail "status: no '$w' in: $v"
done

# ---- install ----
fresh net
hold "$T/good.bin"
cf install -y > "$T/out" 2>&1 || fail "install -y: exit $?: $(cat "$T/out")"
[ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good.bin")")" = "$(sum "$T/good.bin")" ] || fail "install: the image partition does not start with the image"
n=$(size_of "$T/good.bin")
[ "$(region "$T/dev/mtd3" 1966080 1048576)" = "$(ff 1048576 | sha256sum | cut -d' ' -f1)" ] || fail "install: the partition after the image is not erased"
[ "$(sum "$T/dev/mtd0")" = "$(sum "$T/uboot.bin")" ] || fail "install: U-Boot's block changed"
[ "$(grep -c "^flash_eraseall -q $T/dev/mtd3$" "$T/calls")" = 1 ] || fail "install: the image partition was not erased, or more than once: $(calls)"
grep -q "flash_eraseall.*mtd[01]" "$T/calls" && fail "install: U-Boot's or the boot configuration's partition erased"
[ "$(cat "$T/sys/con-ng/release")" = 1 ] || fail "install: the held image was not released"
[ -z "$(ls -A "$T/tmp")" ] || fail "install: something was left in (or copied to) /tmp: $(ls -A "$T/tmp")"
grep -q "checking $T/sys/con-ng/image" "$T/out" || fail "install: the held image was not checked in place: $(cat "$T/out")"
grep -q "^flash_eraseall -q -j $T/dev/mtd2$" "$T/calls" || fail "install: the settings partition was not prepared: $(calls)"
[ -f "$T/jffs2/content/.con-ng-settings" ] || fail "install: no marker in the settings"
grep -q "seedrng: marked" "$T/calls" && fail "install: the settings are marked as con-ng's before they are all there"
[ "$(cat "$T/jffs2/content/console/users.json" 2> /dev/null)" = '{"users": ["admin"]}' ] || fail "install: the state was not copied"
[ -f "$T/jffs2/content/network.good.json" ] || fail "install: network.good.json not copied"
[ "$(ls "$T/jffs2/content/uplink")" = mothership-key.pem ] && grep -q "^uplink-files copy $T/settings/uplink " "$T/calls" && grep -q "^install -d -o uplink -g console -m 0710 " "$T/calls" ||
    fail "install: the enrolment not copied by con-uplink's account: $(calls)"
[ -d "$T/jffs2/content/logs" ] && [ -z "$(ls -A "$T/jffs2/content/logs")" ] || fail "install: the port logs went to the flash"
grep -q "consoled -state $T/settings/console audit $(id -un) 192.0.2.9 flash: install of con-ng 0123456789abcdef" "$T/calls" ||
    fail "install: no 'started' activity line: $(calls)"
grep -q "consoled .* audit .* flash: con-ng 0123456789abcdef written to the flash (install, $n bytes, sha256 $(sum "$T/good.bin"))" "$T/calls" ||
    fail "install: no 'written' activity line: $(calls)"
grep -q "^reboot" "$T/calls" && fail "install: restarted"
grep -q "restart (reboot) to run con-ng from the flash" "$T/out" || fail "install: $(cat "$T/out")"
grep -q "^seedrng -d .*/seedrng$" "$T/calls" || fail "install: no random seed made for the first boot from the flash: $(calls)"
v=$(cf status 2>&1)
echo "$v" | grep -qF "image:    con-ng 0123456789abcdef, $n bytes" || fail "status after install: $v"
# again, the settings already con-ng's: kept
cf install -y "$T/good2.bin" > "$T/out" 2>&1 || fail "install FILE: exit $?: $(cat "$T/out")"
grep -q "the flash already holds con-ng's settings: kept" "$T/out" || fail "install FILE: the settings: $(cat "$T/out")"
[ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good2.bin")")" = "$(sum "$T/good2.bin")" ] || fail "install FILE: not written"
# a URL that cannot be fetched, an unknown scheme, a URL without --sha256
cf install -y --sha256 00 gopher://x/y > "$T/out" 2>&1 && fail "install gopher://: accepted"
cf install -y tftp://192.0.2.1/x.bin > "$T/out" 2>&1 && fail "install URL without --sha256: accepted"
grep -q "a URL needs --sha256" "$T/out" || fail "install URL without --sha256: $(cat "$T/out")"

# refusals: nothing written
fresh flash
hold "$T/good.bin"
cf install -y > "$T/out" 2>&1 && fail "install from a flash boot: accepted"
grep -q "use con-flash update" "$T/out" || fail "install from a flash boot: $(cat "$T/out")"
fresh none
sed -i 's/ con-ng.boot=none//' "$T/cmdline"
hold "$T/good.bin"
cf install -y > "$T/out" 2>&1 && fail "install with no con-ng.boot=: accepted"
fresh usb
cf install -y > "$T/out" 2>&1 && fail "install with no held image: accepted"
grep -q "no booted image is held" "$T/out" || fail "install, nothing held: $(cat "$T/out")"
fresh net
hold "$T/noinit.bin"
cf install -y > "$T/out" 2>&1 && fail "install of a bad image: accepted"
erased "$T/dev/mtd3" || fail "install of a bad image: the partition was written"
[ -s "$T/calls" ] && grep -q flash_eraseall "$T/calls" && fail "install of a bad image: erased"
fresh net
hold "$T/good.bin"
echo no | cf install > "$T/out" 2>&1 && fail "install, 'no' typed: went on"
erased "$T/dev/mtd3" || fail "install, 'no' typed: written"
fresh net
hold "$T/good.bin"
printf 'yes\nno\n' | cf install > "$T/out" 2>&1 || fail "install, yes then no: exit $?: $(cat "$T/out")"
[ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good.bin")")" = "$(sum "$T/good.bin")" ] || fail "install, yes then no: the image not written"
grep -q "flash_eraseall -q -j" "$T/calls" && fail "install, 'no' to the settings: they were erased"
erased "$T/dev/mtd2" || fail "install, 'no' to the settings: written"
# a partition that does not keep what is written
fresh net
hold "$T/good.bin"
rm "$T/dev/mtd3"; ln -s /dev/null "$T/dev/mtd3"
cf install -y > "$T/out" 2>&1 && fail "install to a partition that keeps nothing: succeeded"
grep -q "does not read back as checked" "$T/out" ||
    fail "install, nothing kept: $(cat "$T/out")"
# the way back it names: the boot loader's, as in installer/opengear/README.md, for any owner
for w in "Hold the Erase button" "Ctrl-C" 'boot >' "setenv ipaddr " "setenv netmask " "setenv serverip " \
    "tftpboot 0x400000 image.bin" "gofsk 0x400000" "con-ng.settings=ram" "con-flash install"; do
    grep -qF -- "$w" "$T/out" || fail "install, nothing kept: the way back does not say '$w': $(cat "$T/out")"
done
grep -qiE "\blab\b|VLAN|image-flash" "$T/out" && fail "install, nothing kept: words of the developers' own site: $(cat "$T/out")"
grep -q "audit .* flash: FAILED writing con-ng-image (install)" "$T/calls" || fail "install, nothing kept: no FAILED activity line: $(calls)"
# the file changes after it was checked (between the check and the write): the read-back fails
fresh net
cp "$T/good.bin" "$T/src.bin"
echo "$T/src.bin" > "$T/change-src"
cf install -y "$T/src.bin" > "$T/out" 2>&1 && fail "install, the file changed after the check: succeeded"
grep -q "does not read back as checked" "$T/out" || fail "install, the file changed after the check: $(cat "$T/out")"
# too little memory: refused before anything is erased
fresh net
hold "$T/good.bin"
sed -i 's/^MemAvailable: .*/MemAvailable:      8000 kB/' "$T/meminfo"
cf install -y > "$T/out" 2>&1 && fail "install, 8000 kB available: went on"
grep -q "only 8000 kB of memory available, 8192 kB needed" "$T/out" || fail "install, little memory: $(cat "$T/out")"
grep -q flash_eraseall "$T/calls" 2> /dev/null && fail "install, little memory: erased"
erased "$T/dev/mtd3" || fail "install, little memory: written"
# a kernel whose u-boot partition is writable: nothing written
fresh net
hold "$T/good.bin"
echo 0xc00 > "$T/sysmtd/mtd0/flags"
cf install -y > "$T/out" 2>&1 && fail "install, u-boot writable: went on"
grep -q "nothing written: the kernel's u-boot partition" "$T/out" || fail "install, u-boot writable: $(cat "$T/out")"
erased "$T/dev/mtd3" || fail "install, u-boot writable: written"
# erasing fails
fresh net
hold "$T/good.bin"
touch "$T/erase-fails"
cf install -y > "$T/out" 2>&1 && fail "install, the erase failing: succeeded"
grep -q "erasing con-ng-image failed" "$T/out" || fail "install, the erase failing: $(cat "$T/out")"

# ---- the services a write does not need: stopped before the confirmation, started again ----
memat() { printf 'MemTotal:          45000 kB\nMemAvailable:      %s kB\n' "$2" > "$1"; }
busy() { # a unit with everything running and 8840 kB available; stopping the console service gives AFTER
    fresh net
    hold "$T/good.bin"
    printf 'con-consoled\nlighttpd\ncrond\nntpd\n' > "$T/running"
    memat "$T/meminfo" 8840
    memat "$T/mem-after" "$1"
}
started() { # CASE: all four started again, lighttpd before the console service
    for w in "s60 start" "s70 start" "s50crond start" "netapply ntp"; do
        grep -qx "$w" "$T/calls" || fail "$1: '$w' not run: $(calls)"
    done
    a=$(grep -n "^s60 start" "$T/calls" | cut -d: -f1); b=$(grep -n "^s70 start" "$T/calls" | cut -d: -f1)
    [ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ] || fail "$1: lighttpd not started before the console service"
}
busy 12840
cf install -y > "$T/out" 2>&1 || fail "install, services stopped: exit $?: $(cat "$T/out")"
for w in "s70 stop" "s60 stop" "s50crond stop" "killall ntpd"; do
    grep -qx "$w" "$T/calls" || fail "install, services: '$w' not run: $(calls)"
done
[ "$(cat "$T/drop_caches" 2> /dev/null)" = 3 ] || fail "install, services: the caches not dropped"
grep -q "memory: 8840 kB available; 12840 kB after stopping console lighttpd crond ntpd and dropping the caches" "$T/out" ||
    fail "install, services: the memory not said: $(cat "$T/out")"
a=$(grep -n "^s70 stop" "$T/calls" | cut -d: -f1); b=$(grep -n "^flash_eraseall" "$T/calls" | head -n 1 | cut -d: -f1)
[ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ] || fail "install, services: not stopped before the erase"
[ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good.bin")")" = "$(sum "$T/good.bin")" ] || fail "install, services: not written"
started "install, services, done"
busy 7840
cf install -y > "$T/out" 2>&1 && fail "install, 7840 kB after the stops: went on"
grep -q "only 7840 kB of memory available (after stopping console lighttpd crond ntpd)" "$T/out" || fail "install, too little after the stops: $(cat "$T/out")"
grep -q flash_eraseall "$T/calls" && fail "install, too little after the stops: erased"
started "install, too little after the stops"
busy 12840
echo no | cf install > "$T/out" 2>&1 && fail "install, services, 'no': went on"
erased "$T/dev/mtd3" || fail "install, services, 'no': written"
started "install, services, 'no'"
busy 12840
rm "$T/dev/mtd3"; ln -s /dev/null "$T/dev/mtd3"
cf install -y > "$T/out" 2>&1 && fail "install, services, the write failing: succeeded"
started "install, services, the write failing"
busy 11840 # what the unit had after the stops, the booted image still held
cf install -y > "$T/out" 2>&1 || fail "install from the held image, 11840 kB: exit $?: $(cat "$T/out")"

# lighttpd has ended and its loop waits to start it again: the loop is stopped too, and started.
busy 12840
printf 'con-consoled\ncrond\nntpd\n' > "$T/running"
mkdir -p "$T/run"; echo 4242 > "$T/run/lighttpd-loop.pid"
cf install -y > "$T/out" 2>&1 || fail "install, lighttpd's loop alone: exit $?: $(cat "$T/out")"
grep -qx "s60 stop" "$T/calls" || fail "install, lighttpd's loop alone: not stopped: $(calls)"
started "install, lighttpd's loop alone"
rm "$T/run/lighttpd-loop.pid"

# ---- writes the kernel gives up ----
KLINE="og-im42xx-flash: buffer write error (status timeout)"
flaky() { echo "$1" > "$T/dd-fails"; } # the next N block writes to the image partition fail part way
busy 12840
echo "[  300.000000] og-im42xx-flash: buffer write error (an old line)" > "$T/dmesg"
flaky 1
cf install -y > "$T/out" 2>&1 || fail "install, one write given up: exit $?: $(cat "$T/out")"
[ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good.bin")")" = "$(sum "$T/good.bin")" ] || fail "install, one write given up: not written whole"
grep -qF "$KLINE" "$T/out" || fail "install, one write given up: the kernel's line not shown: $(cat "$T/out")"
grep -q "an old line" "$T/out" && fail "install, one write given up: an earlier kernel line shown"
grep -q "read back the same in .*, 1 writes needed another try" "$T/out" || fail "install, one write given up: the retry not said: $(cat "$T/out")"
grep -q "audit .* written to the flash (install, .*1 writes needed another try" "$T/calls" || fail "install, one write given up: the retry not recorded"
[ "$(grep -c "flash_eraseall -q $T/dev/mtd3" "$T/calls")" = 1 ] || fail "install, one write given up: erased again"
busy 12840
flaky 99
cf install -y > "$T/out" 2>&1 && fail "install, every write given up: succeeded"
[ "$(cat "$T/dd-fails")" = 96 ] || fail "install, every write given up: tried $((99 - $(cat "$T/dd-fails"))) times, not 3"
grep -q "not a chance failure" "$T/out" && grep -qF "$KLINE" "$T/out" && grep -q "Do not restart" "$T/out" ||
    fail "install, every write given up: $(cat "$T/out")"
grep -q "audit .* FAILED writing con-ng-image" "$T/calls" || fail "install, every write given up: not recorded"
started "install, every write given up"

busy 12840 # errors while JFFS2 writes the settings
hook jffs2-errors
cf install -y > "$T/out" 2>&1
grep -q "they may be incomplete" "$T/out" && grep -qF "$KLINE" "$T/out" && ! grep -q "with this system's settings" "$T/out" ||
    fail "install, errors while the settings are written: $(cat "$T/out")"

# ---- test-write ----
LAST=$((105 * 131072)) # the partition's last block
fresh net
cf test-write -y > "$T/out" 2>&1 || fail "test-write: exit $?: $(cat "$T/out")"
grep -q "block 105: 131072 bytes written in .* read back the same" "$T/out" || fail "test-write: $(cat "$T/out")"
[ "$(region "$T/dev/mtd3" $LAST 131072)" != "$(ff 131072 | sha256sum | cut -d' ' -f1)" ] || fail "test-write: nothing in block 105"
[ "$(region "$T/dev/mtd3" 0 $LAST)" = "$(ff $LAST | sha256sum | cut -d' ' -f1)" ] || fail "test-write: another block written"
erased "$T/dev/mtd5" || fail "test-write: the boot record's block written"
grep -q flash_eraseall "$T/calls" && fail "test-write: erased"
erased "$T/dev/mtd2" || fail "test-write: the settings partition written"
[ -z "$(ls -A "$T/tmp")" ] || fail "test-write: left in /tmp: $(ls -A "$T/tmp")"
cf test-write -y > "$T/out" 2>&1 && grep -q "block 104: " "$T/out" || fail "test-write again: not the block before: $(cat "$T/out")"
fresh net
echo no | cf test-write > "$T/out" 2>&1 && fail "test-write, 'no': went on"
erased "$T/dev/mtd3" || fail "test-write, 'no': written"
flaky 99
cf test-write -y > "$T/out" 2>&1 && fail "test-write, the write given up: succeeded"
[ "$(cat "$T/dd-fails")" = 98 ] || fail "test-write, the write given up: tried again"
grep -qF "$KLINE" "$T/out" && grep -q "do not install" "$T/out" || fail "test-write, the write given up: $(cat "$T/out")"
fresh net # stock's image, whose end con-flash cannot tell: refused
dd if="$T/stock.bin" of="$T/dev/mtd3" bs=131072 skip=18 count=106 conv=notrunc 2> /dev/null
before=$(sum "$T/dev/mtd3")
cf test-write -y > "$T/out" 2>&1 && fail "test-write over stock's image: went on"
[ "$(sum "$T/dev/mtd3")" = "$before" ] || fail "test-write over stock's image: written"
cf status 2>&1 | grep -q "not con-ng: an image.bin header" || fail "status, stock's image: $(cf status 2>&1)"
dd if=/dev/zero of="$T/dev/mtd3" bs=1 seek=$((0xb57000)) count=64 conv=notrunc 2> /dev/null # a damaged kernel
before=$(sum "$T/dev/mtd3")
cf test-write -y > "$T/out" 2>&1 && fail "test-write over stock's image, its kernel zeros: went on"
[ "$(sum "$T/dev/mtd3")" = "$before" ] || fail "test-write over stock's image, its kernel zeros: written"
# con-ng's image, its write stopped: after some bytes, in the stub, in the zImage
for c in 64 $((hsize - 100)) $((hsize + 20)) $((hsize + 3000)); do
    fresh net
    head -c "$c" "$T/good.bin" | dd of="$T/dev/mtd3" conv=notrunc 2> /dev/null
    cf status 2>&1 | grep -q "image:    incomplete" || fail "status, $c bytes of an image: $(cf status 2>&1)"
    cf test-write -y > "$T/out" 2>&1 || fail "test-write after $c bytes of an image: $(cat "$T/out")"
    grep -q "did not finish" "$T/out" && grep -q "block 105: 131072 bytes written" "$T/out" || fail "test-write after $c bytes: $(cat "$T/out")"
    [ "$(region "$T/dev/mtd3" 0 65536)" = "$({ head -c "$c" "$T/good.bin"; ff 65536; } | head -c 65536 | sha256sum | cut -d' ' -f1)" ] ||
        fail "test-write after $c bytes of an image: its block changed"
done
busy 12840 # it stops the services as a write does
memat "$T/meminfo" 8084
cf test-write -y > "$T/out" 2>&1 || fail "test-write, 8084 kB before the stops: $(cat "$T/out")"
started "test-write"
fresh flash # a con-ng image stays as it is
dd if="$T/good.bin" of="$T/dev/mtd3" conv=notrunc 2> /dev/null
cf test-write -y > "$T/out" 2>&1 || fail "test-write past con-ng's image: $(cat "$T/out")"
[ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good.bin")")" = "$(sum "$T/good.bin")" ] || fail "test-write: con-ng's image changed"
fresh net # too slow is said
printf '10.00 1.00\n' > "$T/uptime"
UP="$T/uptime"
hook slow-dd
cf test-write -y > "$T/out" 2>&1 || fail "test-write, slow: exit $?: $(cat "$T/out")"
grep -q "written in 41.00 s" "$T/out" && grep -q "far slower than the chip's data sheet" "$T/out" || fail "test-write, slow: $(cat "$T/out")"
UP=/proc/uptime

# A console service the administrator has stopped is neither stopped nor started again.
busy 12840
printf 'lighttpd\n' > "$T/running"
cf install -y > "$T/out" 2>&1 || fail "install, the console service stopped before: exit $?: $(cat "$T/out")"
grep -q "^s70" "$T/calls" && fail "install started a console service that was stopped before: $(calls)"

# ---- one con-flash at a time ----
for c in "install -y" "update -y $T/good2.bin" "restore-stock -y $T/stock.bin" "format-settings -y" "test-write -y"; do
    fresh net
    hold "$T/good.bin"
    printf 'lighttpd\n' > "$T/running"
    ( echo "pid 1, con-flash install" >&9; flock -n 9; cf $c > "$T/out" 2>&1 && echo ran > "$T/rc"; true ) 9> "$T/run/con-flash.lock"
    [ "$(cat "$T/rc")" = none ] || fail "a second con-flash $c: went on"
    grep -q "another con-flash is running (pid 1, con-flash install)" "$T/out" || fail "a second con-flash $c: $(cat "$T/out")"
    grep -q "flash_eraseall\|^s60" "$T/calls" 2> /dev/null && fail "a second con-flash $c: did something: $(calls)"
    erased "$T/dev/mtd3" || fail "a second con-flash $c: written"
done
# The lock is root's alone (whoever can open it can hold it), also one found with another mode.
for m in none 644; do
    fresh net; hold "$T/good.bin"
    rm -f "$T/run/con-flash.lock"
    [ $m = none ] || { : > "$T/run/con-flash.lock"; chmod $m "$T/run/con-flash.lock"; }
    ( umask 022; cf install -y > "$T/out" 2>&1 ) || fail "install, the lock's mode $m before: $(cat "$T/out")"
    [ "$(stat -c %a "$T/run/con-flash.lock")" = 600 ] || fail "con-flash's lock ($m before): $(ls -l "$T/run/con-flash.lock")"
done
# The Erase button's reset holds the lock and hands it to con-reset, whose con-flash
# (format-settings) takes it over; a descriptor that is not the lock's is no key to it.
handed() { CON_NG_FLASH_LOCK_FD=$1 cf format-settings -y > "$T/out" 2>&1; }
fresh net; hold "$T/good.bin"
( flock -n 8; handed 8 && echo ran > "$T/rc"; flock -n "$T/run/con-flash.lock" true && echo free > "$T/rc" ) 8>> "$T/run/con-flash.lock"
[ "$(cat "$T/rc")" = ran ] || fail "con-flash with the lock handed on: $(cat "$T/rc") $(cat "$T/out")"
fresh net; hold "$T/good.bin"; : > "$T/other"
( exec 9>> "$T/run/con-flash.lock"; flock -n 9; exec 8>> "$T/other"; flock -n 8; handed 8 9>&- && echo ran > "$T/rc" ; true )
[ "$(cat "$T/rc")" = none ] || fail "con-flash with another file's descriptor: went on"
grep -q "another con-flash is running" "$T/out" || fail "con-flash with another file's descriptor: $(cat "$T/out")"
for bad in 77 x "8; true" ""; do
    fresh net; hold "$T/good.bin"
    ( flock -n 9; handed "$bad" 9>&- && echo ran > "$T/rc"; true ) 9>> "$T/run/con-flash.lock"
    [ "$(cat "$T/rc")" = none ] || fail "con-flash with the descriptor '$bad': went on"
done
# The whole way: con-reset from the button, its lock held as con-consoled panel holds it, with
# settings in RAM because the flash's did not mount: their partition is made new.
printf '#!/bin/sh\nexec %s "%s" "$@"\n' "$SH" "$CF" > "$T/bin/conflash"
printf '#!/bin/sh\nwhile [ $# -gt 1 ]; do shift; done\necho new > "$1"\n' > "$T/bin/keygen"
chmod +x "$T/bin/conflash" "$T/bin/keygen"
button() { # DESCRIPTOR
    ( CF_RUN=$O/usr/sbin/con-reset
    export CON_NG_RESET_FROM=panel CON_NG_FLASH_LOCK_FD="$1" CON_NG_CON_FLASH="$T/bin/conflash" CON_NG_CONSOLE="$T/console" \
        CON_NG_LOGS_DIR="$T/settings/logs" CON_NG_SSH_KEYDIR="$T/settings/ssh" CON_NG_ROOT_HASH="$T/settings/root.hash" \
        CON_NG_NET_GOOD="$T/settings/network.good.json" CON_NG_SEED_DIR="$T/settings/seedrng" CON_NG_KEYGEN="$T/bin/keygen"
    cf -y )
}
for from in ram copy; do
    fresh flash
    echo "$from" > "$T/run/settings-source"; : > "$T/console"
    printf 'old settings' | dd of="$T/dev/mtd2" conv=notrunc 2> /dev/null
    ( flock -n 8; button 8 ) 8>> "$T/run/con-flash.lock" > "$T/out" 2>&1
    grep -q "^flash_eraseall -q -j $T/dev/mtd2$" "$T/calls" || fail "con-reset from the button, settings-source $from: the partition was not made new: $(calls) $(cat "$T/out")"
    grep -qx all "$T/jffs2/content/.reset-ids" 2> /dev/null || fail "con-reset from the button, settings-source $from: the list of copies to erase is not on the flash"
    grep -q "COULD NOT BE MADE NEW" "$T/console" && fail "con-reset from the button, settings-source $from: $(cat "$T/console")"
done
( flock -n 9; cf status > "$T/out" 2>&1 || fail "status while another runs: $(cat "$T/out")" ) 9> "$T/run/con-flash.lock"
busy 12840
cf install -y > "$T/out" 2>&1 || fail "install with a lock file left behind: $(cat "$T/out")"
grep -q "has the lock" "$T/calls" && fail "a service started again holds the lock"
# the checked file gone before the erase
fresh net
cp "$T/good.bin" "$T/short.bin"
lib "put con-ng-image '$T/short.bin' 0 $(($(size_of "$T/good.bin") + 1)) x" > "$T/out" 2>&1 && fail "put: a source too short went on"
lib "put con-ng-image '$T/gone.bin' 0 4096 x" > "$T/out" 2>&1 && fail "put: a source that is gone went on"
grep -q flash_eraseall "$T/calls" 2> /dev/null && fail "put: erased with the source gone or too short"
# Whatever goes wrong above it: a partition is erased once in a run, and no more is written then.
: > "$T/calls"
lib "put con-ng-image '$T/good.bin' 0 4096 x; put con-ng-image '$T/good.bin' 0 4096 x; echo \"rc \$?\"" > "$T/out" 2>&1
[ "$(grep -c "^flash_eraseall" "$T/calls")" = 1 ] && grep -q "con-ng-image was erased by this run already: not again" "$T/out" && ! grep -q "^rc" "$T/out" || fail "put: a second time in one run: $(cat "$T/out" "$T/calls")"
# the services' OOM score is really theirs (the kernel's file, not a stand-in's)
rm -f "$T/score"
lib "oom_was=700; daemon $SH -c 'cat /proc/self/oom_score_adj > $T/score'"
i=0; while [ ! -s "$T/score" ] && [ $i -lt 5 ]; do sleep 1; i=$((i + 1)); done
[ "$(cat "$T/score" 2> /dev/null)" = 700 ] || fail "daemon: the OOM score is $(cat "$T/score" 2> /dev/null), not 700"

# ---- the session lost: once a write starts, output that fails changes nothing ----
whole() { # CASE: the install went on to its end, whatever became of its output
    [ "$(cat "$T/rc")" = 0 ] || fail "$1: exit $(cat "$T/rc")"
    [ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good.bin")")" = "$(sum "$T/good.bin")" ] || fail "$1: the image not written"
    [ "$(cat "$T/sys/con-ng/release")" = 1 ] || fail "$1: the held image not released"
    [ -f "$T/jffs2/content/.con-ng-settings" ] || fail "$1: the settings not prepared"
    grep -q "audit .* written to the flash" "$T/calls" || fail "$1: no 'written' activity line"
    grep -q "bytes written and read back the same" "$T/run/con-flash.log" 2> /dev/null || fail "$1: not in the log file"
    grep -q "^logger -t con-flash .*read back the same" "$T/calls" || fail "$1: not in syslog"
    started "$1"
}
waitfor() { i=0; while [ "$(cat "$T/$1")" = none ] && [ $i -lt 30 ]; do sleep 1; i=$((i + 1)); done; }
busy 12840 # no terminal: the reader of the pipe goes once the services are stopped
{ cf install -y 2>&1; echo $? > "$T/rc"; } | while read -r l; do case "$l" in memory:*) break ;; esac; done
waitfor rc
whole "install, the pipe closed"
busy 12840 # a terminal that is gone: every write fails
cf install -y > /dev/full 2>&1
echo $? > "$T/rc"
whole "install, output failing"
# the services get ordinary signals (HUP INT QUIT PIPE TERM TSTP not ignored) and OOM score
v=$(cat "$T/sigign")
[ $((0x${v#????????} & 0x85007)) = 0 ] || fail "services started with signals ignored: $v"
[ "$(cat "$T/oom")" = 0 ] || fail "services started exempt from the OOM killer: $(cat "$T/oom")"

# ---- signals: before the erase a clean end, from the erase on none ----
for sg in INT TERM HUP; do
    busy 12840
    hook "s70-stop:$sg"
    cf install -y > "$T/out" 2>&1 && fail "$sg while stopping: went on"
    grep -q flash_eraseall "$T/calls" && fail "$sg while stopping: erased"
    grep -qx "s70 start" "$T/calls" || fail "$sg while stopping: the console service stays stopped: $(calls)"
    grep -q "Interrupted: nothing was written" "$T/out" || fail "$sg while stopping: $(cat "$T/out")"
    busy 12840
    { waitfor cfpid; sleep 1; kill -$sg "$(cat "$T/cfpid")"; sleep 2; } | cf install > "$T/out" 2>&1 && fail "$sg at the prompt: went on"
    grep -q flash_eraseall "$T/calls" && fail "$sg at the prompt: erased"
    started "$sg at the prompt"
    busy 12840
    hook "erase:$sg"
    cf install -y > "$T/out" 2>&1
    echo $? > "$T/rc"
    whole "$sg during the erase"
done

fresh flash
printf 'con-consoled\nlighttpd\n' > "$T/running"
cf update -y "$T/good2.bin" > "$T/out" 2>&1 || fail "update, services: exit $?"
grep -q "^s70 stop" "$T/calls" && grep -q "^s60 stop" "$T/calls" || fail "update, services: not stopped: $(calls)"
grep -qx "s60 start\|s70 start" "$T/calls" && fail "update, services: started again before the restart: $(calls)"
grep -q "^reboot" "$T/calls" || fail "update, services: no restart"
fresh flash
printf 'con-consoled\nlighttpd\n' > "$T/running"
cf update -y -n "$T/good2.bin" > "$T/out" 2>&1 || fail "update -n, services: exit $?"
grep -qx "s60 start" "$T/calls" && grep -qx "s70 start" "$T/calls" || fail "update -n, services: not started again: $(calls)"
grep -q "s50crond start\|netapply" "$T/calls" && fail "update -n: started what was not running: $(calls)"

# ---- update ----
fresh flash
cf update -y "$T/good2.bin" > "$T/out" 2>&1 || fail "update: exit $?: $(cat "$T/out")"
[ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good2.bin")")" = "$(sum "$T/good2.bin")" ] || fail "update: not written"
grep -q "^reboot" "$T/calls" || fail "update: no restart"
grep -q "flash_eraseall -q -j" "$T/calls" && fail "update: the settings were erased"
grep -q "audit .* flash: updated to con-ng fedcba9876543210" "$T/calls" || fail "update: no activity line"
fresh flash
cf update -y -n "$T/good2.bin" > "$T/out" 2>&1 || fail "update -n: exit $?"
grep -q "^reboot" "$T/calls" && fail "update -n: restarted"
fresh net
cf update -y "$T/good2.bin" > "$T/out" 2>&1 && fail "update from a RAM boot: accepted"
fresh flash
cf update -y > "$T/out" 2>&1 && fail "update with nothing: accepted"
fresh flash
cf update -y --sha256 abcd "$T/good2.bin" > "$T/out" 2>&1 && fail "update, a wrong sha256: accepted"
erased "$T/dev/mtd3" || fail "update, a wrong sha256: written"
cf update -y http://192.0.2.1/x.bin > "$T/out" 2>&1 && fail "update URL without --sha256: accepted"
grep -q "a URL needs --sha256" "$T/out" || fail "update URL without --sha256: $(cat "$T/out")"

# ---- the internal USB drive: update through it, a trial, the second image ----
rec() { env CON_NG_SYS_MTD="$T/sysmtd" CON_NG_DEV="$T/dev" "$T/bin/consecond" "$@"; }
gsum=$(sum "$T/good.bin") g2sum=$(sum "$T/good2.bin")
drive() { # drive BOOT: a unit running from its flash (good.bin), with a drive in use
    fresh "$1"
    dd if="$T/good.bin" of="$T/dev/mtd3" conv=notrunc 2> /dev/null
    mkdir -p "$T/drive/images"
    rm -f "$T/run/no-way-back"
}
is_image() { # is_image NAME SUM: the drive's image, whole, with its checksum file
    [ "$(sum "$T/drive/images/$1.bin" 2> /dev/null)" = "$2" ] && [ "$(cat "$T/drive/images/$1.sha256" 2> /dev/null)" = "$2" ]
}
# an image that would reach the master key's place
fresh flash
head -c 13893633 /dev/zero > "$T/long.bin"
cf update -y "$T/long.bin" > "$T/out" 2>&1 && fail "an image into the master key's place: accepted"
grep -q "more than the image partition's 0xd40000" "$T/out" || fail "an image into the master key's place: $(cat "$T/out")"
rm -f "$T/long.bin"
# second: the flash's image copied
drive flash
cf second > "$T/out" 2>&1 || fail "second: exit $?: $(cat "$T/out")"
is_image second "$gsum" || fail "second: not the flash's image: $(ls "$T/drive/images")"
[ "$(ls "$T/drive/images" | wc -l)" = 2 ] || fail "second: left behind: $(ls "$T/drive/images")"
# ... a FILE; the one before is kept as previous; the same again changes nothing
cf second "$T/good2.bin" > "$T/out" 2>&1 || fail "second FILE: exit $?: $(cat "$T/out")"
is_image second "$g2sum" && is_image previous "$gsum" || fail "second FILE: $(ls "$T/drive/images")"
cf second "$T/good2.bin" > "$T/out" 2>&1
is_image second "$g2sum" && is_image previous "$gsum" || fail "second FILE again: the previous one lost"
# ... unless the one there is damaged: then it is replaced, and the previous one stays
printf X | dd of="$T/drive/images/second.bin" bs=1 seek=300 conv=notrunc 2> /dev/null
cf second "$T/good2.bin" > "$T/out" 2>&1 || fail "second over a damaged one: exit $?: $(cat "$T/out")"
is_image second "$g2sum" && is_image previous "$gsum" || fail "second over a damaged one: not repaired"
mutate "$T/good.bin" "$T/b.bin" 0 00
cf second "$T/b.bin" > "$T/out" 2>&1 && fail "second, a bad image: accepted"
is_image second "$g2sum" || fail "second, a bad image: the second image changed"
# update: the drive first, then the flash from there; the second image stays until the new one is healthy
drive flash
cf second > /dev/null 2>&1
: > "$T/calls"
cf update -y "$T/good2.bin" > "$T/out" 2>&1 || fail "update with a drive: exit $?: $(cat "$T/out")"
[ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good2.bin")")" = "$g2sum" ] || fail "update with a drive: the flash"
is_image next "$g2sum" && is_image second "$gsum" || fail "update with a drive: $(ls "$T/drive/images")"
grep -q "to the internal USB drive first" "$T/out" || fail "update with a drive: $(cat "$T/out")"
rm "$T/run/flash-not-run" # (as after the restart)
cf confirm-image > /dev/null 2>&1
is_image second "$g2sum" && is_image previous "$gsum" && [ ! -e "$T/drive/images/next.bin" ] || fail "confirm-image: $(ls "$T/drive/images")"
printf X | dd of="$T/drive/images/second.bin" bs=1 seek=300 conv=notrunc 2> /dev/null
: > "$T/calls"
cf confirm-image > /dev/null 2>&1
grep -q "ALERT second image: the one on the internal USB drive is damaged" "$T/calls" || fail "confirm-image: a damaged second image not said: $(calls)"
# an image staged but never written to the flash does not become the second one
drive flash
cf second > /dev/null 2>&1
cp "$T/good2.bin" "$T/drive/images/next.bin"; echo "$g2sum" > "$T/drive/images/next.sha256"
cf confirm-image > /dev/null 2>&1
is_image second "$gsum" || fail "confirm-image: an image not in the flash became the second"
# a drive that does not keep the image: nothing is written, but with an administrator's word
drive flash
rm -rf "$T/drive/images"; mkdir "$T/drive/images"; ln -s /dev/null "$T/drive/images/keep"
chmod 500 "$T/drive/images"
if [ "$(id -u)" != 0 ]; then
    before=$(sum "$T/dev/mtd3")
    cf update -y "$T/good2.bin" > "$T/out" 2>&1 && fail "update, the present image not kept: went on"
    grep -q "could not be kept on the internal USB drive.*nothing was written.*con-flash no-way-back" "$T/out" || fail "update, the present image not kept: $(cat "$T/out")"
    [ "$(sum "$T/dev/mtd3")" = "$before" ] && ! grep -q "s70 stop\|flash_eraseall" "$T/calls" || fail "update, the present image not kept: written"
    grant
    cf update -y "$T/good2.bin" > "$T/out" 2>&1 || fail "update, the drive failing: exit $?"
    grep -q "without a copy of the image on the drive" "$T/out" && grep -q "^WARNING: .*could not be kept" "$T/out" || fail "update, the drive failing: $(cat "$T/out")"
    grep -q "audit .* flash: written with no way back" "$T/calls" || fail "update, the drive failing: not recorded"
    [ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good2.bin")")" = "$g2sum" ] || fail "update, the drive failing: the flash"
fi
chmod 700 "$T/drive/images"
# --trial: the flash not written, the next start asked for, then --staged from the drive
drive flash
before=$(region "$T/dev/mtd3" 0 $((106 * 131072)))
cf update -y --trial "$T/good2.bin" > "$T/out" 2>&1 || fail "update --trial: exit $?: $(cat "$T/out")"
[ "$(region "$T/dev/mtd3" 0 $((106 * 131072)))" = "$before" ] || fail "update --trial: the flash's image changed"
[ "$(rec decide)" = "trial next" ] || fail "update --trial: the next start is $(rec decide)"
grep -q "^reboot" "$T/calls" || fail "update --trial: no restart"
: > "$T/calls"
echo "con-ng.second=trial con-ng.boot=net" > "$T/cmdline" # as on the second image
echo trial > "$T/run/image-running"
cf status 2>&1 | grep -q "ON TRIAL" || fail "status on trial: $(cf status 2>&1)"
cf install -y "$T/good2.bin" > "$T/out" 2>&1 && fail "install from the second image: went on"
cf update -y --staged > "$T/out" 2>&1 || fail "update --staged: exit $?: $(cat "$T/out")"
[ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good2.bin")")" = "$g2sum" ] || fail "update --staged: the flash"
[ "$(rec decide)" = flash ] && rec show | grep -qx entries=0 || fail "update --staged: the boot record is not empty: $(rec show)"
printf X | dd of="$T/drive/images/next.bin" bs=1 seek=30 conv=notrunc 2> /dev/null
before=$(sum "$T/dev/mtd3")
cf update -y --staged > "$T/out" 2>&1 && fail "update --staged, damaged on the drive: went on"
[ "$(sum "$T/dev/mtd3")" = "$before" ] || fail "update --staged, damaged on the drive: written"
# no drive: a trial is refused, an update goes on and says so
fresh flash
cf update -y --trial "$T/good2.bin" > "$T/out" 2>&1 && fail "update --trial without a drive: went on"
cf update -y "$T/good2.bin" > "$T/out" 2>&1 || fail "update without a drive: exit $?"
grep -q "the internal USB drive is not in use: the flash is written without" "$T/out" || fail "update without a drive: $(cat "$T/out")"
# try-second, use-flash
drive flash
cf try-second -y > "$T/out" 2>&1 && fail "try-second without one: went on"
cf second > /dev/null 2>&1
echo no | cf try-second > "$T/out" 2>&1 && fail "try-second, 'no': went on"
[ "$(rec decide)" = flash ] || fail "try-second, 'no': $(rec decide)"
cf try-second -y -n > "$T/out" 2>&1 || fail "try-second: $(cat "$T/out")"
[ "$(rec decide)" = "trial second" ] || fail "try-second: $(rec decide)"
rec add F 1
for k in 1 2 3; do rec add S; done
[ "$(rec decide)" = second ] || fail "three starts: $(rec decide)"
cf use-flash > "$T/out" 2>&1 || fail "use-flash: $(cat "$T/out")"
[ "$(rec decide)" = flash ] || fail "use-flash: $(rec decide)"
cf status > "$T/out" 2>&1
grep -q "^second:   con-ng 0123456789abcdef, " "$T/out" && grep -q "next start: flash" "$T/out" || fail "status with a drive: $(cat "$T/out")"
[ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good.bin")")" = "$gsum" ] || fail "the boot record reached the image"
# clear: the record's block alone; what is changed on a copy goes with it (con-flash notes it again)
rec add U 7; before=$(sum "$T/dev/mtd3")
rec clear || fail "con-second clear: exit $?"
erased "$T/dev/mtd5" && [ "$(sum "$T/dev/mtd3")" = "$before" ] || fail "con-second clear: not the record's block alone"
rec clear && rec show | grep -qx "changed=no" || fail "con-second clear of an empty record: $(rec show)"
# an image's erase that fails: the old record stays (the old image may still be there)
rec add S; hook erase-fails-mtd3
cf update -y "$T/good2.bin" > "$T/out" 2>&1 && fail "update, the image erase failing: succeeded"
rec show | grep -qx starts=1 || fail "update, the image erase failing: the boot record: $(rec show)"
# the record's partition not where it should be: nothing written there; an update goes on and says it
for c in "mtd5/offset 16384000" "mtd5/size 262144" "mtd5/erasesize 65536"; do
    drive flash; echo "${c#* }" > "$T/sysmtd/${c% *}"
    rec add S 2> /dev/null && fail "the boot record written, $c"
    rec clear 2> /dev/null && fail "the boot record cleared, $c"
    cf update -y "$T/good2.bin" > "$T/out" 2>&1 && grep -q "the boot record was not emptied: con-second: the flash partition is not at its place" "$T/out" || fail "update, $c: $(cat "$T/out")"
    erased "$T/dev/mtd5" || fail "the boot record written, $c"
done
# the record refuses a flash without con-ng's image
fresh flash
rec add S 2> /dev/null && fail "the boot record written without an image"
erased "$T/dev/mtd3" && erased "$T/dev/mtd5" || fail "the boot record written without an image: the flash changed"
from_before_the_key

# ---- folders of other accounts in the settings: only through the helper (uplink-files) ----
mv "$T/bin/uplink-files" "$T/uplink-files.kept"
for h in no yes; do
    fresh net; mkdir -p "$T/settings/uplink" "$T/settings/recovery"; echo k > "$T/settings/uplink/k.pem"; chmod 000 "$T/settings/uplink" "$T/settings/recovery"
    rm -f "$T/bin/uplink-files"
    [ $h = no ] || { printf '#!/bin/sh\necho "uplink-files $*" >> "%s/calls"\necho k > "$3/k.pem"\n' "$T" > "$T/bin/uplink-files"; chmod +x "$T/bin/uplink-files"; }
    cf install -y "$T/good.bin" > "$T/out" 2>&1 || fail "install, a closed folder: $(cat "$T/out")"
    grep -q "not copied" "$T/out" && fail "install: went into another account's folder: $(cat "$T/out")"
    [ ! -e "$T/jffs2/content/recovery" ] && [ -f "$T/jffs2/content/console/users.json" ] || fail "install, a closed folder: $(ls -A "$T/jffs2/content")"
    if [ $h = yes ]; then [ -f "$T/jffs2/content/uplink/k.pem" ]; else [ ! -e "$T/jffs2/content/uplink" ]; fi || fail "install, uplink, helper $h: $(ls -A "$T/jffs2/content")"
    chmod 700 "$T/settings/uplink" "$T/settings/recovery"
done
mv "$T/uplink-files.kept" "$T/bin/uplink-files"

# ---- the web page's half: stage, check, state, an update of what is staged, the mark of a flash in doubt ----
st() { cf state "$@" 2> /dev/null; }
drive flash
: > "$T/run/boot-confirmed"
before=$(sum "$T/dev/mtd3")
cf stage --sha256 "$g2sum" "$T/good2.bin" > "$T/out" 2>&1 || fail "stage: exit $?: $(cat "$T/out")"
is_image next "$g2sum" || fail "stage: not on the drive: $(ls "$T/drive/images")"
[ "$(sum "$T/dev/mtd3")" = "$before" ] || fail "stage: the flash changed"
is_image second "$gsum" || fail "stage: the present image is not kept on the drive as the second: $(ls "$T/drive/images")"
grep -q "s70 stop\|s60 stop\|^reboot" "$T/calls" && fail "stage: a service stopped, or a restart: $(calls)"
v=$(st)
for w in booted=flash confirmed=yes flash=con-ng "flash_version=con-ng 0123456789abcdef" drive=yes "dir=$T/drive" \
    "second=con-ng 0123456789abcdef" "next=con-ng fedcba9876543210" "next_sha=$g2sum" "next_size=$(size_of "$T/good2.bin")"; do
    echo "$v" | grep -qxF "$w" || fail "state: no '$w' in: $v"
done
echo "$v" | grep -q "^previous=" && fail "state: a previous image that is not there: $v"
# again: the present image is there already, and is not copied a second time
i=$(stat -c %i "$T/drive/images/second.bin")
cf stage "$T/good2.bin" > "$T/out" 2>&1 || fail "stage again: exit $?"
[ "$(stat -c %i "$T/drive/images/second.bin")" = "$i" ] || fail "stage again: the present image copied again"
# only the image that was looked at is written or tried
cf update -y --staged --sha256 "$gsum" > "$T/out" 2>&1 && fail "update --staged --sha256 of another: went on"
grep -q "another image is staged" "$T/out" || fail "update --staged --sha256 of another: $(cat "$T/out")"
cf update -y --trial --staged --sha256 "$gsum" > "$T/out" 2>&1 && fail "update --trial --staged --sha256 of another: went on"
[ "$(rec decide)" = flash ] || fail "a refused trial is in the boot record"
[ "$(sum "$T/dev/mtd3")" = "$before" ] || fail "update --staged of another: written"
cf update -y --trial --staged --sha256 "$g2sum" > "$T/out" 2>&1 || fail "update --trial --staged: exit $?: $(cat "$T/out")"
[ "$(rec decide)" = "trial next" ] || fail "update --trial --staged: the next start is $(rec decide)"
grep -q "^reboot" "$T/calls" || fail "update --trial --staged: no restart"
# damaged on the drive since: no trial
drive flash; cf stage "$T/good2.bin" > /dev/null 2>&1
printf X | dd of="$T/drive/images/next.bin" bs=1 seek=30 conv=notrunc 2> /dev/null
cf update -y --trial --staged > "$T/out" 2>&1 && fail "update --trial --staged, damaged: went on"
[ "$(rec decide)" = flash ] || fail "update --trial --staged, damaged: in the boot record"
# a start that is not confirmed is nothing to go back to: the second image stays what it is
drive flash; rm "$T/run/boot-confirmed"
cp "$T/good2.bin" "$T/drive/images/second.bin"; echo "$g2sum" > "$T/drive/images/second.sha256"
cf stage "$T/padded.bin" > "$T/out" 2>&1 || fail "stage, not confirmed: exit $?: $(cat "$T/out")"
is_image second "$g2sum" || fail "stage, not confirmed: the second image replaced"
st | grep -qx confirmed=no || fail "state, not confirmed: $(st)"
# refused: bad images, another boot, no drive; nothing on the drive changed
drive flash; cf stage "$T/good2.bin" > /dev/null 2>&1
for f in noinit padbad stock; do
    cf stage "$T/$f.bin" > "$T/out" 2>&1 && fail "stage $f: accepted"
    is_image next "$g2sum" || fail "stage $f: what was staged is gone"
done
cf stage --sha256 "$gsum" "$T/good2.bin" > "$T/out" 2>&1 && fail "stage, a wrong sum: accepted"
cf check "$T/good2.bin" > "$T/out" 2>&1 || fail "check: $(cat "$T/out")"
cf check --sha256 "$gsum" "$T/good2.bin" > /dev/null 2>&1 && fail "check, a wrong sum: accepted"
cf check "$T/noinit.bin" > /dev/null 2>&1 && fail "check of a bad image: accepted"
fresh flash
cf stage "$T/good2.bin" > "$T/out" 2>&1 && fail "stage without a drive: accepted"
st "$T/good2.bin" | grep -qx "file=con-ng fedcba9876543210" || fail "state FILE: $(st "$T/good2.bin")"
st | grep -qx drive=no && st | grep -qx flash=none || fail "state, no drive, nothing in the flash: $(st)"
fresh net; mkdir -p "$T/drive/images"
cf stage "$T/good2.bin" > "$T/out" 2>&1 && fail "stage from a RAM boot: accepted"
# a write that fails after the erase: the flash is in doubt until one succeeds; no trial then,
# since only the flash's system can start the drive's
drive flash; cf stage "$T/good2.bin" > /dev/null 2>&1
echo 9 > "$T/dd-fails"
cf update -y --staged > "$T/out" 2>&1 && fail "update, the write failing: succeeded"
st | grep -qx flash=unsure || fail "state after a failed write: $(st)"
cf update -y --trial --staged > "$T/out" 2>&1 && fail "a trial with the flash in doubt: went on"
grep -q "cannot be started" "$T/out" || fail "a trial with the flash in doubt: $(cat "$T/out")"
memat "$T/meminfo" 8000
cf update -y --staged > "$T/out" 2>&1 && fail "update, little memory: went on"
st | grep -qx flash=unsure || fail "a later try that wrote nothing cleared the doubt: $(st)"
memat "$T/meminfo" 20480; echo 0 > "$T/dd-fails"
cf update -y --staged > "$T/out" 2>&1 || fail "update after a failed write: exit $?: $(cat "$T/out")"
st | grep -qx flash=con-ng || fail "state after a write that succeeded: $(st)"
# little memory before the first write: no doubt about the flash
drive flash; cf stage "$T/good2.bin" > /dev/null 2>&1; memat "$T/meminfo" 8000
cf update -y --staged > /dev/null 2>&1; st | grep -qx flash=con-ng || fail "a write that never began leaves a doubt: $(st)"
memat "$T/meminfo" 20480
# killed in the middle (the memory, say): in doubt
drive flash; cf stage "$T/good2.bin" > /dev/null 2>&1; hook erase:KILL
cf update -y --staged > /dev/null 2>&1; st | grep -qx flash=unsure || fail "killed during the erase: $(st)"

# ---- the way back: the flash is written only while there is one ----
nowrite() { # nowrite NAME WORDS ARGS...: refused before anything is stopped or written
    name=$1 words=$2; shift 2
    before=$(sum "$T/dev/mtd3"); : > "$T/calls"
    cf "$@" > "$T/out" 2>&1 && fail "$name: went on"
    grep -q "$words" "$T/out" || fail "$name: what is said: $(cat "$T/out")"
    [ "$(sum "$T/dev/mtd3")" = "$before" ] && ! grep -q "flash_eraseall\|s70 stop\|^reboot" "$T/calls" || fail "$name: something was done: $(calls)"
}
written() { [ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good2.bin")")" = "$g2sum" ]; }
drive flash; rm "$T/run/boot-confirmed"
nowrite "update, not confirmed" "this start is not confirmed yet.*nothing was written.*no-way-back" update -y "$T/good2.bin"
is_image second "$gsum" && fail "update, not confirmed: the unproven image became the second"
st | grep -q "^refuse=this start is not confirmed yet" || fail "state, not confirmed: $(st)"
fresh flash; rm "$T/run/no-way-back"; dd if="$T/good.bin" of="$T/dev/mtd3" conv=notrunc 2> /dev/null
nowrite "update, no drive" "the internal USB drive is not in use, so the present system cannot be kept" update -y "$T/good2.bin"
st | grep -q "^refuse=the internal USB drive" || fail "state, no drive: $(st)"
# the present image is kept, whatever the second one was; damaged there, it is written again
drive flash; st | grep -q "^refuse" && fail "state: refused without a reason: $(st)"
cp "$T/padded.bin" "$T/drive/images/second.bin"; sum "$T/padded.bin" > "$T/drive/images/second.sha256"
cf update -y "$T/good2.bin" > "$T/out" 2>&1 && written && is_image second "$gsum" && is_image previous "$(sum "$T/padded.bin")" || fail "update, another second image: $(cat "$T/out")"
drive flash; cf second > /dev/null 2>&1; printf X | dd of="$T/drive/images/second.bin" bs=1 seek=300 conv=notrunc 2> /dev/null
cf update -y "$T/good2.bin" > "$T/out" 2>&1 && written && is_image second "$gsum" || fail "update, the second image damaged: $(cat "$T/out")"
# after a failover the update is the repair; not while that start is not confirmed either
second_runs() { echo "con-ng.second=$1 con-ng.boot=net" > "$T/cmdline"; echo "$1" > "$T/run/image-running"; }
drive flash; cf second > /dev/null 2>&1; second_runs failover
cf update -y "$T/good2.bin" > "$T/out" 2>&1 && written && is_image second "$gsum" || fail "update after a failover: $(cat "$T/out")"
drive flash; cf second > /dev/null 2>&1; second_runs failover; rm "$T/run/boot-confirmed"
nowrite "update after a failover, not confirmed" "not confirmed yet" update -y "$T/good2.bin"
# on trial the flash's image is not copied, whatever its record says: the second image must be whole
drive flash; cp "$T/good2.bin" "$T/drive/images/next.bin"; echo "$g2sum" > "$T/drive/images/next.sha256"; second_runs trial
rec add C; nowrite "update on trial, no second image" "no whole second image" update -y --staged
drive flash; cp "$T/good2.bin" "$T/drive/images/next.bin"; echo "$g2sum" > "$T/drive/images/next.sha256"; second_runs trial; rec add S
nowrite "update on trial, the flash's system not good" "no whole second image" update -y --staged
cp "$T/padded.bin" "$T/drive/images/second.bin"; sum "$T/padded.bin" > "$T/drive/images/second.sha256"
cf update -y --staged > "$T/out" 2>&1 && written && is_image second "$(sum "$T/padded.bin")" || fail "update on trial, a whole second image: $(cat "$T/out")"
# a trial writes nothing to the flash: it needs no way back
drive flash; rm "$T/run/boot-confirmed"; cf update -y --trial "$T/good2.bin" > "$T/out" 2>&1 || fail "a trial, not confirmed: $(cat "$T/out")"

# What the flash holds is copied only while it is what this start showed to work: never after a write
# since the start (it never ran), never on trial. O runs (good.bin), A and B are new.
cp "$T/good2.bin" "$T/A.bin"; cp "$T/padded.bin" "$T/B.bin"; mutate "$T/good2.bin" "$T/C.bin" $(($(u32 "$T/good2.bin" 4) + 92)) 61
asum=$(sum "$T/A.bin") bsum=$(sum "$T/B.bin")
holds() { [ "$(region "$T/dev/mtd3" 0 "$(size_of "$1")")" = "$(sum "$1")" ]; }
keptO() { is_image second "$gsum" || fail "$1: the image that is known to work is no longer the second: $(cat "$T/out"; cat "$T/drive/images"/*.sha256)"; }
restarted() { # the unit starts again, from its flash, and that start is confirmed
    rm -rf "$T/run"/*; echo flash > "$T/run/image-running"; echo none > "$T/hooks"
    rec add S; rec add C; : > "$T/run/boot-confirmed"; cf confirm-image > "$T/out" 2>&1
}
drive flash; hook power-refuses-restart
cf update -y "$T/A.bin" > "$T/out" 2>&1; holds "$T/A.bin" || fail "refused restart: A is not written"; keptO "refused restart, A"
cf update -y "$T/A.bin" > "$T/out" 2>&1; keptO "refused restart, A again"
cf update -y "$T/B.bin" > "$T/out" 2>&1; holds "$T/B.bin" || fail "refused restart, then B: not written: $(cat "$T/out")"; keptO "refused restart, A again, then B"
restarted; is_image second "$bsum" && is_image previous "$gsum" || fail "B came up well: it is not the second image, O the one before: $(cat "$T/drive/images"/*.sha256)"
cf update -y -n "$T/A.bin" > "$T/out" 2>&1; is_image second "$bsum" || fail "after a restart: B is not kept"
restarted; is_image second "$asum" && is_image previous "$bsum" || fail "after a restart: A is not the second image"
drive flash; cf update -y -n "$T/A.bin" > "$T/out" 2>&1; cf update -y -n "$T/B.bin" > "$T/out" 2>&1
holds "$T/B.bin" || fail "update -n twice: $(cat "$T/out")"; keptO "update -n twice"
drive flash; cf stage "$T/A.bin" > "$T/out" 2>&1; hook power-refuses-restart; cf update -y --staged > "$T/out" 2>&1
cf stage "$T/B.bin" > "$T/out" 2>&1 || fail "stage after a refused restart: $(cat "$T/out")"; keptO "stage after a refused restart"
drive flash; cf update -y -n "$T/A.bin" > "$T/out" 2>&1; cf update -y --trial "$T/B.bin" > "$T/out" 2>&1; keptO "a trial after update -n"
rm -f "$T/run"/flash*; second_runs trial; rec add F 1; rec add H 1
cf update -y --staged > "$T/out" 2>&1 && holds "$T/B.bin" || fail "B from the trial: $(cat "$T/out")"; keptO "update -n, a trial, its image written"
# a trial from a good start keeps the present image first, so that it can be written afterwards
drive flash; cf update -y --trial "$T/A.bin" > "$T/out" 2>&1; keptO "a trial"
# without a whole second image: refused, though the start is confirmed; not kept by the first look either
drive flash; cf update -y -n "$T/A.bin" > "$T/out" 2>&1; printf X | dd of="$T/drive/images/second.bin" bs=1 seek=300 conv=notrunc 2> /dev/null
nowrite "a second write, the second image damaged" "the flash has been written since the start" update -y "$T/B.bin"
# nor by the start's own confirmation, if the flash was written before it came
drive flash; rm "$T/run/boot-confirmed"; cp "$T/good.bin" "$T/drive/images/second.bin"; echo "$gsum" > "$T/drive/images/second.sha256"
grant; cf update -y -n "$T/A.bin" > "$T/out" 2>&1; : > "$T/run/boot-confirmed"; cf confirm-image > "$T/out" 2>&1; keptO "written before the confirmation"
# an image that came up well becomes the second one by itself, also when the drive's "next" is another
# (staged since), or an image was put there by name; and it is proven, by its own checksum
prov() { cf proven 2>&1 | tr '\n' ' '; }
drive flash; [ "$(prov)" = "proven=no other=no " ] || fail "proven, an empty drive: $(prov)"
cf update -y -n "$T/A.bin" > "$T/out" 2>&1; cf stage "$T/B.bin" > "$T/out" 2>&1
[ "$(prov)" = "proven=unknown other=no " ] || fail "proven, the flash written since the start: $(prov)"
rm -f "$T/run"/flash-*; rm "$T/run/boot-confirmed"; [ "$(prov)" = "proven=no other=yes " ] || fail "proven, before the start is confirmed: $(prov)"
cf confirm-image > "$T/out" 2>&1; keptO "confirm-image before the confirmation"; [ "$(prov)" = "proven=no other=yes " ] || fail "proven without a confirmed start: $(prov)"
restarted; is_image second "$asum" && is_image previous "$gsum" && is_image next "$bsum" || fail "A came up well, B is staged: $(cat "$T/out" "$T/drive/images"/*.sha256)"
[ "$(prov)" = "proven=yes other=no " ] || fail "proven, after a good start: $(prov)"
drive flash; cf second "$T/A.bin" > "$T/out" 2>&1; [ "$(prov)" = "proven=no other=yes " ] || fail "proven after second FILE: $(prov)"
restarted; is_image second "$gsum" && is_image previous "$asum" || fail "a good O after second FILE: $(cat "$T/out" "$T/drive/images"/*.sha256)"
drive flash; cf second > "$T/out" 2>&1; mv "$T/drive/images/proven" "$T/x" 2> /dev/null; [ "$(prov)" = "proven=no other=no " ] || fail "the flash's image as second FILE counts as proven: $(prov)"
restarted; [ "$(prov)" = "proven=yes other=no " ] || fail "proven, the second image already: $(prov)"
printf X | dd of="$T/drive/images/second.bin" bs=1 seek=300 conv=notrunc 2> /dev/null; [ "$(prov)" = "proven=yes other=no " ] || fail "proven, a damaged second image: $(prov)"
second_runs trial; cp "$T/drive/images/proven" "$T/x"; dd if="$T/A.bin" of="$T/dev/mtd3" conv=notrunc 2> /dev/null; cf confirm-image > /dev/null 2>&1
cmp -s "$T/x" "$T/drive/images/proven" || fail "a trial's confirmation proves the flash's image"
drive flash; for i in 1 2 3 4 5 6 7 8 9; do echo $i | sha256sum | cut -d' ' -f1; done > "$T/drive/images/proven"; restarted
[ "$(wc -l < "$T/drive/images/proven")" = 8 ] && [ "$(prov)" = "proven=yes other=no " ] || fail "the list of proven images: $(cat "$T/drive/images/proven")"
fresh flash; [ "$(prov)" = "proven=unknown other=no " ] || fail "proven without a drive: $(prov)"
# "second" without FILE, by hand or from con-usb prepare: the same rule, and the reason
nosecond() { # nosecond NAME WORDS
    before=$(cat "$T/drive/images"/*.sha256 2> /dev/null)
    cf second > "$T/out" 2>&1 && fail "second, $1: went on"
    grep -q "$2" "$T/out" && [ "$before" = "$(cat "$T/drive/images"/*.sha256 2> /dev/null)" ] || fail "second, $1: $(cat "$T/out")"
}
drive flash; cf update -y -n "$T/A.bin" > "$T/out" 2>&1; nosecond "after a write" "written since the start"
drive flash; rm "$T/run/boot-confirmed"; nosecond "not confirmed" "not confirmed"
drive flash; cf second > /dev/null 2>&1; second_runs trial; nosecond "on trial" "restart into the flash.s system first (con-power restart)"
dd if="$T/A.bin" of="$T/dev/mtd3" conv=notrunc 2> /dev/null
second_runs failover; nosecond "after a failover" "write a good image to the flash first"; keptO "after a failover"
# with FILE too, whenever the flash's image is not known to work: the drive's are then the only good ones
nofile() { # nofile NAME WORDS
    before=$(cat "$T/drive/images"/*.sha256 "$T/drive/images"/*.bin 2> /dev/null | sha256sum)
    cf second "$T/C.bin" > "$T/out" 2>&1 && fail "second FILE, $1: went on"
    grep -q "$2" "$T/out" && grep -q "con-flash no-way-back" "$T/out" && [ "$before" = "$(cat "$T/drive/images"/*.sha256 "$T/drive/images"/*.bin 2> /dev/null | sha256sum)" ] || fail "second FILE, $1: $(cat "$T/out")"
}
nofile "after a failover" "write a good image to the flash first"
cp "$T/drive/images/second.bin" "$T/drive/images/previous.bin"; cp "$T/drive/images/second.sha256" "$T/drive/images/previous.sha256"
printf X | dd of="$T/drive/images/second.bin" bs=1 seek=300 conv=notrunc 2> /dev/null; nofile "after a failover, the previous one runs" "write a good image"
rm -rf "$T/run"/*; second_runs failover; nofile "after a failover, started again" "write a good image"
drive flash; cf update -y -n "$T/A.bin" > "$T/out" 2>&1; nofile "after a write" "written since the start"
drive flash; cf second > /dev/null 2>&1; rm "$T/run/boot-confirmed"; nofile "not confirmed" "not confirmed"
drive flash; cf second > /dev/null 2>&1; : > "$T/run/flash-unsure"; nofile "a write that failed" "written since the start"
drive flash; cf second > /dev/null 2>&1; second_runs trial; nofile "on trial" "con-power restart"
# ... but the same image again, a drive that holds no whole one, and an administrator's word
cf second "$T/good.bin" > "$T/out" 2>&1 && is_image second "$gsum" || fail "second FILE, on trial, the same again: $(cat "$T/out")"
printf X | dd of="$T/drive/images/second.bin" bs=1 seek=300 conv=notrunc 2> /dev/null
cf second "$T/A.bin" > "$T/out" 2>&1 && is_image second "$asum" || fail "second FILE, on trial, nothing whole on the drive: $(cat "$T/out")"
grant; hook drive-full; cf second "$T/B.bin" > "$T/out" 2>&1 && fail "second FILE, allowed, a full drive: went on"
[ -e "$T/run/no-way-back" ] && is_image second "$asum" || fail "second FILE, allowed: the word is used up by a copy that failed"; echo none > "$T/hooks"
cf second "$T/B.bin" > "$T/out" 2>&1 && is_image second "$bsum" || fail "second FILE, allowed: $(cat "$T/out")"
[ ! -e "$T/run/no-way-back" ] || fail "second FILE, allowed: the word was for one"
grep -q "audit .*second image.*allowed by con-flash no-way-back" "$T/calls" || fail "second FILE, allowed: not recorded: $(grep audit "$T/calls")"
# a drive on which a power cut left the second image's checksum alone (an older con-flash): it mends itself,
# and a damaged second image never takes the previous one's place
for bad in gone damaged; do
    broken() {
        drive flash; cf second "$T/A.bin" > /dev/null 2>&1; cf second "$T/B.bin" > /dev/null 2>&1
        is_image previous "$asum" || fail "the case itself: $(cat "$T/out")"
        if [ $bad = gone ]; then rm "$T/drive/images/second.bin"; else printf X | dd of="$T/drive/images/second.bin" bs=1 seek=300 conv=notrunc 2> /dev/null; fi
    }
    broken; cf second "$T/C.bin" > "$T/out" 2>&1 && is_image second "$(sum "$T/C.bin")" && is_image previous "$asum" || fail "second.bin $bad, second FILE: $(cat "$T/out")"
    broken; cf second > "$T/out" 2>&1 && is_image second "$gsum" && is_image previous "$asum" || fail "second.bin $bad, second: $(cat "$T/out")"
    broken; cf update -y "$T/C.bin" > "$T/out" 2>&1 && holds "$T/C.bin" && is_image second "$gsum" || fail "second.bin $bad, update: $(cat "$T/out")"
done
# the page is told before an image is sent
drive flash; cf update -y -n "$T/A.bin" > /dev/null 2>&1; st | grep -q "^refuse" && fail "state, written, the second one there: $(st)"
rm "$T/drive/images/second.sha256"; st | grep -q "^refuse=there is no whole second image.*con-power restart" || fail "state, written, no second image: $(st)"
drive flash; second_runs trial; st | grep -q "^refuse=there is no whole second image.*con-power restart" || fail "state, on trial, no second image: $(st)"
second_runs failover
# con-usb prepare asks this before it erases the drive
drive flash; cf drive-needed > "$T/out" 2>&1 && fail "drive-needed: a confirmed start of the flash's: $(cat "$T/out")"
[ ! -s "$T/out" ] || fail "drive-needed says something for nothing: $(cat "$T/out")"
cf second > /dev/null 2>&1; second_runs failover
v=$(cf drive-needed) && echo "$v" | grep -q "the system that runs now.*con-flash update" || fail "drive-needed, after a failover: $v"
second_runs trial; cf drive-needed > /dev/null || fail "drive-needed, on trial"
drive flash; cf update -y -n "$T/A.bin" > "$T/out" 2>&1; cf drive-needed > /dev/null || fail "drive-needed, the flash written since the start"
drive flash; rm "$T/run/boot-confirmed"; cf second "$T/good.bin" > /dev/null 2>&1; cf drive-needed > /dev/null || fail "drive-needed, not confirmed"
grant; cf drive-needed > /dev/null && fail "drive-needed, although an administrator allows it"
fresh flash; rm "$T/run/no-way-back" "$T/run/boot-confirmed"; cf drive-needed > /dev/null && fail "drive-needed, no drive in use"
# a power cut between any two steps of putting the second image in place: one whole image is there
for op in rm mv ln cp; do for k in 1 2 3 4 5 6 7; do
    drive flash; cf second > /dev/null 2>&1; echo $k > "$T/cut"; : > "$T/cutting"
    cat > "$T/bin/$op" << EOF
#!/bin/sh
case "\$*" in *"$T/drive/images/"*)
    n=\$(cat "$T/cut"); echo \$((n - 1)) > "$T/cut"
    [ "\$n" -gt 0 ] || exit 1
    [ "\$n" -gt 1 ] || { kill -KILL \$PPID; exit 1; } ;;
esac
exec $(command -v $op) "\$@"
EOF
    chmod +x "$T/bin/$op"
    cf second "$T/A.bin" > "$T/out" 2>&1
    rm -f "$T/bin/$op"; whole=""
    for i in second previous given; do [ -s "$T/drive/images/$i.sha256" ] && is_image $i "$(cat "$T/drive/images/$i.sha256")" && whole="$whole $i"; done
    case "$whole" in *second* | *previous*) ;; *) fail "cut at $op $k: no whole image S00second would start: $(ls "$T/drive/images")" ;; esac
done; done

# an administrator's word: the unit's name typed, never -y; for an hour; taken back
drive flash; rm "$T/run/boot-confirmed"; name=$(hostname 2> /dev/null); name=${name:-con-ng}
cf no-way-back -y < /dev/null > "$T/out" 2>&1; [ $? = 2 ] || fail "no-way-back -y: $(cat "$T/out")"
for w in yes "$name-x" ""; do echo "$w" | cf no-way-back > "$T/out" 2>&1 && fail "no-way-back, '$w' typed: allowed"; done
cf no-way-back < /dev/null > "$T/out" 2>&1 && fail "no-way-back with nobody there: allowed"
[ ! -e "$T/run/no-way-back" ] || fail "no-way-back: allowed without the name"
echo "$name" | cf no-way-back > "$T/out" 2>&1 || fail "no-way-back: $(cat "$T/out")"
grep -q "Now: this start is not confirmed yet" "$T/out" && grep -q "audit .* flash: writing with no way back is allowed" "$T/calls" || fail "no-way-back: $(cat "$T/out")"
[ "$(stat -c %a "$T/run/no-way-back")" = 600 ] || fail "no-way-back: its mode"
st | grep -q "^refuse" && fail "state, allowed: $(st)"
cf update -y "$T/noinit.bin" > "$T/out" 2>&1 && fail "update, allowed, a bad image: went on"
[ -e "$T/run/no-way-back" ] || fail "no-way-back: over after an update that wrote nothing"
cf update -y "$T/good2.bin" > "$T/out" 2>&1 && written || fail "update, allowed: $(cat "$T/out")"
[ ! -e "$T/run/no-way-back" ] || fail "no-way-back: not over after the update it was for"
for g in 0 $(($(cut -d. -f1 /proc/uptime) - 1)) $(($(cut -d. -f1 /proc/uptime) + 4000)) x "" "1 2"; do
    drive flash; rm "$T/run/boot-confirmed"; echo "$g" > "$T/run/no-way-back"
    nowrite "update, allowed until '$g'" "not confirmed yet" update -y "$T/good2.bin"
done
for w in off --off; do
    drive flash; rm "$T/run/boot-confirmed"; grant; cf no-way-back $w > /dev/null 2>&1; nowrite "update, no longer allowed ($w)" "not confirmed yet" update -y "$T/good2.bin"
done

# ---- the restart after it: con-power's, with its refusals ----
drive flash; hook power-refuses-check
nowrite "update, the unit cannot restart" "could not restart afterwards: not now: the settings are being copied" update -y "$T/good2.bin"
nowrite "a trial, the unit cannot restart" "could not restart afterwards" update -y --trial "$T/good2.bin"
[ "$(rec decide)" = flash ] || fail "a trial, the unit cannot restart: asked for all the same"
cf update -y -n "$T/good2.bin" > "$T/out" 2>&1 && written || fail "update -n needs no restart: $(cat "$T/out")"
drive flash; printf 'con-consoled\nlighttpd\n' > "$T/running"; hook power-refuses-restart
cf update -y "$T/good2.bin" > "$T/out" 2>&1 && fail "update, the restart refused: succeeded"
written && grep -q "is written to the flash, but the unit did not restart: not now: the settings are being copied" "$T/out" || fail "update, the restart refused: $(cat "$T/out")"
[ "$(grep -c "^power restart -y (update)" "$T/calls")" = 13 ] && grep -qx "s70 start" "$T/calls" || fail "update, the restart refused: $(calls)"
[ "$(grep "^power restart\|^s70 start" "$T/calls" | grep -n s70 | cut -d: -f1)" -le 5 ] || fail "update, the restart refused: nobody has the ports until the last try: $(calls)"
grep -q "Do not send it again" "$T/out" || fail "update, the restart refused: what to do next is not said"
grep -q "audit .* is written, but the unit did not restart" "$T/calls" || fail "update, the restart refused: not recorded"
drive flash; hook power-refuses-restart
cf update -y --trial "$T/good2.bin" > "$T/out" 2>&1 && fail "a trial, the restart refused: succeeded"
[ "$(rec decide)" = flash ] || fail "a trial, the restart refused: still asked for: $(rec decide)"
# (a failover that goes on is not undone by it)
drive flash; rec add F; rec add H; cf second > /dev/null 2>&1; second_runs failover; hook power-refuses-restart
cf try-second -y > "$T/out" 2>&1 && fail "try-second, the restart refused: succeeded"
[ "$(rec decide)" = second ] || fail "try-second, the restart refused: the next start is $(rec decide)"
# a flash in doubt: mended first, whatever con-power says; nothing else restarts
drive flash; : > "$T/run/flash-unsure"; hook power-refuses-check; rm "$T/run/boot-confirmed"
cf second "$T/good.bin" > /dev/null 2>&1; nowrite "try-second, the flash in doubt" "write an image to the flash first" try-second -y
cf update -y "$T/good2.bin" > "$T/out" 2>&1 && written || fail "update, the flash in doubt: $(cat "$T/out")"
# and with the real con-power: its locks, and its refusal for the flash in doubt
drive flash; mkdir -p "$T/sbin" "$T/pproc"; : > "$T/sbin/con-flash"; echo "10.0 1.0" > "$T/pproc/uptime"
cat > "$T/bin/realpower" << EOF
#!/bin/sh
exec env CON_NG_RUN="$T/run" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_REBOOT="$T/bin/reboot" CON_NG_FORCE_RESTART="$T/none" CON_NG_BOOT_COUNT="$T/none" \
    CON_NG_CONSOLE="$T/pconsole" CON_NG_PROC="$T/pproc" CON_NG_SBIN="$T/sbin" CON_NG_POWER_PAUSE=0 CON_NG_POWER_KEEP=1 CON_NG_POWER_COPYWAIT=1 CON_NG_UID=0 \
    $SH "$PWD/br-external/package/con-ng-pam/src/power/con-power" "\$@"
EOF
chmod +x "$T/bin/realpower"
cp "$T/bin/power" "$T/bin/power.kept"; cp "$T/bin/realpower" "$T/bin/power"
cf update -y "$T/good2.bin" > "$T/out" 2>&1 && written && grep -q "^reboot" "$T/calls" || fail "update with the real con-power: $(cat "$T/out")"
sleep 1.3
# (each of the three that restart: no lock of con-flash's own is in con-power's way)
drive flash; cf update -y --trial "$T/good2.bin" > "$T/out" 2>&1 && grep -q "^reboot" "$T/calls" || fail "a trial with the real con-power: $(cat "$T/out")"
sleep 1.3
drive flash; cf second > /dev/null 2>&1; cf try-second -y > "$T/out" 2>&1 && grep -q "^reboot" "$T/calls" || fail "try-second with the real con-power: $(cat "$T/out")"
sleep 1.3
drive flash; echo 9 > "$T/dd-fails"; cf update -y "$T/good2.bin" > "$T/out" 2>&1; echo 0 > "$T/dd-fails"
"$T/bin/realpower" restart -y > "$T/out" 2>&1 && fail "the real con-power restarts a unit whose flash holds nothing"
grep -q "the flash holds no whole system" "$T/out" || fail "the real con-power, the flash in doubt: $(cat "$T/out")"
cp "$T/bin/power.kept" "$T/bin/power"

# ---- a source that reads differently the second time ----
# The first sha256sum of the file is right; then its last byte turns over (a failing drive or memory).
real=$(command -v sha256sum)
cat > "$T/bin/sha256sum" << EOF
#!/bin/sh
"$real" "\$@"
rc=\$?
for f; do :; done
case "\${f:-}" in
*/turns.bin | */next.bin)
    [ -e "$T/turned" ] || { : > "$T/turned"; printf X | dd of="\$f" bs=1 seek=\$((\$(wc -c < "\$f") - 1)) conv=notrunc 2> /dev/null; } ;;
esac
exit \$rc
EOF
chmod +x "$T/bin/sha256sum"
for c in "update -y" stage; do
    drive flash; before=$(sum "$T/dev/mtd3")
    cp "$T/good2.bin" "$T/turns.bin"; rm -f "$T/turned"
    cf $c --sha256 "$g2sum" "$T/turns.bin" > "$T/out" 2>&1 && fail "$c, the file reading differently the second time: went on"
    [ -e "$T/turned" ] && grep -q "reads differently the second time" "$T/out" || fail "$c, the file reading differently the second time: $(cat "$T/out")"
    [ "$(sum "$T/dev/mtd3")" = "$before" ] && [ ! -e "$T/drive/images/next.bin" ] || fail "$c, the file reading differently the second time: written"
done
drive flash; : > "$T/turned"; cf stage "$T/good2.bin" > /dev/null 2>&1; before=$(sum "$T/dev/mtd3"); rm -f "$T/turned"
cf update -y --staged > "$T/out" 2>&1 && fail "update --staged, the drive reading differently the second time: went on"
[ -e "$T/turned" ] && [ "$(sum "$T/dev/mtd3")" = "$before" ] || fail "update --staged, the drive reading differently the second time: written: $(cat "$T/out")"
grep -q "flash_eraseall" "$T/calls" && fail "update --staged, the drive reading differently the second time: erased"
rm -f "$T/bin/sha256sum"

# ---- the whole way from the web page: root's helper (con-consoled update-helper) and this con-flash ----
if [ "$SH" = sh ]; then
make -C console-c BUILD="$T/cbuild" "$T/cbuild/con-consoled" > "$T/make.out" 2>&1 || fail "con-consoled does not build: $(tail -n 5 "$T/make.out")"
# con-flash as cf runs it, with who asks from the helper's environment
printf 'export -p > "%s"\n' "$T/cfenv.all" > "$T/bin/dumpenv"
drive flash
CF_RUN="$T/bin/dumpenv" cf
grep -v 'SSH_CLIENT=\|DOAS_USER=\|PWD=' "$T/cfenv.all" > "$T/cfenv"
printf '#!/bin/sh\n. "%s"\nexec sh "%s" "$@"\n' "$T/cfenv" "$CF" > "$T/bin/webcf"
chmod +x "$T/bin/webcf"
# the service's side of fwhelper.h: ask.py SOCKET OP ...; send FILE [BYTES]
cat > "$T/ask.py" << 'PY'
import array, hashlib, socket, sys, threading, time
path, op, args = sys.argv[1], sys.argv[2], sys.argv[3:]
s = socket.socket(socket.AF_UNIX)
end = time.monotonic() + 60  # the helper starts late on a loaded machine
while True:
    try:
        s.connect(path)
        break
    except OSError as e:
        if time.monotonic() > end:
            sys.exit(f"ask.py: no helper on {path} in 60 s: {e}")
        time.sleep(0.05)
if op == "send":
    d = open(args[0], "rb").read()
    n = int(args[1]) if len(args) > 1 else len(d)
    a, b = socket.socketpair()
    line = "send %d %s 100 admin 192.0.2.7\n" % (len(d), hashlib.sha256(d).hexdigest())
    s.sendmsg([line.encode() + d[:100]], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [b.fileno()]))])
    b.close()
    def feed():
        try:
            a.sendall(d[100:n])
        except OSError:
            pass
        if n < len(d):
            a.close()
    threading.Thread(target=feed, daemon=True).start()
else:
    s.sendall((" ".join([op] + args + ["admin", "192.0.2.7"]) + "\n").encode())
for l in s.makefile():
    if l == "have\n":
        s.sendall(b"go\n")
    if not l.startswith("got "):
        print(l, end="")
    if l == "done\n" or l.startswith("no "):
        break
PY
web() { # web OP ...: one request, as the web page's service makes it
    "$T/cbuild/con-consoled" update-helper "$T/run" "$T/bin/webcf" 2> "$T/helper.err" &
    hp=$!
    timeout 120 python3 -I "$T/ask.py" "$T/run/update.sock" "$@" > "$T/out" 2>&1
}
webst() { cat "$T/run/update/state" 2> /dev/null; }
drive flash; before=$(sum "$T/dev/mtd3")
# no way back: said before the image is taken, and before the service is told that a write begins
rm "$T/run/boot-confirmed"; web send "$T/good2.bin"
grep -q "^no 409 this start is not confirmed yet.*nothing was changed" "$T/out" && [ ! -e "$T/drive/images/next.bin" ] || fail "web: send, not confirmed: $(cat "$T/out")"
webst | grep -q "^refuse=this start" || fail "web: not confirmed: the state: $(webst)"
cp "$T/good2.bin" "$T/drive/images/next.bin"; echo "$g2sum" > "$T/drive/images/next.sha256"
web write "$g2sum"
grep -q "^no 409 this start is not confirmed yet" "$T/out" && ! grep -q begun "$T/out" || fail "web: write, not confirmed: $(cat "$T/out")"
rm "$T/drive/images/next.bin" "$T/drive/images/next.sha256"; : > "$T/run/boot-confirmed"
web send "$T/good2.bin"
[ "$(tail -n 1 "$T/out")" = "done" ] || fail "web: send: $(cat "$T/out" "$T/helper.err")"
is_image next "$g2sum" && is_image second "$gsum" || fail "web: send: the drive's images: $(ls "$T/drive/images")"
[ "$(sum "$T/dev/mtd3")" = "$before" ] && [ ! -e "$T/drive/upload.bin" ] || fail "web: send: the flash changed, or the upload is left"
webst | grep -qx "next_sha=$g2sum" || fail "web: send: the state: $(webst)"
webst | grep -q "$T/drive" && fail "web: the drive's folder is in the page's state"
web write "$gsum"
grep -q "^no 409 another image" "$T/out" || fail "web: write of another: $(cat "$T/out")"
web write "$g2sum"
[ "$(cat "$T/out")" = "begun
done" ] || fail "web: write: $(cat "$T/out" "$T/helper.err")"
[ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good2.bin")")" = "$g2sum" ] || fail "web: write: the flash"
grep -q "^reboot" "$T/calls" || fail "web: write: no restart"
# the unit did not restart, and the page is used again, for the same image and for another: the image
# that is known to work stays the second one
drive flash; hook power-refuses-restart
for f in "$T/A.bin" "$T/A.bin" "$T/B.bin"; do
    web send "$f"; [ "$(tail -n 1 "$T/out")" = "done" ] || fail "web: send, after a refused restart: $(cat "$T/out")"
    web write "$(sum "$f")"; holds "$f" && grep -q "did not restart" "$T/out" || fail "web: write, the restart refused: $(cat "$T/out")"
    keptO "web: a refused restart, ${f##*/}"
done
# what con-flash refuses, in its words, without the file's name; nothing left
drive flash
web send "$T/noinit.bin"
grep -q "^no 400 " "$T/out" && ! grep -q "upload.bin" "$T/out" && [ ! -e "$T/drive/upload.bin" ] || fail "web: a bad image: $(cat "$T/out")"
# cut off by the browser; the power or the helper gone half way: what is left goes with the next
half=$(($(size_of "$T/good2.bin") / 2))
web send "$T/good2.bin" $half
grep -q "^no 400 the image ended after $half " "$T/out" && [ ! -e "$T/drive/upload.bin" ] || fail "web: cut off: $(cat "$T/out")"
[ "$(sum "$T/dev/mtd3")" = "$before" ] || fail "web: cut off: the flash changed"
head -c 3000000 /dev/zero > "$T/drive/upload.bin"; : > "$T/run/update/image.new"
web send "$T/good2.bin"
[ "$(tail -n 1 "$T/out")" = "done" ] && [ ! -e "$T/drive/upload.bin" ] && [ ! -e "$T/run/update/image.new" ] || fail "web: after one cut off: $(cat "$T/out")"
# killed in the erase: said, the flash in doubt, and written by the next
hook erase:KILL
web write "$g2sum"
grep -q "^no 500 " "$T/out" && webst | grep -qx "flash=unsure" && webst | grep -q "^failed=" || fail "web: killed in the erase: $(cat "$T/out"; webst)"
echo none > "$T/hooks"
web write "$g2sum"
[ "$(tail -n 1 "$T/out")" = "done" ] && [ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good2.bin")")" = "$g2sum" ] || fail "web: written again: $(cat "$T/out")"
# no drive: held in RAM, written from there
fresh flash; dd if="$T/good.bin" of="$T/dev/mtd3" conv=notrunc 2> /dev/null
web send "$T/good2.bin"; keeper=$hp
[ "$(tail -n 1 "$T/out")" = "done" ] && webst | grep -qx "ram_sha=$g2sum" || fail "web: no drive: $(cat "$T/out"; webst)"
web write "$g2sum"
[ "$(tail -n 1 "$T/out")" = "done" ] && [ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good2.bin")")" = "$g2sum" ] || fail "web: no drive, write: $(cat "$T/out")"
kill "$keeper" 2> /dev/null
wait "$keeper" 2> /dev/null
# no drive, a write that fails after the erase: the image in RAM is the only whole one, and no
# other file takes its place before con-flash has checked it
fresh flash; dd if="$T/good.bin" of="$T/dev/mtd3" conv=notrunc 2> /dev/null
web send "$T/good2.bin"; keeper=$hp
echo 9 > "$T/dd-fails"; web write "$g2sum"; echo 0 > "$T/dd-fails"
grep -q "^no 500 .*writing con-ng-image failed; the image partition may now hold no bootable image. Do not restart: write an image again" "$T/out" ||
    fail "web: a failed write: what is said: $(cat "$T/out")"
for f in stock noinit; do
    web send "$T/$f.bin"
    grep -q "^no 4[01][03] " "$T/out" && [ "$(sum "$T/run/update/image.bin")" = "$g2sum" ] && webst | grep -qx "ram_sha=$g2sum" ||
        fail "web: in doubt, $f sent: $(cat "$T/out"; webst; ls "$T/run/update")"
done
web write "$g2sum"
[ "$(tail -n 1 "$T/out")" = "done" ] && [ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good2.bin")")" = "$g2sum" ] || fail "web: in doubt, written again: $(cat "$T/out")"
# an image in RAM, then the drive made ready and another image: the later one counts
mkdir -p "$T/drive/images"
web send "$T/padded.bin"
[ "$(tail -n 1 "$T/out")" = "done" ] && [ ! -e "$T/run/update/image.bin" ] && webst | grep -qx "next_sha=$(sum "$T/padded.bin")" && ! webst | grep -q "^ram" ||
    fail "web: an image in RAM hides a later one on the drive: $(cat "$T/out"; webst)"
web write "$(sum "$T/padded.bin")"
[ "$(tail -n 1 "$T/out")" = "done" ] || fail "web: the later image written: $(cat "$T/out")"
kill "$keeper" 2> /dev/null
wait "$keeper" 2> /dev/null
fi

# ---- the guard's lock (force-restart), the drive failing in a write, the note of changed settings ----
rec() { env CON_NG_SYS_MTD="$T/sysmtd" CON_NG_DEV="$T/dev" "$T/bin/consecond" "$@"; }
drive flash; : > "$T/run/boot-guard"; : > "$T/calls"
cf update -y "$T/good2.bin" > "$T/out" 2>&1 || fail "update with the guard there: exit $?: $(cat "$T/out")"
grep -q "guard open" "$T/calls" && fail "update: a restart by force could fall into the write"
flock -n "$T/run/restart.lock" true || fail "update: the guard's lock is still held at the restart"
drive flash; before=$(sum "$T/dev/mtd3")
for c in "update -y $T/good2.bin" "format-settings -y" "test-write -y"; do
    ( exec 8>> "$T/run/restart.lock"; flock 8; cf $c > "$T/out" 2>&1 8>&- ) && fail "$c: went on while the unit is being restarted"
    grep -q "is being restarted: nothing written" "$T/out" || fail "$c while the unit is being restarted: $(cat "$T/out")"
done
[ "$(sum "$T/dev/mtd3")" = "$before" ] && ! grep -q flash_eraseall "$T/calls" || fail "written while the unit is being restarted"
drive flash; hook drive-dies
cf update -y "$T/good2.bin" > "$T/out" 2>&1 && [ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good2.bin")")" = "$g2sum" ] || fail "update, the drive failing during the write: $(cat "$T/out")"
drive flash; cp "$T/good2.bin" "$T/drive/images/next.bin"; echo "$g2sum" > "$T/drive/images/next.sha256"; hook drive-dies
cf update -y --staged > "$T/out" 2>&1 && [ "$(region "$T/dev/mtd3" 0 "$(size_of "$T/good2.bin")")" = "$g2sum" ] || fail "update --staged, the drive failing during the write: $(cat "$T/out")"
[ ! -e "$T/tmp/con-flash.image" ] || fail "update --staged: its copy in RAM is left"
drive flash; rec add U 7
cf update -y "$T/good2.bin" > "$T/out" 2>&1
rec show | grep -qx changed=7 || fail "update: the note of settings changed on a copy is lost: $(rec show)"
drive flash; cf second > /dev/null 2>&1; : > "$T/calls"; cf confirm-image > /dev/null 2>&1
grep -q "lock is held" "$T/calls" && fail "confirm-image holds the lock while it only reads"

# ---- restore-stock ----
fresh flash
cf install -y > /dev/null 2>&1 # refused (flash boot); the partitions stay erased
dd if="$T/good.bin" of="$T/dev/mtd3" conv=notrunc 2> /dev/null; rec add S
mkdir -p "$T/jffs2/content"; touch "$T/jffs2/formatted" "$T/jffs2/content/.con-ng-settings"
echo "mtd:con-ng-settings $T/settings jffs2 rw 0 0" >> "$T/mounts"
cf restore-stock -y "$T/stock.bin" > "$T/out" 2>&1 || fail "restore-stock: exit $?: $(cat "$T/out")"
[ "$(sum "$T/dev/mtd2")" = "$(region "$T/stock.bin" $((0x40000)) $((0x200000)))" ] || fail "restore-stock: the settings region"
[ "$(sum "$T/dev/mtd3")" = "$(region "$T/stock.bin" $((0x240000)) $((0xd40000)))" ] || fail "restore-stock: the image region"
erased "$T/dev/mtd5" || fail "restore-stock: the boot record is left"
grep -q "This unit's master key stays in the flash: .*run con-reset first" "$T/out" || fail "restore-stock: the master key is not mentioned: $(cat "$T/out")"
[ "$(sum "$T/dev/mtd0")" = "$(sum "$T/uboot.bin")" ] || fail "restore-stock: U-Boot's block changed"
[ "$(head -c 4 "$T/dev/mtd1" | od -An -tx1 | tr -d ' \n')" = 11111111 ] || fail "restore-stock: sector 1 changed"
grep -q "^s70 stop" "$T/calls" || fail "restore-stock: the console service was not stopped"
grep -q "^mount -o remount,ro $T/settings" "$T/calls" || fail "restore-stock: the settings were not made read only: $(calls)"
grep -q "^umount $T/settings$" "$T/calls" || fail "restore-stock: the settings were not unmounted: $(calls)"
[ -z "$(awk -v d="$T/settings" '$2 == d' "$T/mounts")" ] || fail "restore-stock: the settings still mounted"
n1=$(grep -n "^umount $T/settings$" "$T/calls" | head -n 1 | cut -d: -f1)
n2=$(grep -n "^flash_eraseall -q $T/dev/mtd2$" "$T/calls" | head -n 1 | cut -d: -f1)
[ -n "$n1" ] && [ -n "$n2" ] && [ "$n1" -lt "$n2" ] || fail "restore-stock: erased before unmounting: $(calls)"
grep -q "^reboot" "$T/calls" || fail "restore-stock: no restart"
fresh flash
echo "mtd:con-ng-settings $T/settings jffs2 rw 0 0" >> "$T/mounts"
touch "$T/remount-fails"
cf restore-stock -y "$T/stock.bin" > "$T/out" 2>&1 && fail "restore-stock, settings busy: went on"
erased "$T/dev/mtd2" && erased "$T/dev/mtd3" || fail "restore-stock, settings busy: written"
# a failure once the settings are unmounted: the console service and the web UI must not start
# on the empty directory underneath (it would offer the factory login)
flashbusy() {
    fresh flash
    printf 'con-consoled\nlighttpd\ncrond\n' > "$T/running"
    touch "$T/jffs2/formatted" "$T/settings/.con-ng-settings"
    echo "mtd:con-ng-settings $T/settings jffs2 rw 0 0" >> "$T/mounts"
}
flashbusy
hook erase-fails-mtd3
cf restore-stock -y "$T/stock.bin" > "$T/out" 2>&1 && fail "restore-stock, the image erase failing: succeeded"
grep -qx "s70 start\|s60 start" "$T/calls" && fail "restore-stock failed: started without its settings: $(calls)"
grep -qx "s50crond start" "$T/calls" || fail "restore-stock failed: crond not started again"
grep -q "the console service and the web UI stay stopped" "$T/out" || fail "restore-stock failed: not said: $(cat "$T/out")"
# nothing erased yet (too little memory after the unmount): the settings mounted again, all started
flashbusy
memat "$T/mem-umounted" 8000
hook mem-umounted
cf restore-stock -y "$T/stock.bin" > "$T/out" 2>&1 && fail "restore-stock, too little memory: succeeded"
grep -q flash_eraseall "$T/calls" && fail "restore-stock, too little memory: erased"
[ -f "$T/settings/console/users.json" ] && grep -q " $T/settings jffs2" "$T/mounts" || fail "restore-stock, nothing erased: the settings not mounted again"
grep -qx "s70 start" "$T/calls" || fail "restore-stock, nothing erased: the console service not started"
# the unmount refused: read-write again, all started, nothing erased
flashbusy
hook umount-fails
cf restore-stock -y "$T/stock.bin" > "$T/out" 2>&1 && fail "restore-stock, the unmount refused: succeeded"
grep -q flash_eraseall "$T/calls" && fail "restore-stock, the unmount refused: erased"
grep -q "^mount -o remount,rw $T/settings$" "$T/calls" || fail "restore-stock, the unmount refused: left read only"
grep -qx "s70 start" "$T/calls" || fail "restore-stock, the unmount refused: the console service not started"
fresh net
mutate "$T/stock.bin" "$T/s.bin" 100 00
cf restore-stock -y "$T/s.bin" > "$T/out" 2>&1 && fail "restore-stock, another unit's U-Boot: went on"
erased "$T/dev/mtd2" && erased "$T/dev/mtd3" || fail "restore-stock, another U-Boot: written"
cf restore-stock -y http://x/y > "$T/out" 2>&1 && fail "restore-stock URL: accepted"
fresh net
mutate "$T/stock.bin" "$T/s.bin" $((0x20000 + 3)) 22
cf restore-stock -y "$T/s.bin" > "$T/out" 2>&1 && fail "restore-stock, another unit's MAC sector: went on"
grep -q "MAC/boot-arguments block (0x020000) is not this unit's" "$T/out" || fail "restore-stock, another MAC sector: $(cat "$T/out")"
erased "$T/dev/mtd2" && erased "$T/dev/mtd3" || fail "restore-stock, another MAC sector: written"
# the settings write failing: said as the settings', not the image's
fresh net
rm "$T/dev/mtd2"; ln -s /dev/null "$T/dev/mtd2"
cf restore-stock -y "$T/stock.bin" > "$T/out" 2>&1 && fail "restore-stock, settings kept nothing: succeeded"
grep -q "the settings partition may be half written; the image partition is untouched" "$T/out" || fail "restore-stock, settings failing: $(cat "$T/out")"
erased "$T/dev/mtd3" || fail "restore-stock, settings failing: the image was written"
# format-settings: refused while in use; else erased, the marker, unmounted
fresh flash
echo "mtd:con-ng-settings $T/settings jffs2 rw 0 0" >> "$T/mounts"
cf format-settings -y > "$T/out" 2>&1 && fail "format-settings while mounted: went on"
grep -q flash_eraseall "$T/calls" 2> /dev/null && fail "format-settings while mounted: erased"
fresh flash
cf format-settings -y > "$T/out" 2>&1 || fail "format-settings: exit $?: $(cat "$T/out")"
grep -q "^flash_eraseall -q -j $T/dev/mtd2$" "$T/calls" || fail "format-settings: not erased: $(calls)"
[ -f "$T/jffs2/content/.con-ng-settings" ] || fail "format-settings: no marker"
drive flash; rec add U 3
cf format-settings -y --unmarked > "$T/out" 2>&1 || fail "format-settings --unmarked: $(cat "$T/out")"
[ ! -e "$T/jffs2/content/.con-ng-settings" ] && rec show | grep -qx changed=3 || fail "format-settings --unmarked: marked, or the note gone"
printf 'all\n%s\n' 0123456789abcdef0123456789abcdef > "$T/ids"
printf '11111111-2222-3333-4444-555555555555\nall\n' > "$T/rids"
cf format-settings -y --reset-ids "$T/ids" --recovery-ids "$T/rids" > "$T/out" 2>&1 || fail "format-settings --reset-ids: $(cat "$T/out")"
cmp -s "$T/rids" "$T/jffs2/content/recovery-erase" || fail "format-settings --recovery-ids: $(ls -A "$T/jffs2/content")"
cmp -s "$T/ids" "$T/jffs2/content/.reset-ids" && [ -f "$T/jffs2/content/.con-ng-settings" ] || fail "format-settings --reset-ids: $(ls -A "$T/jffs2/content")"
rec show | grep -qx changed=no || fail "format-settings: the note of changed settings stays"
[ -z "$(awk -v d="$T/run/flash-settings" '$2 == d' "$T/mounts")" ] || fail "format-settings: left mounted"
fresh flash
echo no | cf format-settings > "$T/out" 2>&1 && fail "format-settings, 'no': went on"
erased "$T/dev/mtd2" || fail "format-settings, 'no': written"
cf frobnicate > /dev/null 2>&1; [ $? = 2 ] || fail "an unknown command: not a usage error"
env CON_NG_ROOT_ONLY=yes $SH "$CF" status > /dev/null 2>&1
rc=$?
if [ "$(id -u)" != 0 ]; then [ $rc = 1 ] || fail "con-flash as a user: not refused"; fi

# ---- S10settings ----
s10() {
    : > "$T/calls"
    : > "$T/console"
    env PATH="$T/bin:$PATH" CON_NG_SYS_MTD="$T/sysmtd" CON_NG_CMDLINE="$T/cmdline" CON_NG_SETTINGS_DIR="$T/settings" \
        CON_NG_DEV="$T/dev" CON_NG_ERASEALL="$T/bin/flash_eraseall" CON_NG_MOUNTPOINT="$T/bin/mountpoint" \
        CON_NG_CON_FLASH="$CF" CON_NG_ROOT_ONLY=no CON_NG_STATE_DIR="$T/state" CON_NG_CONSOLED="$T/bin/consoled" \
        CON_NG_CON_USB="$T/bin/conusb" CON_NG_RUN="$T/run" CON_NG_RANDOM_DEV="$T/random" CON_NG_CONSOLE="$T/console" $SH "$S10" "$@" > /dev/null 2>&1
}
noerase() { grep -q "flash_eraseall" "$T/calls" && fail "S10settings, $1: erased ($(calls))"; }
mounted_none() { [ -z "$(awk -v d="$T/settings" '$2 == d' "$T/mounts")" ] || fail "S10settings, $1: left mounted"; }
alerted() { # CASE WORDS: an ALERT on the console and in the activity record, holding WORDS
    grep -q "ALERT .*$2" "$T/console" || fail "S10settings, $1: no ALERT with '$2': $(cat "$T/console")"
    grep -q "^consoled -state $T/state audit system - ALERT settings: .*$2" "$T/calls" || fail "S10settings, $1: no activity line: $(calls)"
}
# no partition at all
fresh flash
rm -rf "$T/sysmtd"/mtd2
s10 start
grep -q "^mount" "$T/calls" && fail "S10settings, no partition: mounted"
grep -q "no flash partition con-ng-settings" "$T/console" || fail "S10settings, no partition: $(cat "$T/console")"
# con-ng's settings: read only first, then read-write, the logs in RAM
fresh net
rm -rf "$T/settings"/*
touch "$T/jffs2/formatted" "$T/jffs2/content/.con-ng-settings"
# (the generator not ready: the seed is saved again, creditable, when /dev/random answers)
rm -f "$T/random"; mkfifo "$T/random"
s10 start
[ -f "$T/settings/seedrng/seed.no-credit" ] || fail "S10settings: no seed saved on the flash: $(calls)"
hook seed-ready
echo x > "$T/random"
i=0; while [ ! -f "$T/settings/seedrng/seed.credit" ] && [ $i -lt 5 ]; do sleep 1; i=$((i + 1)); done
[ -f "$T/settings/seedrng/seed.credit" ] || fail "S10settings: no creditable seed once the generator is ready"
grep -q "^mount -t jffs2 -o ro mtd:con-ng-settings $T/settings$" "$T/calls" || fail "S10settings: not mounted read only first: $(calls)"
grep -q "^mount -o remount,rw $T/settings$" "$T/calls" || fail "S10settings: not remounted read-write: $(calls)"
grep -q "^mount -t tmpfs -o size=7m,.* $T/settings/logs$" "$T/calls" || fail "S10settings: the port logs not in RAM, with a size: $(calls)"
noerase "con-ng's settings"
grep -q "on the flash (mtd2, JFFS2)" "$T/console" || fail "S10settings: $(cat "$T/console")"
s10 start
grep -q "^mount" "$T/calls" && fail "S10settings, already mounted: mounted again"
s10 stop
a=$(grep -n "^seedrng -d $T/settings/seedrng$" "$T/calls" | cut -d: -f1); b=$(grep -n "remount,ro" "$T/calls" | cut -d: -f1)
[ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ] || fail "S10settings stop: no seed saved before the settings are read only: $(calls)"
grep -q "^mount -o remount,ro $T/settings$" "$T/calls" || fail "S10settings stop: not read only: $(calls)"
# con-ng's settings, but the read-write remount fails: left as it is, RAM, ALERT with the reason
for b in flash net; do
    fresh $b
    rm -rf "$T/settings"/*
    touch "$T/jffs2/formatted" "$T/jffs2/content/.con-ng-settings" "$T/remount-rw-fails"
    echo keep > "$T/jffs2/content/keep"
    s10 start
    noerase "remount rw failing ($b)"
    mounted_none "remount rw failing ($b)"
    [ "$(cat "$T/jffs2/content/keep" 2> /dev/null)" = keep ] && [ -f "$T/jffs2/content/.con-ng-settings" ] ||
        fail "S10settings, remount rw failing ($b): the settings changed"
    alerted "remount rw failing ($b)" "holds con-ng's settings but does not mount read-write (mount: Read-only file system (fake)): it is left as it is, $([ $b = net ] || echo "there is no whole copy on the internal drive either: ")the settings are in RAM for this boot"
    grep -q "holds no con-ng settings" "$T/console" && fail "S10settings, remount rw failing: says no settings"
done
# the read-only mount fails (a damaged JFFS2, say): left as it is, RAM, ALERT with the reason
for b in flash net; do
    fresh $b
    rm -rf "$T/settings"/*
    s10 start
    noerase "ro mount failing ($b)"
    mounted_none "ro mount failing ($b)"
    alerted "ro mount failing ($b)" "does not mount (mount: mounting mtd:con-ng-settings failed: Input/output error (fake)): it is left as it is"
    erased "$T/dev/mtd2" || fail "S10settings, ro mount failing: the partition changed"
done
# a flash boot, or the second image, whose settings cannot be used: the drive's copy, if there is one
for c in "con-ng.boot=flash" "con-ng.boot=net con-ng.second=failover"; do
    for why in "does not mount" "holds no con-ng settings"; do
        fresh flash
        rm -rf "$T/settings"/*
        [ "$why" = "does not mount" ] || touch "$T/jffs2/formatted"
        echo "console=x $c" > "$T/cmdline"
        echo 12 > "$T/use-copy"
        s10 start
        noerase "a copy in use"
        alerted "a copy in use ($c)" "$why.*copy 12 of the settings, from the internal drive, is in use"
        [ "$(cat "$T/run/settings-source")" = "copy 12" ] || fail "S10settings, a copy in use ($c): $(cat "$T/run/settings-source")"
    done
done
# ... but not for a recovery system, nor with con-ng.settings=ram
for c in "con-ng.boot=net" "con-ng.boot=flash con-ng.settings=ram"; do
    fresh flash
    rm -rf "$T/settings"/*
    echo "console=x $c" > "$T/cmdline"
    echo 12 > "$T/use-copy"
    s10 start
    grep -q "^conusb" "$T/calls" && fail "S10settings ($c): a copy asked for"
done
# no marker (stock's configuration): never erased, on either boot
fresh net
rm -rf "$T/settings"/*
touch "$T/jffs2/formatted"
echo stock > "$T/jffs2/content/stock.conf"
s10 start
noerase "no marker, RAM boot"
grep -q "^umount $T/settings$" "$T/calls" || fail "S10settings, no marker: the probe not unmounted: $(calls)"
grep -q "the settings are in RAM (con-flash install prepares it)" "$T/console" || fail "S10settings, no marker, RAM boot: $(cat "$T/console")"
fresh flash
rm -rf "$T/settings"/*
touch "$T/jffs2/formatted"
echo stock > "$T/jffs2/content/stock.conf"
s10 start
noerase "no marker, flash boot"
mounted_none "no marker, flash boot"
[ "$(cat "$T/jffs2/content/stock.conf" 2> /dev/null)" = stock ] || fail "S10settings, no marker, flash boot: stock's configuration changed"
grep -q "WARNING: the flash partition con-ng-settings (mtd2) holds no con-ng settings .* con-flash format-settings prepares it" "$T/console" ||
    fail "S10settings, no marker, flash boot: $(cat "$T/console")"
# the partition fails con-flash's checks: not mounted, ALERT
for c in "mtd2/offset 0" "mtd0/flags 0xc00" "mtd2/flags 0x800"; do
    fresh flash
    rm -rf "$T/settings"/*
    touch "$T/jffs2/formatted" "$T/jffs2/content/.con-ng-settings"
    echo "${c#* }" > "$T/sysmtd/${c% *}"
    s10 start
    grep -q "^mount" "$T/calls" && fail "S10settings, check failing ($c): mounted"
    alerted "check failing ($c)" "fails con-flash's checks"
done
# con-ng.settings=ram: the flash left alone
fresh flash
touch "$T/jffs2/formatted" "$T/jffs2/content/.con-ng-settings"
echo "console=ttyAM0,115200 con-ng.boot=flash con-ng.settings=ram" > "$T/cmdline"
s10 start
grep -q "^mount" "$T/calls" && fail "S10settings, con-ng.settings=ram: mounted"
grep -q "^seedrng" "$T/calls" && fail "S10settings, settings in RAM: a seed used"
grep -q "con-ng.settings=ram" "$T/console" || fail "S10settings, con-ng.settings=ram: $(cat "$T/console")"
grep -q "flash_eraseall" "$S10" && fail "S10settings calls flash_eraseall"
}

run_suite sh
if command -v busybox > /dev/null 2>&1; then
    mkdir -p "$T/bb"
    for a in od dd tr head tail wc sha256sum cut awk sed grep cpio xz cat cp mkdir rm printf date find sort tee ls mv touch sleep id flock; do
        busybox --list | grep -qx "$a" || continue # (Debian's has no flock; the unit's has: test_qemu_smoke.sh)
        ln -sf "$(command -v busybox)" "$T/bb/$a"
    done
    save=$PATH
    PATH="$T/bb:$PATH"
    export PATH
    run_suite "busybox sh" "BusyBox's applets first in PATH"
    PATH=$save
fi

[ "$failures" = 0 ] && echo "PASS: con-flash, S10settings" || { echo "FAIL ($failures)"; exit 1; }
