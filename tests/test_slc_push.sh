#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Tests for tools/slc-push.sh. Run from the repository root (a git checkout). The build VM
# and the unit are stand-ins named by CON_NG_VM_CMD and CON_NG_UNIT_CMD: each gets the remote
# command as one argument, as ssh would.
set -u
tool=$PWD/tools/slc-push.sh
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || exit 2
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
# The commit of this tree: a git checkout, or a tree deployed by tools/vm.sh.
head=$(git rev-parse HEAD 2>/dev/null || cat .deployed-commit)

printf 'KERNEL-IMAGE-BYTES' > "$T/uImage-uncompressed"
printf 'ROOTFS-IMAGE-BYTES' > "$T/rootfs.squashfs"
printf 'VMLINUX-BYTES' > "$T/vmlinux"
cat > "$T/vm" <<'EOS'
#!/bin/sh
# The build VM: answers the few commands slc-push.sh sends.
echo "vm: $1" >> "$LOG"
case "$1" in
"cat /srv/slc16/out/images/deployed-commit") echo "$VM_COMMIT" ;;
"python3 -I /srv/slc16/src/tools/uimage_info.py "*) [ "${VM_BAD_UIMAGE:-}" = yes ] && exit 1; echo "arch=mips" ;;
"sha256sum /srv/slc16/out/images/"*) f=${1##*/}; echo "$(sha256sum < "$FILES/$f" | cut -d' ' -f1)  $f" ;;
"cat /srv/slc16/out/images/"*) cat "$FILES/${1##*/}" ;;
*) echo "vm stand-in: unexpected: $1" >&2; exit 9 ;;
esac
EOS
cat > "$T/unit" <<'EOS'
#!/bin/sh
# The unit: records the command and what it was sent on standard input.
echo "unit: $1" >> "$LOG"
case "$1" in
"cat /dev/con-ng-root-mode") echo "$UNIT_MODE" ;;
"u=con-update; command -v \$u > /dev/null || u=con-ng-update; \$u "*) cat > "$RECEIVED"; echo "con-update: written and verified" ;;
"cat > /tmp/vmlinux"*) cat > "$RECEIVED"; echo loaded ;;
*kexec\ -e*) : ;;
*"ram-once set "*) [ "${UNIT_ONCE:-ok}" = ok ] && echo marked ;;
"grep -qw x15.bank=1 /proc/cmdline && echo bank1") [ "${UNIT_BANK:-2}" = 1 ] && echo bank1 ;;
*reboot*) : ;;
*) echo "unit stand-in: unexpected: $1" >&2; exit 9 ;;
esac
EOS
chmod +x "$T/vm" "$T/unit"

run() {   # run [VAR=value...] -- ARGS...
    : > "$T/log"; rm -f "$T/received"
    env LOG=$T/log FILES=$T RECEIVED=$T/received VM_COMMIT=$head UNIT_MODE=ram:not-ours \
        CON_NG_VM_CMD="$T/vm" CON_NG_UNIT_CMD="$T/unit" "$@" > "$T/out" 2>&1
}
sha() { sha256sum < "$1" | cut -d' ' -f1; }
sent_nothing() { grep -q '^unit: u=con-update\|^unit: cat > /tmp/vmlinux\|kexec' "$T/log" && fail "$1: something was sent to the unit"; }

run sh "$tool" kernel 192.0.2.1 || fail "kernel: refused: $(cat "$T/out")"
grep -qx "unit: u=con-update; command -v \\\$u > /dev/null || u=con-ng-update; \\\$u kernel $(sha "$T/uImage-uncompressed")" "$T/log" || fail "kernel: wrong command to the unit: $(grep '^unit' "$T/log")"
[ "$(cat "$T/received" 2>/dev/null)" = KERNEL-IMAGE-BYTES ] || fail "kernel: the unit did not receive the image"

run sh "$tool" rootfs 192.0.2.1 || fail "rootfs: refused: $(cat "$T/out")"
grep -qx "unit: u=con-update; command -v \\\$u > /dev/null || u=con-ng-update; \\\$u rootfs $(sha "$T/rootfs.squashfs")" "$T/log" || fail "rootfs: wrong command to the unit"
[ "$(cat "$T/received" 2>/dev/null)" = ROOTFS-IMAGE-BYTES ] || fail "rootfs: the unit did not receive the image"

if run VM_COMMIT=0000000000000000000000000000000000000000 sh "$tool" kernel 192.0.2.1; then fail "commit mismatch: accepted"; fi
grep -q 'REFUSED' "$T/out" || fail "commit mismatch: no REFUSED"; sent_nothing "commit mismatch"
if run VM_BAD_UIMAGE=yes sh "$tool" kernel 192.0.2.1; then fail "bad uImage: accepted"; fi
sent_nothing "bad uImage"
if run UNIT_MODE=card sh "$tool" rootfs 192.0.2.1; then fail "rootfs to a unit running from the card: accepted"; fi
grep -q 'REFUSED' "$T/out" || fail "rootfs/card: no REFUSED"; sent_nothing "rootfs to card"
run UNIT_MODE=card sh "$tool" kernel 192.0.2.1 || fail "kernel to a unit running from the card: refused (the kernel partition is not in use)"
# Bank 1 (a card with this system on both banks): rootfs1 is refused while the unit runs
# from bank 1, and rootfs (bank 2) is not.
if run UNIT_MODE=card UNIT_BANK=1 sh "$tool" rootfs1 192.0.2.1; then fail "rootfs1 to a unit running from bank 1: accepted"; fi
run UNIT_MODE=card UNIT_BANK=1 sh "$tool" rootfs 192.0.2.1 || fail "rootfs (bank 2) to a unit running from bank 1: refused: $(cat "$T/out")"
grep -q "\$u rootfs " "$T/log" || fail "rootfs from bank 1: not sent to con-update rootfs"
run sh "$tool" kernel1 192.0.2.1 || fail "kernel1: refused: $(cat "$T/out")"
grep -q "\$u kernel1 " "$T/log" || fail "kernel1: not sent to con-update kernel1"

run sh "$tool" kexec 192.0.2.1 || fail "kexec: refused: $(cat "$T/out")"
[ "$(cat "$T/received" 2>/dev/null)" = VMLINUX-BYTES ] || fail "kexec: the unit did not receive vmlinux"
# The command line keeps the bank the unit runs from (x15.bank, taken on the unit).
want_cl='command-line="console=ttyS1,9600 $(grep -o '"'"'x15.bank=[12]'"'"' /proc/cmdline)"'
grep -qF "$want_cl" "$T/log" || fail "kexec: wrong command line: $(grep 'kexec -l' "$T/log")"
# kexec-tools wants a device tree; this kernel has none, so an empty one is named.
grep -q -- "kexec -l /tmp/vmlinux --dtb=/usr/lib/con-ng/kexec-empty.dtb " "$T/log" || fail "kexec: no --dtb for the empty device tree"
grep -q "$(sha "$T/vmlinux")" "$T/log" || fail "kexec: the hash is not checked on the unit"
grep -q 'kexec -e' "$T/log" || fail "kexec: the new kernel was not started"
# The network ports are taken down first: a frame arriving while the next kernel starts
# would be written into memory that is no longer the old kernel's.
grep -q 'ip link set eth0 down; ip link set eth1 down; kexec -e' "$T/log" || fail "kexec: the network ports are not taken down before the new kernel starts"
# "ram": the unit is told to start in RAM once and restarted through the boot loader. No
# image is sent, so it does not matter what the VM has built.
run VM_COMMIT=0000000000000000000000000000000000000000 sh "$tool" ram 192.0.2.1 || fail "ram: refused: $(cat "$T/out")"
grep -qF 'unit: p=/dev/sda5; grep -qw x15.bank=1 /proc/cmdline && p=/dev/sda1; /usr/lib/con-ng/ram-once set $p && echo marked' "$T/log" || fail "ram: the mark was not set on the running bank: $(grep '^unit' "$T/log")"
grep -q 'reboot' "$T/log" || fail "ram: the unit was not restarted"
grep -q '^vm:' "$T/log" && fail "ram: the VM was asked for something"
grep -q 'kexec' "$T/log" && fail "ram: kexec was used"
if run UNIT_ONCE=fail sh "$tool" ram 192.0.2.1; then fail "ram, the mark cannot be set: accepted"; fi
grep -q 'reboot' "$T/log" && fail "ram, the mark cannot be set: the unit was restarted all the same"
run sh "$tool" kexec --rescue 192.0.2.1 || fail "kexec --rescue: refused"
grep -qF '/proc/cmdline) x15.rescue"' "$T/log" || fail "kexec --rescue: wrong command line: $(grep 'kexec -l' "$T/log")"

for bad in "" "kernel" "bogus 192.0.2.1" "kexec --rescue" "rootfs a b"; do
    # shellcheck disable=SC2086 # the words of $bad are separate arguments
    if run sh "$tool" $bad; then fail "arguments '$bad': accepted"; fi
    sent_nothing "arguments '$bad'"
done

if [ "$failures" -ne 0 ]; then echo "$failures failure(s)"; exit 1; fi
echo PASS
