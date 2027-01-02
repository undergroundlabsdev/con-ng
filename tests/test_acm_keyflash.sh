#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build and run the host unit test of the ACM7000's key flash core (br-external/board/opengear-acm7000/linux-overlay/
# drivers/misc/acm-keyflash-core.c) against a model of the chip; then take each of its guards out, one at a
# time, and see that the test fails. And what the driver around it must not have. From the repository root.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
d=br-external/board/opengear-acm7000/linux-overlay/drivers/misc
dts=br-external/board/opengear-acm7000/linux-overlay/arch/arm/boot/dts/marvell/armada-370-opengear-acm7000.dts
fail() { echo "FAIL: $*"; exit 1; }
run() { env -u LD_PRELOAD "$@"; } # (see tests/test_x15_cmdline.sh)
SAN="-fsanitize=address,undefined -fno-sanitize-recover=all"

# shellcheck disable=SC2086 # SAN is a list of options
cc -std=gnu11 -Wall -Wextra -Werror -g -O1 $SAN -o "$tmp/t" tests/test_acm_keyflash.c
run "$tmp/t" || fail "the core"

# WHAT|PERL SUBSTITUTION, each on its own
cat > "$tmp/mutants" <<'EOS'
the chip's number|s/return chip->id\[0\] == 0x20 .*?;/return 0;/
ready and not paused|s/return ACM_KF_EBUSY;\n\tif \(chip->flags & FSR_ERRORS/;\n\tif (chip->flags & FSR_ERRORS/
error flags|s/return ACM_KF_EFLAGS;/;/
the address mode|s/return ACM_KF_EMODE;/;/
the protection|s/return protected\(chip->status, place\) \? ACM_KF_EPROT : 0;/return 0;/
protection at the bottom|s/status & 0x20 \? 0 : //
protection, the fourth bit|s/ \| \(status >> 3 & 8\)//
the look right before the command|s/(WREN, 0, 0\);\n\tif \(!err\)\n\t\terr = )acm_kf_check\(io, place, &chip\)/$1ask(io, RDSR, &chip.status, 1)/
the write enable latch|s/err = ACM_KF_EWEL;/;/
the latch taken back|s/\t\task\(io, WRDI, 0, 0\);/\t\t;/
a place's number (write and erase read first)|s/(int acm_kf_read.*?)place >= ACM_KF_PLACES \|\| /$1/s
the page's end|s/n > ACM_KF_PAGE - off % ACM_KF_PAGE/n > ACM_KF_PAGE/
a read's end|s/ \|\| n > ACM_KF_AREA - off\)/)/
only over FF|s/\t\t\treturn ACM_KF_EUSED;\n\t\}\n\tif \(same\)/\t\t\t;\n\t}\n\tif (same)/
never the mark|s/is == ACM_KF_OURS \|\| //
somebody's|s/ \|\| \(is == ACM_KF_OTHER && !resume\)//
the same again|s/\tif \(same\)\n\t\treturn 0;//
a write read back|s/err = ACM_KF_EVERIFY;/;/
an erase read back|s/is == ACM_KF_ERASED \? 0 : ACM_KF_EVERIFY/0/
the chip's word on it|s/flags & FSR_ERRORS \? ACM_KF_EFAIL : 0/0/
the wait for an erase|s/ERASE_US\t6000000/ERASE_US\t100000/
the wait before a restart|s/return ready\(io, ERASE_US, 1000\) ==/return 0 \&\& ready(io, ERASE_US, 1000) ==/
nothing sent before a restart|s/(int acm_kf_settle.*?)if \(io->began == io->ended\)\n\t\treturn 0;/$1/s
the first place|s/0x1800000/0x1810000/
the second place|s/0x1b00000/0x1c00000/
the erase command|s/SE\t0xd8/SE\t0xdc/
EOS
n=0 left=0
cp $d/acm-keyflash-core.h "$tmp/"
while IFS='|' read -r what how; do
    perl -0pe "$how" $d/acm-keyflash-core.c > "$tmp/m.c"
    ! cmp -s "$tmp/m.c" $d/acm-keyflash-core.c || fail "mutant \"$what\": it changes nothing in the source any more"
    # shellcheck disable=SC2086
    cc -std=gnu11 -w -O1 -g $SAN -DCORE="\"$tmp/m.c\"" -I tests -o "$tmp/m" tests/test_acm_keyflash.c || fail "mutant \"$what\" does not compile"
    ! run timeout 120 "$tmp/m" > "$tmp/out" 2>&1 || { echo "without this guard the test passes all the same: $what"; left=$((left + 1)); }
    n=$((n + 1))
done < "$tmp/mutants"
[ $left = 0 ] || fail "$left guards without a test"
[ "$n" = "$(wc -l < "$tmp/mutants")" ] || fail "only $n mutants"

# The commands there are: these eight.
[ "$(sed -n 's/^#define [A-Z0-9]*\t\(0x[0-9a-f][0-9a-f]\)\(\t.*\)*$/\1/p' $d/acm-keyflash-core.c | head -n 8 | tr '\n' ' ')" = "0x9f 0x05 0x70 0x13 0x06 0x04 0x02 0xd8 " ] ||
    fail "other commands than the eight"
# The chip is asked nothing at a start, and the driver itself has no command: all go through the core.
sed -n '/^static int acm_kf_start(/,/^}/p; /^static int acm_kf_probe(/,/^}/p' $d/acm-keyflash.c > "$tmp/start"
grep -q misc_register "$tmp/start" || fail "acm_kf_start is not found"
! grep -E 'acm_kf_(cmd|byte|check|read|holds|program|erase|settle)\(' "$tmp/start" || fail "the chip is asked at a start"
[ "$(grep -c 'acm_kf_cmd' $d/acm-keyflash.c)" = 2 ] || fail "the driver sends commands of its own"
# The controller's own driver, and with it MTD, stays away from the chip.
sed -n '/^&spi0 {/,/^};/p' $dts | grep -q 'status = "disabled"' || fail "the SPI controller's own driver is on"
echo "PASS ($n mutants found)"
