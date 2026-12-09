#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Run the pinned kernel's own TLB clean-up (r4k_tlb_uniquify) on a simulated Au1500 TLB
# holding what U-Boot leaves on the SLC16, without and with the X15 board's clean-up before
# it. The kernel's code is taken from the kernel tree given, so this follows the pinned
# version. Needs a host C compiler with the address sanitizer.
#
# Usage: test_tlb_uniquify_sim.sh KERNEL_TREE       (run from the repository root)
set -eu

[ $# -eq 1 ] || { echo "usage: $0 KERNEL_TREE" >&2; exit 2; }
src=$1/arch/mips/mm/tlb-r4k.c
[ -f "$src" ] || { echo "test_tlb_uniquify_sim: $src not found" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# From "struct tlbent" up to, not including, r4k_tlb_uniquify() itself: the entry type, the
# sort order, and the two passes that read and rewrite the TLB.
awk '/^struct tlbent \{/ { on = 1 }
     /^static void __ref r4k_tlb_uniquify\(void\)/ { on = 0 }
     on' "$src" > "$tmp/kernel_uniquify.inc"
for f in 'r4k_entry_cmp(const void' 'r4k_tlb_uniquify_read(struct tlbent' \
        'r4k_tlb_uniquify_write(struct tlbent'; do
    grep -qF "$f" "$tmp/kernel_uniquify.inc" || {
        echo "test_tlb_uniquify_sim: $src no longer has '$f'." >&2
        echo "The kernel's TLB clean-up has changed: read it again, then update this test" >&2
        echo "and the reasoning in board-x15.c (x15_tlb_setup)." >&2
        exit 1
    }
done

# The kernel's code is built as the kernel builds it: signed overflow wraps.
cc -std=gnu11 -Wall -g -fwrapv -fsanitize=address -I"$tmp" -o "$tmp/t" tests/tlb_uniquify_sim.c
# See tests/test_x15_cmdline.sh for why LD_PRELOAD is removed.
env -u LD_PRELOAD "$tmp/t"
echo PASS
