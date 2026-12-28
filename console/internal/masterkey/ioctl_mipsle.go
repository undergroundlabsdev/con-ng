// SPDX-License-Identifier: GPL-2.0-only

package masterkey

// _IOR('x', 1, 64 bytes) as MIPS has it: "read" is 2 in the top three bits.
const iocChip = 2<<29 | 64<<16 | 'x'<<8 | 1
