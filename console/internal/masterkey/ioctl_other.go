// SPDX-License-Identifier: GPL-2.0-only

//go:build !mipsle

package masterkey

// _IOR('x', 1, 64 bytes) as most have it. The device is only on the SLC.
const iocChip = 2<<30 | 64<<16 | 'x'<<8 | 1
