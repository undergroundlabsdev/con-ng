/* SPDX-License-Identifier: GPL-2.0-only */
/* SHA-256 of one buffer (FIPS 180-4). */
#ifndef CON_NG_FPGA_SHA256_H
#define CON_NG_FPGA_SHA256_H

#include <stddef.h>
#include <stdint.h>

void sha256(const uint8_t *data, size_t len, uint8_t out[32]);

#endif
