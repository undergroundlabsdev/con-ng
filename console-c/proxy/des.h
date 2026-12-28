/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * des: the one use VNC has for DES: the answer to the server's challenge. Not from OpenSSL, which
 * may be built without it. Nothing else may use it.
 */
#ifndef CON_NG_PROXY_DES_H
#define CON_NG_PROXY_DES_H

#include <stddef.h>
#include <stdint.h>

/* DES, one block, with an 8 byte key (the parity bits are not looked at). */
void des_block(const uint8_t key[8], const uint8_t in[8], uint8_t out[8]);

/* VNC's answer: the challenge under the password's first 8 bytes, each with its bits turned round. */
void vnc_answer(const char *password, size_t len, const uint8_t challenge[16], uint8_t answer[16]);

#endif
