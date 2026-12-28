/* SPDX-License-Identifier: GPL-2.0-only */
/* md4: only for the login at Windows (NTLM), whose stored form of a password is one. Not from
 * OpenSSL, which may be built without it. Nothing else may use it. */
#ifndef CON_NG_PROXY_MD4_H
#define CON_NG_PROXY_MD4_H

#include <stddef.h>
#include <stdint.h>

void md4(const void *p, size_t n, uint8_t out[16]);

#endif
