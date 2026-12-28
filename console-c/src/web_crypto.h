/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_crypto: the Crypto panel's routes (contracts W §5.2; Go's W/crypto.go getCrypto,
 * putCrypto), with the Go service's texts and statuses, behind webd's WRAP_ADMIN:
 *
 *   GET /api/crypto   {"catalog":{...},"config":{...},"pq_only":B,"this":{"cipher":S,
 *                     "ciphers":[S],"group":S,"groups":[S],"version":S}}
 *   PUT /api/crypto   a cryptocfg.Config (16 KiB, unknown fields refused): 400 with
 *                     Validate's texts joined by a newline; 409 for a choice with which
 *                     this browser could not connect again: "this browser could not connect
 *                     any more: keep ..."; its connection not known (ruling R3), for one
 *                     that keeps none of the groups browsers offer: "this choice would refuse
 *                     the browsers in use: keep X25519MLKEM768, P-384 or P-256 chosen";
 *                     kept (STATE/crypto.json; 500 if it cannot be written), recorded
 *                     ("crypto: TLS 1.3|TLS 1.2 and 1.3, groups G,.., ciphers C,..; SSH kex
 *                     K,.., ciphers C,.., MACs M,.."), 200 as GET
 *
 * config is the choice in force (ctx->crypto, Go's Live: the file looked at again at most
 * every 5 s). lighttpd tells this browser's TLS, and what its hello offered, in the header
 * X-Con-Ng-Tls (this project's patch to its mod_openssl; cryptocfg_client_of), which it takes
 * out of every request a client wrote it into. Root's half applies the choice:
 * lighttpd's TLS (con-consoled crypto-lighttpd, then a restart) and the SSH servers' lines
 * (crypto-sshd), within seconds, after this answer. Where that failed, console-sync says why
 * (ctx->crypto_run) and GET's answer has it in "not_in_force", between config and pq_only.
 */
#ifndef CONSOLE_C_WEB_CRYPTO_H
#define CONSOLE_C_WEB_CRYPTO_H

#include "webd.h"

#define WEB_CRYPTO_BODY_MAX 16384
#define WEB_CRYPTO_ROUTE_MAX 65536

#define WEB_CRYPTO_RUN "/run/con-ng"

/* R3's refusal. */
#define WEB_CRYPTO_R3 \
	"this choice would refuse the browsers in use: keep X25519MLKEM768, P-384 or P-256 chosen"

extern const struct web_route web_crypto_routes[];
extern const int web_crypto_nroutes;

#endif
