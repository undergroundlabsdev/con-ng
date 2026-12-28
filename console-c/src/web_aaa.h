/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_aaa: the outside password check's setting in the web UI (Go's W/aaa.go), all behind
 * webd's WRAP_ADMIN, with Go's texts and statuses:
 *
 *   GET  /api/aaa          the setting (aaacfg_json: the secret never, only whether one is
 *                          set) and its TLS files; 500 "PATH: ERR" when it cannot be read
 *   PUT  /api/aaa          an aaa.Config (16 KiB, unknown fields refused); an empty secret
 *                          keeps the one set; 400 with Validate's text, or the TLS files' when
 *                          it uses TLS; kept in STATE/aaa.json by web_save, recorded, 200 as GET
 *   POST /api/aaa/test     {"user","password","config"}: the servers asked about one login:
 *                          {"message","ok","reached","server"}, and "handshake_ms" when a TLS
 *                          handshake was made
 *   POST /api/aaa/request  a new key, and its certificate request: {"csr","tls"}
 *   PUT  /api/aaa/cert     {"cert","key"} (128 KiB): {"tls","warnings"}
 *   PUT  /api/aaa/ca       {"ca"} (128 KiB): the TLS files
 *
 * With a directory (LDAP=1; Go's W/ldap.go) also "ldap", "own" and "own_void" in the setting; a PUT takes
 * "ca" (saved with the setting, whose search password is meant for the servers it certifies) and "untested"
 * (else 409 {"error","untested":true} until an administrator's test with this setting went well in the last
 * 10 minutes); a test answers "counts", "drops" and "steps" too; and
 *   GET  /api/aaa/ldap     how the background stands (ldapd_state)
 *   POST /api/aaa/ldap     {"do":"fetch"|"gone"|"forget","user","names"}: the same afterwards
 *
 * This port's own: "warning" in the answers of GET, PUT and test when the last server may be left
 * out of a login (aaacfg_left_out). Users' rights from the servers are not taken: no "rights" in
 * the answers (so the page does not offer them), and a setting that has them on is refused.
 *
 * What needs OpenSSL or a server is done by a helper (aaa.h) while the call waits; AAA_ROOM at
 * once, logins included, one more is 429 "The unit is busy. Try again in a moment." (the C
 * port's own). A helper that does not work is 500 with a text of its own. What a
 * certificate's helper has done is recorded even if the browser has gone.
 */
#ifndef CONSOLE_C_WEB_AAA_H
#define CONSOLE_C_WEB_AAA_H

#include "webd.h"

#ifdef CON_NG_NO_LDAP
#define WEB_AAA_BODY_MAX 16384           /* Go's maxUserBody */
#define WEB_AAA_ROUTE_MAX 65536          /* the wrapper's refusals come first (ruling C-10) */
#else
#define WEB_AAA_BODY_MAX (128 * 1024)    /* Go's pemBody: the directory's CA comes with the setting */
#define WEB_AAA_ROUTE_MAX (160 * 1024)
#endif
#define WEB_AAA_PEM_MAX (128 * 1024)     /* Go's pemBody */
#define WEB_AAA_PEM_ROUTE_MAX (160 * 1024) /* lighttpd's own limit for these two paths */

extern const struct web_route web_aaa_routes[];
extern const int web_aaa_nroutes;

#endif
