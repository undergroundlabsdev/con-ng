/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * lnk: the link's words, as console/internal/mship/link and uplink have them: fingerprints,
 * addresses, a stream's opening line, times, base64 (docs/opengear/mothership-link-protocol.md).
 */
#ifndef CON_UPLINK_LNK_H
#define CON_UPLINK_LNK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "gojson.h"

#define LNK_PORT "7022"
#define LNK_HEADER_MAX 1024
#define LNK_LINE_MAX 65536
#define LNK_FRAME_MAX 16384
#define LNK_ADDR_MAX 320

enum { LNK_DATA, LNK_BREAK, LNK_END };

/* A fingerprint typed (hex, ":" and spaces anywhere, any case) as 64 hex digits in out. 0,
 * or -1 with the text. */
int lnk_fingerprint(const char *fp, char out[65], char *err, size_t errlen);

/* net.SplitHostPort: host and port from "host:port" or "[v6]:port". 0 or -1. */
int lnk_split(const char *addr, char *host, size_t hostlen, char *port, size_t portlen);

/* addr with ":7022" unless it has a port; the host of an address. -1 when too long. */
int lnk_with_port(const char *addr, char *out, size_t outlen);
void lnk_host(const char *addr, char *out, size_t outlen);

/* An address as an administrator types it, checked, with its port: 0, or -1 with the text. */
int lnk_address(const char *a, char *out, size_t outlen, char *err, size_t errlen);

/* A stream's opening line (without its newline): 0, or -1 when it is none. */
struct lnk_header {
	char type[32], kind[32], run[64]; /* one that is longer is no name known: "?" */
	char user[LNK_HEADER_MAX], access[LNK_HEADER_MAX];
	uint64_t from;
	int port;
	char usb[64]; /* port: the USB console's id */
	char job[40]; /* image: its update's */
	char can[LNK_HEADER_MAX]; /* control: mothership's words (lnk_can) */
};
int lnk_header(const char *line, size_t n, struct lnk_header *h);

/* Whether the words in can, with white space between them, hold word. A mothership that says
 * LNK_CAN_SYSTEMS is told of the defined systems, one that says LNK_CAN_USB of the USB consoles, one
 * that says LNK_CAN_USERS of the unit's key for her users; to
 * another they are never mentioned. */
#define LNK_CAN_SYSTEMS "systems"
#define LNK_CAN_USB "usb"
#define LNK_CAN_USERS "users"
bool lnk_can(const char *can, const char *word);

/* Why user and level (or access) are not a person mothership may send; NULL if they are. */
const char *lnk_bad_person(const char *user, const char *level);

void lnk_base64(struct buf *out, const unsigned char *p, size_t n);

/* RFC 3339 in UTC, "0001-01-01T00:00:00Z" for LNK_NO_TIME (Go's zero time). */
#define LNK_NO_TIME ((time_t)-62135596800LL)
const char *lnk_time(time_t t, char out[40]);

#endif
