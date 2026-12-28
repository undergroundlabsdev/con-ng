/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ask: the helpers' "ask": one question on standard input, one answer on standard output
 * (aaawire.h), as the Go service's aaa.Check. Used by con-aaa (the classic transports) and
 * con-aaa-tls (RadSec, TACACS+ over TLS 1.3).
 */
#ifndef CON_AAA_ASK_H
#define CON_AAA_ASK_H

#include <stdbool.h>
#include <stdint.h>

#include "aaafile.h"
#include "aaawire.h"
#include "conn.h"
#include "radius.h"

struct question {
	bool tacacs, tls, ma_optional;
	uint8_t secret[AAA_SECRET_MAX];
	size_t secret_len;
	char server_name[AAA_NAME_MAX + 1];
	int nservers;
	char server[AAA_MAX_SERVERS][AAA_SERVER_MAX + 1];
	int64_t timeout, deadline; /* a server's milliseconds; the end of them all */
	struct bytes user, pw, from; /* into the question's own bytes */
	int nfiles; /* over TLS: 1, or 2 with the ones that worked last */
	struct aaafiles files[2];
	uint8_t *raw;
};

struct answer {
	bool ok, reached;
	const char *server;
	char text[AAA_TEXT_MAX + 1];
	size_t len; /* text's: it may hold any byte */
	int64_t shake; /* ms of the unit's own work in the dearest whole TLS handshake (0: none) */
};

/* The TLS transports' part (con-aaa-tls; NULL in con-aaa): the files taken once, then a
 * connection to each server. */
struct ask_tls {
	/* The files: 0, or with the text for the setting that cannot be used -1, or -2: one is
	 * there but cannot be read. Again with others after a failure. */
	int (*load)(const struct aaafiles *f, char *err, size_t errlen);
	/* TLS to server at once after connecting: 0, or -1 with err. */
	int (*dial)(struct conn *c, const struct question *q, const char *server, int64_t deadline,
		    char err[CONN_ERR_MAX]);
};

/* The n bytes of a question at q->raw into q; false when malformed. */
bool ask_parse(struct question *q, size_t n);
/* Go's Check. */
void ask_check(const struct question *q, const struct ask_tls *tls, struct answer *a);
/* The process of the "ask": reads, asks, answers; the exit status. */
int ask_main(const struct ask_tls *tls);

/* What every helper does first: no core dump, not to be traced, no SIGPIPE, and the first to
 * go when memory runs out (the console service must not be). */
void ask_guard(void);
/* Standard input to its end into buf (cap bytes): the length, or -1 (more than cap, an
 * error). */
long ask_input(void *buf, size_t cap);
/* All n bytes to standard output: 0 or -1. */
int ask_output(const void *p, size_t n);

#endif
