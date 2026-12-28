/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * aaawire: what con-consoled and its helpers for the outside password check (aaa/: con-aaa,
 * con-aaa-tls) say to each other over the helper's standard input and output. Each field is
 * two bytes of length (big-endian) and that many bytes; nothing is a C string on the way.
 *
 * A question ("ask"), in this order: mode, transport, secret, server name, "1" if a RADIUS
 * answer needs no Message-Authenticator (else ""), the seconds to wait for each server, the
 * milliseconds for all of them, the number of servers, each server, user, password, from.
 *
 * Over TLS its files follow (aaafile.h): those there now, and perhaps the ones that worked last,
 * to be used if those cannot.
 *
 * Its answer: one byte, then four fields, the server, a text, the milliseconds of its own work
 * that the dearest whole TLS handshake took (0: none), and why the files there now cannot be
 * used, when those that worked last were ("": they were not needed), then the end:
 *   Y  the server said yes          N  the server said no (final)
 *   U  no server answered           E  the TLS files cannot be used (the text says why)
 *   R  the TLS files are there but cannot be read (the text says why)
 *   B  the helper did not get the processor in time to find out
 * Anything else, or more bytes, is no answer at all; what a helper's end does to one: aaa.h.
 * The milliseconds are those of waiting for servers (aaa/conn.h).
 */
#ifndef CONSOLE_C_AAAWIRE_H
#define CONSOLE_C_AAAWIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AAA_MAX_SERVERS 3
#define AAA_WORK_MS 7000       /* a helper's own work, beside its waiting (aaa/conn.h) */
#define AAA_LOGIN_MS 15000     /* a login's servers, all together (Go's) */
#define AAA_SHORT_MS 1500      /* kept for each server still to come (aaa_share): more than
				* the second FreeRADIUS holds a no back */
#define AAA_SHAKE_MAX 60000    /* the most an answer says of a handshake */
#define AAA_SERVER_MAX 300     /* bytes of HOST:PORT */
#define AAA_SECRET_MAX 128     /* bytes of the shared secret (Go's) */
#define AAA_NAME_MAX 253       /* bytes of the certificates' name (Go's) */
#define AAA_FIELD_MAX 4096     /* bytes of a user name, password or address asked about */
#define AAA_TEXT_MAX 1024      /* bytes of an answer's text (the rest is cut) */
#define AAA_ASK_MAX 16384      /* bytes of a whole question */
#define AAA_ANSWER_MAX (1 + 2 + AAA_SERVER_MAX + 2 + AAA_TEXT_MAX + 2 + 5 + 2 + AAA_TEXT_MAX)

/* Writing: a field appended at *at of out (cap bytes); false, and nothing more written,
 * once it does not fit or is over 65535 bytes. */
struct wire_out {
	uint8_t *p;
	size_t cap, len;
	bool bad;
};
void wire_put(struct wire_out *w, const void *data, size_t n);
void wire_puts(struct wire_out *w, const char *s);
void wire_putn(struct wire_out *w, unsigned long n);

/* Reading: the next field's bytes (into the input itself) and its length. */
struct wire_in {
	const uint8_t *p;
	size_t len, at;
	bool bad;
};
const uint8_t *wire_get(struct wire_in *w, size_t max, size_t *n);
/* The next field as a string in out (max bytes and a NUL): one holding a NUL is bad. */
void wire_gets(struct wire_in *w, char *out, size_t max);
/* The next field as a decimal number of at most limit. */
unsigned long wire_getn(struct wire_in *w, unsigned long limit);
/* Whether every field was read well and nothing is left. */
bool wire_end(const struct wire_in *w);

/* How long the next server may keep a login waiting, for connecting and answering together: its
 * time-out, but out of left, the time for all of them, AAA_SHORT_MS is kept for each of the
 * after servers behind it (or, where there is less, equal parts). Go's share, by the same table
 * (console/internal/aaa/testdata/shares.txt). */
long aaa_share(long left, long timeout, int after);

/* Go's net.SplitHostPort: whether s is HOST:PORT (or [HOST]:PORT); host (at least
 * strlen(s) + 1 bytes) and *port (into s). */
bool aaa_split(const char *s, char *host, const char **port);

#endif
