/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * devssl: TLS with one device, in memory: bytes in, bytes out. The certificate is the accepted one,
 * by its SHA-384, or the handshake ends before anything of ours is sent.
 *
 * The one exception that con-ng has: TLS without a certificate (anonymous ciphers), for a VNC
 * server whose login was accepted that way, and then nothing else (the design's section 5).
 */
#ifndef CON_NG_PROXY_DEVSSL_H
#define CON_NG_PROXY_DEVSSL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

struct devssl_set {
	bool anon;       /* no certificate: anonymous ciphers, only those */
	bool old;        /* the strength "old" */
	bool look;       /* take any certificate, keep it, and go no further */
	bool on;         /* with look: go on after all, for what the device says inside TLS */
	char ver[8];     /* old: the only version offered ("1.0"); "" for any up to 1.2 */
	char sha384[97]; /* the accepted certificate's, lower case hex */
};

struct devssl;

/* All that OpenSSL has to open, read or ask of the system happens here, before the sandbox.
 * NULL: err says why. */
struct devssl *devssl_new(const struct devssl_set *s, char *err, size_t errlen);
void devssl_free(struct devssl *d);

/* Bytes that came from the device. -1: no memory. */
int devssl_in(struct devssl *d, const void *p, size_t n);
/* Go on with the handshake: 1 it is done, 0 more bytes are needed, -1 it failed (devssl_why). */
int devssl_shake(struct devssl *d);
/* What the device said: the number of bytes, 0 none now, -1 it has closed properly, -2 broken (devssl_why
 * says more, or is empty). */
ssize_t devssl_read(struct devssl *d, void *p, size_t n);
/* Say n bytes to the device. */
int devssl_write(struct devssl *d, const void *p, size_t n);
void devssl_close(struct devssl *d);
/* Bytes to be sent to it: up to n into p. */
size_t devssl_out(struct devssl *d, void *p, size_t n);
size_t devssl_waiting(const struct devssl *d); /* how many are there */

const char *devssl_version(const struct devssl *d); /* "1.3" */
const char *devssl_code(const struct devssl *d);    /* of a failure: "cert" or "tls" */
const char *devssl_why(const struct devssl *d);
/* The key in its certificate (the inside of its SubjectPublicKey) into p: the length, 0 for none or one longer than max. */
size_t devssl_key(const struct devssl *d, uint8_t *p, size_t max);
const uint8_t *devssl_cert(const struct devssl *d, size_t *len); /* a look's; NULL: none came */

#endif
