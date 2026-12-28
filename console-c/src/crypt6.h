/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * crypt6: SHA-512 crypt password hashes ("$6$...", Drepper's specification), as the Go
 * service's console/internal/auth/crypt.go makes and checks them: the form the system's
 * shadow file uses, so that one hash serves the service and OpenSSH. The hashing itself is
 * the C library's crypt_r (musl and glibc's libxcrypt both do $6$); the checks around it are
 * Go's, so that a hash the Go code refuses is refused here too.
 *
 * Both functions are thread-safe (crypt_r with a buffer of their own).
 */
#ifndef CONSOLE_C_CRYPT6_H
#define CONSOLE_C_CRYPT6_H

/* What a password may be at most, in bytes: SHA-crypt's cost grows with the square of the
 * length. */
#define CRYPT6_MAX_PASSWORD 128

/* Rounds of a new hash: about a second on the unit (Go's ourRounds). */
#define CRYPT6_ROUNDS 2500

/* The most rounds a hash may ask for to be checked (about 40 s on the unit). The Go code
 * takes up to 999999999: a hash edited by hand with millions of rounds would hold the one
 * password-check thread for an hour. */
#define CRYPT6_MAX_ROUNDS 100000

/* A new hash of pw: "$6$rounds=2500$" and 16 salt characters from "./0-9A-Za-z" (getrandom),
 * "$" and the 86-character digest. 0, or -1 with errno: EINVAL for an empty password
 * ("the password is empty") or one over 128 bytes ("the password is too long"); else the
 * failed call's (getrandom, crypt_r). */
int crypt6_hash(const char *pw, char out[128]);

/* Whether pw is the password hash was made from: 1 yes, 0 no. An empty password, one over
 * 128 bytes, and anything but a well-formed SHA-512 crypt hash (Go's checks: "$6$", an
 * optional "rounds=N$", a salt of the crypt alphabet, an 86-character digest) are 0, and so
 * is a hash with "rounds=N" above CRYPT6_MAX_ROUNDS (at once, nothing computed). The
 * comparison takes the same time whatever the bytes. */
int crypt6_check(const char *pw, const char *hash);

/* As crypt6_check, for a caller to whom "could not be checked" is not a no: -1 for a hash that
 * is not checked here (not well-formed, too many rounds) and when the C library or the memory
 * failed. */
int crypt6_try(const char *pw, const char *hash);

#endif
