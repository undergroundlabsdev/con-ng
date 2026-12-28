/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ldap: con-aaa-tls's two questions to a directory (docs/superpowers/specs/2026-12-25-ldap-design.md,
 * sections 2 to 4 and 8), each on standard input, its answer on standard output. The fields are
 * aaawire.h's; Go's end is console/internal/aaa/ldapwire.go.
 *
 *   con-aaa-tls ldap-login    is this person's password right (and his state and keys)
 *   con-aaa-tls ldap-round    the state and keys of many; of nobody: does the directory work
 *
 * Both begin with the setting: kind (ad, ipa, openldap), encryption (ldaps, starttls), the name in
 * the servers' certificates (""), the search account, its password, base, filter, group (""), the
 * key field (""), the seconds to wait for a server, the milliseconds of waiting for all of it, the
 * number of servers, each server. Then
 *   a login: user; password ("" only with a test: it is not tried then); "1" if the unit has this
 *            user (else nobody's password is tried: ""); "1" for a test ("": a login)
 *   a round: the number of names, then for each "1" if he is to be asked for alone before it is
 *            believed that he is not there (""), and the name
 * and the CA's certificates (PEM), with four bytes of length. A round without names and without a
 * search account looks at the TLS alone: the account was refused, and is not to be tried again.
 *
 * The answer: one byte, then the fields
 *   server (the one that answered), text, the milliseconds of work of a TLS handshake,
 *   the number of servers asked, and for each: the server, a word, a text
 *     ok       it answered
 *     silent   as RADIUS's silence            error   the same, but it did answer: with an alert
 *     refused, refused-wrong, refused-locked  the search account (the last two: Active Directory)
 * a login's byte is Y, N, U (no server answered), E (the CA cannot be used) or B (the unit could
 * not ask: never silence), and then come
 *   a word (below), the entry's full name, the number of keys, each, the number of values refused,
 *   why each, the number of a test's steps, for each "+", "-" or "" (not done) and a text;
 * a round's byte is D (everybody is answered for), P (some are), U, E or B (then, too, some may
 * be), and then come
 *   how many are answered for, and for each: his place in the question (from 0), a word, and the
 *   keys and refused values as above.
 * The words: ok; notfound, several, field (the one beside {user} was not in the entry), entry (it
 * cannot be used); group (not in it); disabled, expired, locked, locked-now, unseen, unreadable
 * (ldapstate.h); of a login also password, untested, late (the server fell silent after the person's
 * entry had begun: no silence any more), unknown (the unit has no such user).
 *
 * Each server is asked by a child of its own, which looks up its name, connects, and is then fenced
 * in (fence.h) before it reads a byte of the directory's. This process never sees those bytes: it
 * takes the child's answer over a pipe and checks it.
 */
#ifndef CON_AAA_LDAP_H
#define CON_AAA_LDAP_H

#include "aaawire.h"

#define LDAP_NAMES_MAX 1000   /* of a round: the most users with keys from a directory */
#define LDAP_USER_MAX 64      /* bytes of a user's name */
#define LDAP_BATCH 20         /* names in a search */
#define LDAP_ROUND_MS 300000  /* a round's waiting, at most */
#define LDAP_AGAIN_MAX 3      /* new connections in a round because of an entry without end */
#define LDAP_PASS_MAX 256     /* bytes of a password */

/* The process: reads, asks, answers; its exit status. */
int ldap_main(bool round);

#endif
