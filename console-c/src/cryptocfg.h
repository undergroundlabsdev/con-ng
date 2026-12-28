/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * cryptocfg: which cryptography the unit offers (STATE/crypto.json), as the Go service's
 * console/internal/cryptocfg with its texts (contracts W §5.2): for the web UI the TLS
 * versions, key exchange groups and ciphers (lighttpd's TLS on the Opengear: ruling R4), for
 * SSH (port 22 and the device ports) the key exchanges, ciphers and MACs.
 *
 *   - The catalogue is Go's (names, post-quantum, notes, defaults), strongest first in each
 *     list; a choice is kept in the catalogue's order (Go's Normal). No ChaCha20 anywhere.
 *   - cryptocfg_validate is Go's Validate: each list "at least one is needed", "%q is there
 *     twice", "%q is not one the unit offers", the first problem of each list, the lists'
 *     texts joined by a newline (errors.Join).
 *   - A file without tls_ciphers (or with null) is from before that setting: both on. A
 *     request without them is refused ("at least one is needed").
 *   - cryptocfg_load is Go's Load (json.Unmarshal: unknown members ignored; "PATH: ERR"); no
 *     file: the defaults. cryptocfg_save is Go's Save (MarshalIndent with two spaces and a
 *     newline; ".crypto-XXXXXX", 0600, flushed, renamed, the directory flushed).
 *   - crypto-sshd OUT (cryptocfg_sshd_file): Go's SSHDLines for the choice kept ("KexAlgorithms
 *     ...\nCiphers ...\nMACs ...\n"), 0644, written whole; a damaged file gives the defaults
 *     and says on msg "the crypto settings are damaged (ERR): SSH gets the defaults".
 *   - crypto-lighttpd OUT (cryptocfg_lighttpd_file): lighttpd's TLS for the choice kept (ruling
 *     R4): a configuration fragment that replaces lighttpd.conf's ssl.openssl.ssl-conf-cmd
 *     (":="): MinProtocol TLSv1.3 (TLSv1.2 with tls12), Ciphersuites the chosen ciphers'
 *     TLS 1.3 suites (AES-GCM), ServerPreference (with both on, AES-256 first), Groups the
 *     chosen groups in OpenSSL's names in the catalogue's order, and with tls12 a CipherString
 *     of the chosen ciphers' TLS 1.2 suites (ECDHE, AES-GCM). A damaged file: the
 *     defaults, and "the crypto settings are damaged (ERR): the web UI gets the defaults".
 *   - struct cryptocfg_live is Go's Live: the file looked at again at most every every_ms
 *     (its lstat's mtime and size), a file that does not load keeping the last good choice.
 */
#ifndef CONSOLE_C_CRYPTOCFG_H
#define CONSOLE_C_CRYPTOCFG_H

#include <stdbool.h>
#include <stdio.h>

#include "gojson.h"

/* One algorithm offered (Go's Choice), and its name in OpenSSL (TLS groups; for a TLS cipher
 * its TLS 1.3 suite) or NULL. */
struct crypto_choice {
	const char *name;
	bool pq;
	const char *note;
	bool def;
	const char *openssl;
};

/* The lists, in the order of Go's Config and the texts. */
enum crypto_list { CRYPTO_GROUPS, CRYPTO_TLS_CIPHERS, CRYPTO_KEX, CRYPTO_CIPHERS, CRYPTO_MACS, CRYPTO_NLISTS };

struct crypto_catalog {
	const char *key;  /* the JSON member: "tls_groups", "ssh_kex", ... */
	const char *what; /* in the texts: "TLS groups", "SSH key exchange", ... */
	const struct crypto_choice *c;
	int n;
};

extern const struct crypto_catalog crypto_catalog[CRYPTO_NLISTS];

/* A choice: each list a set of the catalogue's entries (bit i: entry i), so always in the
 * catalogue's order. */
struct cryptocfg {
	bool tls12;
	unsigned set[CRYPTO_NLISTS];
};

/* A choice as a request or a file gives it: the names as written, in their order. */
struct cryptocfg_in {
	bool tls12;
	const char *const *names[CRYPTO_NLISTS];
	int n[CRYPTO_NLISTS];
};

void cryptocfg_default(struct cryptocfg *c);

/* Go's Validate of in; 0 and *out (its Normal), or -1 with the texts joined by "\n". */
int cryptocfg_validate(const struct cryptocfg_in *in, struct cryptocfg *out, char *err,
		       size_t errlen);

/* Go's Load: 0 and *c (the defaults with no file), or an error and its text ("PATH: ERR"):
 * CRYPTOCFG_DAMAGED for a content that is no choice, -1 for a file that could not be read (no
 * memory, a read error, no plain file), which says nothing of the choice kept. */
#define CRYPTOCFG_DAMAGED (-2)
int cryptocfg_load(const char *path, struct cryptocfg *c, char *err, size_t errlen);

/* Go's Save. */
int cryptocfg_save(const char *path, const struct cryptocfg *c, char *err, size_t errlen);

/* Go's json.Marshal of the choice: {"tls12":B,"tls_groups":[...],"tls_ciphers":[...],
 * "ssh_kex":[...],"ssh_ciphers":[...],"ssh_macs":[...]}. */
void cryptocfg_json(struct buf *b, const struct cryptocfg *c);

/* The catalogue as GET /api/crypto gives it (map keys sorted): {"ssh_ciphers":[CHOICE],
 * "ssh_kex":[...],"ssh_macs":[...],"tls_ciphers":[...],"tls_groups":[...]}, CHOICE {"name","pq","note","default"}. */
void cryptocfg_catalog_json(struct buf *b);

/* Go's IsPostQuantumOnly: every TLS group and SSH key exchange chosen is post-quantum. */
bool cryptocfg_pq_only(const struct cryptocfg *c);

/* This browser's own connection, from the X-Con-Ng-Tls header lighttpd sets (its patch 0001):
 * "VERSION GROUP SUITE GROUPS SUITES", OpenSSL's names, the last two what its hello offered,
 * by commas, "-" for none. Go's Client: with it, what the browser could connect with (sets of
 * the catalogue's entries). On TLS 1.2 no hybrid group, and the suites for the unit's kind of
 * certificate only. */
struct cryptocfg_client {
	bool tls12;             /* it came on TLS 1.2: it has nothing newer */
	int group, cipher;      /* what the connection has; -1: not one of the catalogue */
	unsigned groups, ciphers;
};

/* 0, or -1: v (NULL allowed) is no such header. */
int cryptocfg_client_of(const char *v, struct cryptocfg_client *who);

/* Go's Takes: whether that browser could still connect with c in force. */
bool cryptocfg_takes(const struct cryptocfg *c, const struct cryptocfg_client *who);

/* Whether the choice keeps a group the browsers offer (X25519MLKEM768, P-384 or P-256; ruling
 * R3: the 409 guard when lighttpd did not tell the browser's connection). */
bool cryptocfg_browsers(const struct cryptocfg *c);

/* Go's SSHDLines. */
void cryptocfg_sshd_lines(struct buf *b, const struct cryptocfg *c);

/* lighttpd's fragment (ruling R4). */
void cryptocfg_lighttpd(struct buf *b, const struct cryptocfg *c);

/* crypto-sshd OUT, crypto-lighttpd OUT: the choice kept in state_dir/crypto.json written to
 * out (0644, whole); a damaged file: the defaults, and why on msg. 0, or -1 with err. */
int cryptocfg_sshd_file(const char *state_dir, const char *out, FILE *msg, char *err,
			size_t errlen);
int cryptocfg_lighttpd_file(const char *state_dir, const char *out, FILE *msg, char *err,
			    size_t errlen);

/* con-crypto: "show" prints the choice kept on msg, "default" keeps the defaults again (Go's
 * cryptoCommand; as root the file is given to the directory's owner). 0, or -1 with err. */
int cryptocfg_command(const char *state_dir, int argc, char **argv, FILE *out, FILE *msg,
		      char *err, size_t errlen);

/* How often Go's Live looks at the file again (ms; the web service's 5 s). */
#define CRYPTOCFG_EVERY_MS 5000

/* Go's Live, all zero to start (the file read at the first get). every_ms: 0 for
 * CRYPTOCFG_EVERY_MS, -1 for every time (tests: Go's NewLive(path, 0)). */
struct cryptocfg_live {
	bool init;
	struct cryptocfg cur;
	bool stamp_ok;          /* the file was there */
	long long stamp_ns, stamp_size;
	long long checked_ms;   /* monotonic */
	int every_ms;
};

/* The choice in force (Go's Get). */
void cryptocfg_live_get(struct cryptocfg_live *l, const char *path, struct cryptocfg *out);

/* cryptocfg_live_set in two parts, the file written off the event loop (saver.h): save writes
 * it and stamps *made (cur the choice; it touches nothing else, any thread), take makes that
 * the choice in force (the loop). */
int cryptocfg_live_save(const char *path, const struct cryptocfg *c, struct cryptocfg_live *made,
			char *err, size_t errlen);
void cryptocfg_live_take(struct cryptocfg_live *l, const struct cryptocfg_live *made);

/* Keep a new choice and put it in force (Go's Set). */
int cryptocfg_live_set(struct cryptocfg_live *l, const char *path, const struct cryptocfg *c,
		       char *err, size_t errlen);

#endif
