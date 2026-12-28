/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * aaacfg: the outside password check's setting (STATE/aaa.json), as the Go service's
 * console/internal/aaa Config (Validate, Name, LoadPlain, Save), with its texts and its
 * file, byte for byte:
 *
 *   mode         "off", "tacacs", "radius" or, where the image has it, "ldap"
 *   servers      host:port, 1 to 3, tried in order
 *   secret       the shared key, 1 to 128 bytes (not used over TLS)
 *   timeout_s    0 to 10 (0: 3)
 *   transport    "" (classic) or "tls" (RadSec; TACACS+ over TLS 1.3)
 *   server_name  the name the servers' certificates must hold ("": each server's own host)
 *   ma_optional  RADIUS on UDP believes an answer without a Message-Authenticator
 *
 * The file holds the secret: mode 0600, never shown (aaacfg_json gives secret_set alone).
 * Deliberate differences from Go: a server over AAA_SERVER_MAX bytes, and one or a server
 * name holding U+0000, are refused with the text of a malformed one; with the mode "off",
 * where Go keeps the other fields unchecked, one this struct cannot hold is dropped.
 */
#ifndef CONSOLE_C_AAACFG_H
#define CONSOLE_C_AAACFG_H

#include <stdbool.h>
#include <stddef.h>

#include "aaawire.h"
#include "gjdecode.h"
#include "gojson.h"
#include "sealing.h"
#ifndef CON_NG_NO_LDAP
#include "../aaa/ldapcfg.h"
#endif

#define AAA_FILE "aaa.json"
#define AAA_CA_FILE "aaa-ca.pem"
#define AAA_CLIENT_FILE "aaa-client.pem"
#define AAA_PENDING_FILE "aaa-key.new.pem"

#define AAACFG_SEALED_MAX 1024
#define AAACFG_NO_SECRET "the shared secret: 1 to 128 characters, on one line"

enum aaa_mode { AAA_OFF, AAA_TACACS, AAA_RADIUS, AAA_LDAP };

#ifndef CON_NG_NO_LDAP
/* The rest of a setting with the mode "ldap" (Go's LDAPConfig, console/internal/aaa/ldapcfg.go). The search
 * account's password is the setting's secret, its sealed form the setting's sealed: a setting has one or the
 * other. */
struct aaaldap {
	char kind[9]; /* "ad", "ipa", "openldap" */
	bool starttls, keys;
	int keep_hours;
	char account[LDAPCFG_NAME_MAX + 1], base[LDAPCFG_NAME_MAX + 1], group[LDAPCFG_NAME_MAX + 1];
	char filter[LDAPFILTER_MAX + 1], key_field[LDAPFIELD_MAX + 1];
	char ca[65]; /* the SHA-256 of the CA the password was entered with */
};
#endif

struct aaacfg {
	enum aaa_mode mode;
	bool servers_null; /* Go's nil slice: null in the file */
	int nservers;
	char server[AAA_MAX_SERVERS][AAA_SERVER_MAX + 1];
	char secret[2 * AAA_SECRET_MAX + 1]; /* gojson's text: U+0000 is C0 80 */
	/* the secret as the file has it, when this unit's master key does not open it (secret is ""
	 * then), and why */
	char sealed[AAACFG_SEALED_MAX];
	enum sealing_why lost;
	int timeout_s;
	bool tls;
	char server_name[AAA_NAME_MAX + 1];
	bool ma_optional;
#ifndef CON_NG_NO_LDAP
	struct aaaldap ldap;
	bool other_ca; /* the CA beside the setting is not the password's: it counts as lost */
	/* the administrator who always logs in with the unit's own password ("": nobody); the uid holds the
	 * choice to this very person */
	char own[33];
	int own_uid;
#endif
};

/* The setting as JSON gives it (gjdecode's fields, for a request or the file). */
struct aaacfg_in {
	struct gjd_str mode, secret, transport, server_name;
	struct gjd_strs servers;
	struct gjd_int timeout_s;
	struct gjd_bool ma_optional;
#ifndef CON_NG_NO_LDAP
	struct gjd_str kind, encryption, account, password, password_sealed, ca_sha256, base, filter, group, key_field, own_name;
	struct gjd_bool keys;
	struct gjd_int keep_hours, own_uid;
	struct gjd_field ldap_f[12], own_f[2];
	struct gjd_obj ldap, own;
#endif
};
#ifdef CON_NG_NO_LDAP
#define AAACFG_NFIELDS 7
#else
#define AAACFG_NFIELDS 9
#endif
#define AAACFG_FILE_NFIELDS (AAACFG_NFIELDS + 2) /* the file's: rights too, which this unit does not have, and the sealed secret */
void aaacfg_fields(struct aaacfg_in *in, struct gjd_field f[AAACFG_NFIELDS]);

/* (The fields point into in, which must not move.) Go's Validate: in into out. keep (may be NULL): the setting whose secret an empty one
 * stands for (Go's readAAA). mode "" is "off"; *given (may be NULL) says whether in had a
 * mode. 0, or -1 with Go's text. */
int aaacfg_check(const struct aaacfg_in *in, const struct aaacfg *keep, struct aaacfg *out,
		 bool *given, char *err, size_t errlen);

/* "TACACS+", "RADIUS", "LDAP", "none". */
const char *aaacfg_name(const struct aaacfg *c);

/* Go's LoadPlain: no file is "off" (also with no descriptors left to look for one). 0; -1, a
 * damaged one, with Go's text ("PATH: ..."); or AAACFG_UNREAD, one that is there but cannot be
 * read, so that nobody knows what it says (or whether its shared secret can be read: aaacfg_pending, and
 * *c is then the rest of it, which who uses it wipes). A setting with rights from the servers switched on
 * (an SLC's) is refused as a damaged one: here it would leave users more than it was meant
 * to. */
#define AAACFG_UNREAD (-2)
int aaacfg_load(const char *path, struct aaacfg *c, char *err, size_t errlen);
/* Whether nobody knows yet, or just now, whether the kept shared secret can be read; a check that is off,
 * or over TLS, needs none, and is loaded all the same (0). It cannot be saved with a change. */
bool aaacfg_pending(const struct aaacfg *c);
#define AAACFG_PENDING "the saved shared secret of the login servers cannot be read just now (con-key status); try again in a moment"
/* This thread is the service's main loop: from now on aaacfg_load never waits for con-key on it. A secret
 * whose answer is not kept from before is AAACFG_UNREAD until a thread of its own has it. */
void aaacfg_on_loop(bool yes);
/* Whether the setting needs the shared secret, and it cannot be read on this unit: the unit's own
 * passwords decide until it is entered again. */
bool aaacfg_lost(const struct aaacfg *c);
/* con-consoled reform: the setting in dir in the form wanted (sealing.h), if it is not in it. *lost: its
 * secret cannot be opened on this unit, and is left as it is. */
int aaacfg_reform(const char *dir, bool *lost, char *err, size_t errlen);
/* The same of a file nobody else has (a restore's), without the folder's lock. */
int aaacfg_reform_file(const char *path, bool *lost, char *err, size_t errlen);
/* Go's Save, without its check of the TLS files (the caller's: aaa.h). */
int aaacfg_save(const char *path, const struct aaacfg *c, char *err, size_t errlen);

/* The setting as the panel shows it, with the TLS files' description (JSON) given: Go's
 * aaaView, never the secret; warning ("": none; the C port's own) as "warning". */
void aaacfg_json(struct buf *b, const struct aaacfg *c, const char *tls, const char *warning, const char *own_void);

/* Why the saved secret cannot be read (Go's LostError without its "enter it again"). */
void aaacfg_lost_text(const struct aaacfg *c, char *out, size_t outlen);

#ifndef CON_NG_NO_LDAP
#define AAACFG_BIND "enter the search account's password again: it is kept only for the servers, encryption, server name, CA and account it was entered for"
/* Go's CASum: "" for none. */
void aaacfg_ca_sum(const char *ca, size_t len, char out[65]);
bool aaacfg_same_ca(const struct aaacfg *c, const char *ca, size_t len);
/* Go's besides: with another CA than the password's it is not used, whether or not it would open. */
void aaacfg_besides(struct aaacfg *c, const char *ca, size_t len);
/* The CA in dir (malloc'd, NULL-terminated); NULL: none that can be read, *unread if there is one. */
char *aaacfg_read_ca(const char *dir, size_t *len, bool *unread);
/* Whether the search password of old is for the very servers, encryption, name, account and CA of c. */
bool aaacfg_same_bind(const struct aaacfg *c, const struct aaacfg *old);
/* What the setting at path says without its secrets, which are not opened: whether SSH keys come from a
 * directory, and the choice "own" ("": nobody). 0, or -1: it cannot be read, or is damaged. */
int aaacfg_peek(const char *path, bool *keys, char own[33], int *own_uid, char *err, size_t errlen);
/* Go's DropOwn: the choice taken out of the setting at path; the rest stays as it stands. 1: it was, 0: there is
 * none, -1. */
int aaacfg_drop_own(const char *path, char *err, size_t errlen);
/* The same of a file's bytes: malloc'd, or NULL: there is none in it. */
char *aaacfg_without_own(const char *data, size_t len);
#endif

/* Whether the last server might not be asked, or hardly be waited for, when those before it
 * hang, so that the unit's own passwords would decide without its no: the reason, for the
 * administrator, in out (return true). work: the milliseconds a TLS handshake takes this unit
 * (0: not known yet, taken for none).
 *
 * However the others hang, aaa_share keeps AAA_SHORT_MS of the wait for the last one. So only
 * the unit's own work can leave it out: every handshake, what the others hang and that short
 * wait must fit into the helper's whole time (aaa/conn.c's spare). Never without TLS. */
bool aaacfg_left_out(const struct aaacfg *c, long work, char *out, size_t outlen);

/* The seconds to wait for each server (Go's timeout). */
int aaacfg_timeout(const struct aaacfg *c);

/* gojson's text into bytes (C0 80 becomes 0): their count (at most strlen(s)). */
size_t aaacfg_bytes(const char *s, char *out);

/* Go's clean: a server's text as one printable line of at most 200 characters. */
void aaacfg_clean(struct buf *b, const char *s);

void aaacfg_wipe(struct aaacfg *c);

#endif
