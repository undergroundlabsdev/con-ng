/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * enrol: this unit's enrolment with a mothership: its files in the state directory, joining,
 * leaving, and the changes made to it, as uplink.go's Join, Leave, SetInternet, SetAddress,
 * load, checkDB and pinID, with their texts and their files (a state directory of the Go
 * con-uplink's is read as it is, and the other way round).
 *
 * mothership.json is written last by a join and removed first when leaving: the unit has
 * joined while it is there.
 */
#ifndef CON_UPLINK_ENROL_H
#define CON_UPLINK_ENROL_H

#include <openssl/evp.h>
#include <openssl/x509.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

#include "jskim.h"
#include "lnk.h"
#include "tags.h"
#include "tlsx.h"

#define ENROL_NAME_MAX 256
#define ENROL_HASH_MAX 136
#define ENROL_MOTHERSHIPS 8 /* the most this unit links to; more in a database are left out */
#define ENROL_IDENT 64
#define ENROL_JOIN_MS 30000

struct joined {
	char address[LNK_ADDR_MAX];
	char name[ENROL_NAME_MAX];
	bool internet;
	char id[TLSX_ID_MAX]; /* mothership's ID pinned, "" before any */
};

struct mothership {
	char id[TLSX_ID_MAX], name[ENROL_NAME_MAX], address[LNK_ADDR_MAX];
	bool primary;
};

/* What con-uplink reads of the unit's database. */
struct unitdb {
	uint64_t version, generation;
	char hash[ENROL_HASH_MAX];
	struct mothership m[ENROL_MOTHERSHIPS];
	int n;
	int listed; /* how many the database lists */
};

/* What con-uplink reads of the tag database: the tags are the console service's. */
struct tagsdb {
	uint64_t version, generation;
	char hash[ENROL_HASH_MAX];
};

struct enrolment {
	unsigned char ident[ENROL_IDENT];
	struct joined joined; /* its address with the port */
	X509 *ca, *leaf;
	X509 *last; /* the certificate before leaf, on file until mothership has taken leaf; NULL: none */
	bool back;  /* mothership has refused leaf: last is presented, once more */
	bool wait;  /* leaf is not in the settings' copy on the drive yet: last is presented meanwhile */
	EVP_PKEY *key;
	struct unitdb *db; /* NULL before any */
	struct tagsdb *tags; /* likewise */
};

int enrol_join(const char *dir, const char *address, const char *name, const char *code,
	       const char *fingerprint, bool internet, char *err, size_t errlen);
int enrol_leave(const char *dir, char *err, size_t errlen);
int enrol_internet(const char *dir, bool on, char *err, size_t errlen);
/* The address as written in out. */
int enrol_address(const char *dir, const char *address, char out[LNK_ADDR_MAX], char *err, size_t errlen);

/* What names the enrolment on file (a digest of the address, the name, the CA and the key:
 * another of any is another enrolment), and mothership.json's words. 0; 1 when the unit has
 * not joined; -1 with the text. */
int enrol_ident(const char *dir, unsigned char ident[ENROL_IDENT], struct joined *j, char *err, size_t errlen);
bool enrol_current(const char *dir, const struct enrolment *en);

/* The enrolment on file. As enrol_ident; *out malloc'd (enrol_free). */
int enrol_load(const char *dir, struct enrolment **out, char *err, size_t errlen);
void enrol_free(struct enrolment *en);

/* The database in {"db":...,"sig":...}, checked: signed by ca, and for device. 0, or -1. */
int enrol_db(X509 *ca, const char *device, const char *s, size_t n, struct unitdb *out, char *err,
	     size_t errlen);
/* The tag database, likewise signed by ca. */
int enrol_tags(X509 *ca, const char *s, size_t n, struct tagsdb *out, char *err, size_t errlen);

/* The longest line of each kept here, and its file. The tag database's is what the console
 * service reads (tags.h says why it is not mothership's 1 MiB). */
#define ENROL_DB_MAX LNK_LINE_MAX
#define ENROL_TAGS_MAX TAGS_FILE_MAX

/* Stored for the console service, with the permission bits mode: 0644 where that is another
 * account (the directory lets in nobody else). */
int enrol_db_store(const char *dir, const char *s, size_t n, mode_t mode, char *err, size_t errlen);
int enrol_tags_store(const char *dir, const char *s, size_t n, mode_t mode, char *err, size_t errlen);

/* Pin id in mothership.json: 0; 1 when it could not be written (the text says why); -1 when
 * another is pinned there. */
int enrol_pin(const char *dir, const char *id, char *err, size_t errlen);

/* Whether a renewal is to be asked for unasked at now, of a certificate good from..until: past
 * half its life, and a day since the last (mono_ms and last_ms by the clock that never steps;
 * last_ms -1: none yet). */
bool enrol_renew_due(time_t now, time_t from, time_t until, int64_t mono_ms, int64_t last_ms);

/* Whether the certificate to present is the one before (last), and that certificate. */
bool enrol_shows_last(const struct enrolment *en);
X509 *enrol_shown(const struct enrolment *en);
/* The unit's certificate, renewed: c; the one before, now, stays on file beside it. */
int enrol_cert_renew(const char *dir, X509 *c, X509 *now, char *err, size_t errlen);
/* The unit's certificate on file: c. */
int enrol_cert_store(const char *dir, X509 *c, char *err, size_t errlen);
/* Whether sum (hex, SHA-256) is that of the unit's certificate file. */
bool enrol_cert_is(const char *dir, const char sum[64]);
/* The file of the one before removed; 0 also without one. */
int enrol_before_drop(const char *dir, char *err, size_t errlen);

#endif
