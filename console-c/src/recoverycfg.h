/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * recoverycfg: the setting of the recovery file server (STATE/recovery.json), as the Go
 * service's console/internal/recoverycfg, with its texts: whether it is on, the network
 * sockets it answers on, the size of its store, and who may write to it. With no file
 * everything is off.
 */
#ifndef CONSOLE_C_RECOVERYCFG_H
#define CONSOLE_C_RECOVERYCFG_H

#include <stdbool.h>
#include <stddef.h>

#include "gojson.h"

#define RECOVERY_FILE "recovery.json"
#define RECOVERY_MIN_MIB 16
#define RECOVERY_MAX_MIB 4096
#define RECOVERY_DEFAULT_MIB 256
#define RECOVERY_KEYS_MAX 64 /* the device account's keys (Go: no limit) */
/* The lengths the device account's password may have, in characters. */
#define RECOVERY_MIN_PASSWORD 8
#define RECOVERY_MAX_PASSWORD 128

/* How long a change waits for another program that is changing the state (safefile_lock). */
#define RECOVERY_LOCK_MS 20000

struct recoverycfg {
	bool enabled;
	int listen[2]; /* socket numbers (0: eth0, 1: eth1), in the order given */
	int nlisten;
	bool listen_set; /* a list, if empty, not Go's nil: [] in the file */
	int cap_mib;
	bool slow, upload, sftp;
	char hash[160]; /* the device account's; "": none */
	char **keys;
	int nkeys;
};

void recoverycfg_default(struct recoverycfg *c);
void recoverycfg_free(struct recoverycfg *c); /* also wipes the hash */

/* Go's Load: a file that is not there is the default. 0 (recoverycfg_free it), or -1 with
 * Go's text. */
int recoverycfg_load(const char *path, struct recoverycfg *c, char *err, size_t errlen);
/* Go's Parse, of a file's bytes. */
int recoverycfg_parse(const char *data, size_t len, struct recoverycfg *c, char *err, size_t errlen);
/* Go's Save: checked, mode 0600, whole, the directory owner's when root writes it. */
int recoverycfg_save(const char *path, const struct recoverycfg *c, char *err, size_t errlen);

/* The setting's parts, checked with Go's texts. */
int recoverycfg_set_listen(struct recoverycfg *c, const char *const *names, int n, char *err,
			   size_t errlen);
int recoverycfg_check_cap(long long mib, char *err, size_t errlen);
/* The keys replaced by lines: each trimmed; empty ones and comments (#) left out, the others
 * checked (users_clean_key). On an error c is as it was. */
int recoverycfg_set_keys(struct recoverycfg *c, const char *const *lines, int n, char *err,
			 size_t errlen);
/* a's keys and b's exchanged. */
void recoverycfg_swap_keys(struct recoverycfg *a, struct recoverycfg *b);
/* "the password is 8 to 128 characters" for a password (UTF-8) of another length. */
int recoverycfg_check_password(const char *pw, size_t len, char *err, size_t errlen);

/* "eth0, eth1" (sep ", "), "" for none. */
const char *recoverycfg_sockets(const struct recoverycfg *c, const char *sep, char out[24]);

#endif
