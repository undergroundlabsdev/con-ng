/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * sysalgo: what the outbound SSH client is told: its command lines, as the Go service's
 * console/internal/sysport makes them (command.go), and the choice of algorithms that makes
 * a definition fit what a system offers (choose.go).
 */
#ifndef CONSOLE_C_SYSALGO_H
#define CONSOLE_C_SYSALGO_H

#include "sysdef.h"

#define SYS_NO_HOST_KEY "no host key is accepted for it yet: an administrator makes the first connection in Settings › Systems"

/* What a system offers, by its first message (the probe): SYS_KEX, SYS_CIPHERS (both ways),
 * SYS_MACS, SYS_HOSTKEYS. */
struct sysoffer {
	char *software;
	struct syslist list[SYS_LISTS];
};
void sysoffer_free(struct sysoffer *o);
/* {"software":...,"kex":[...],"hostkeys":...,"ciphers":...,"macs":...}; an empty list is null. */
void sysoffer_json(struct buf *b, const struct sysoffer *o);

/* What the client offers of a list for d, strongest first (Go's Offered). 0, -1: no memory. */
int sys_offered(const struct sysdef *d, int list, struct syslist *out);

struct sysset {
	int list;
	const char *name; /* the catalogue's */
	bool legacy;
};
/* Go's Choose: d made to fit o, in place; set (room for SYS_LISTS) and *nset what was set.
 * 0, or -1 with the text of what is not shared (d is then half changed: use a copy). */
int sys_choose(struct sysdef *d, const struct sysoffer *o, struct sysset *set, int *nset,
	       struct buf *err);
/* Whether d has a host key accepted of a type o no longer has. */
bool sys_key_gone(const struct sysdef *d, const struct sysoffer *o);

/* An argument list for exec: v is NULL-terminated, each malloc'd. */
struct sysargs {
	char **v;
	int n;
	bool oom;
};
void sysargs_free(struct sysargs *a);

/* The files of system n's client of open number gen in the run-time folder. */
struct sysfiles {
	char known[256], key[256], ask[256];
};
void sys_files(struct sysfiles *f, const char *run, int n, unsigned gen);
/* "con-ng-system-N", the name the client looks the host key up by. */
#define SYS_ALIAS "con-ng-system-%d"

/* The type of key a host-key algorithm signs with; "" for a certificate's. */
const char *sys_key_type(const char *alg);
/* The connection's arguments, a->v[0] being "ssh": key_type its key's type ("" for none).
 * 0, or -1 with the text. */
int sys_command(const struct sysdef *d, const struct sysfiles *f, const char *key_type, bool password,
		struct sysargs *a, char *err, size_t errlen);
/* The arguments of a run without a terminal (Go's sysport/remote.go): what is the server's
 * subsystem ("sftp") or a command for its shell. */
int sys_remote_command(const struct sysdef *d, const struct sysfiles *f, const char *key_type, bool password,
		       const char *what, bool subsystem, struct sysargs *a, char *err, size_t errlen);
/* The host-key fetch's. */
int sys_fetch_command(const struct sysdef *d, const char *known, struct sysargs *a, char *err,
		      size_t errlen);

#endif
