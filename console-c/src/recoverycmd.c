/* SPDX-License-Identifier: GPL-2.0-only */
/* recoverycmd: see recoverycmd.h. The model is console/cmd/con-consoled/recovery.go. */
#include "recoverycmd.h"
#include "users.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "consoled.h"
#include "crypt6.h"
#include "gojson.h"
#include "recoverycfg.h"
#include "rstore.h"
#include "safefile.h"
#include "userscmd.h"

#define USAGE \
	"usage: con-tftp status | on | off | listen [eth0] [eth1] | listen off | cap MIB | slow on|off | upload on|off | " \
	"sftp on|off | sftp-password | sftp-keys < FILE | sftp-keys off | list | rm NAME | add NAME < FILE"

__attribute__((format(printf, 3, 4)))
static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(err, errlen, fmt, ap);
	va_end(ap);
	return -1;
}

/* A line of the record as whoever runs the command. k: AUDIT_ADMIN for the setting; what is done
 * with a file is an event, which may come in any number (Go's recordRecovery). */
__attribute__((format(printf, 3, 4)))
static void recorded(const char *state, enum audit_kind k, const char *fmt, ...)
{
	char what[600] = "recovery TFTP: ";
	size_t n = strlen(what);
	char who[96];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(what + n, sizeof what - n, fmt, ap);
	va_end(ap);
	audit_line(state, k, users_by_doas(who), "", what);
}

/* A name as a terminal is shown it: sftp can make any. */
static const char *shown(const char *name, struct buf *b)
{
	b->len = 0;
	for (const unsigned char *p = (const unsigned char *)name; *p; p++)
		if (*p < ' ' || *p >= 0x7f) {
			go_quote(b, name, strlen(name));
			return b->oom ? "?" : buf_str(b);
		}
	return name;
}

static const char *on_off(bool b)
{
	return b ? "on" : "off";
}

/* The store opened, or -1 with why. */
static int store(const char *files, char *err, size_t errlen)
{
	int dir = rstore_dir(files);
	if (dir < 0)
		return errno == ENOENT || errno == ENOTDIR
			       ? fail(err, errlen, "%s", RECOVERY_NO_STORE)
			       : fail(err, errlen, "open %s: %s", files, safefile_errstr(errno));
	return dir;
}

static int status(const struct recoverycfg *c, const char *files, FILE *msg, char *err, size_t errlen)
{
	char s[24];
	int64_t used, avail, total;
	recoverycfg_sockets(c, ", ", s);
	fprintf(msg, "recovery TFTP: %s\nnetwork sockets: %s\nsize: %d MiB\n", on_off(c->enabled),
		s[0] != '\0' ? s : "none", c->cap_mib);
	fprintf(msg, "slow clients: %s\nupload: %s\nsftp and scp: %s (%s, %d SSH keys)\n", on_off(c->slow),
		on_off(c->upload), on_off(c->sftp), c->hash[0] != '\0' ? "password set" : "no password",
		c->nkeys);
	int dir = store(files, err, errlen);
	if (dir < 0) {
		if (strcmp(err, RECOVERY_NO_STORE) != 0)
			return -1;
		fprintf(msg, "%s\n", RECOVERY_NO_STORE);
		return 0;
	}
	struct rstore_file *f = NULL;
	int n = -1, rc = 0;
	if (rstore_usage(dir, &used, &avail, &total) != 0 || (n = rstore_list(dir, &f)) < 0)
		rc = fail(err, errlen, "the store: %s", safefile_errstr(errno));
	else
		fprintf(msg, "store: %lld MiB used, %lld MiB free\nfiles: %d\n", (long long)used >> 20,
			(long long)avail >> 20, n);
	rstore_list_free(f, n > 0 ? n : 0);
	close(dir);
	return rc;
}

static int list(const char *files, FILE *msg, char *err, size_t errlen)
{
	struct rstore_file *f = NULL;
	struct buf q = {0};
	int dir = store(files, err, errlen);
	if (dir < 0)
		return -1;
	int n = rstore_list(dir, &f);
	if (n < 0)
		fail(err, errlen, "the store: %s", safefile_errstr(errno));
	for (int i = 0; i < n; i++) {
		char when[40] = "";
		struct tm tm;
		time_t t = f[i].mod.tv_sec;
		if (gmtime_r(&t, &tm) != NULL)
			strftime(when, sizeof when, "%Y-%m-%d %H:%M", &tm);
		fprintf(msg, "%s  %12lld  %s\n", when, (long long)f[i].size, shown(f[i].name, &q));
	}
	buf_free(&q);
	rstore_list_free(f, n > 0 ? n : 0);
	close(dir);
	return n < 0 ? -1 : 0;
}

static int remove_file(const char *state, const char *files, const char *name, FILE *msg, char *err,
		       size_t errlen)
{
	struct buf q = {0};
	int dir = store(files, err, errlen), rc = 0;
	if (dir < 0)
		return -1;
	if (rstore_remove(dir, name) != 0) {
		int e = errno;
		if (e == EINVAL) {
			go_quote(&q, name, strlen(name));
			rc = fail(err, errlen, "%s is not a file of the store", buf_str(&q));
		} else {
			rc = fail(err, errlen, "remove %s: %s", shown(name, &q), safefile_errstr(e));
		}
	} else {
		recorded(state, AUDIT_EVENT, "deleted %s", name);
		fprintf(msg, "deleted %s\n", shown(name, &q));
	}
	buf_free(&q);
	close(dir);
	return rc;
}

static int add_file(const char *state, const char *files, const char *given, FILE *in, FILE *msg,
		    char *err, size_t errlen)
{
	char name[RSTORE_NAME_MAX + 1];
	static char b[16384];
	struct rstore_up u;
	long long all = 0;
	int dir = store(files, err, errlen);
	if (dir < 0)
		return -1;
	if (rstore_clean(given, strlen(given), name) == NULL) {
		close(dir);
		return fail(err, errlen, "%s", RSTORE_NAME_TEXT);
	}
	if (rstore_create(dir, &u) != 0)
		goto bad;
	for (;;) {
		size_t n = fread(b, 1, sizeof b, in);
		if (n > 0 && rstore_write(&u, b, n) != 0) {
			int e = errno;
			rstore_abort(&u);
			errno = e;
			goto bad;
		}
		all += (long long)n;
		if (n == sizeof b)
			continue;
		if (ferror(in)) {
			rstore_abort(&u);
			close(dir);
			return fail(err, errlen, "the file could not be read to its end");
		}
		break;
	}
	if (rstore_commit(&u, name) != 0)
		goto bad;
	close(dir);
	recorded(state, AUDIT_EVENT, "uploaded %s (%lld bytes)", name, all);
	fprintf(msg, "added %s (%lld bytes)\n", name, all);
	return 0;
bad:
	fail(err, errlen, "%s", errno == ENOSPC ? RSTORE_FULL_TEXT : safefile_errstr(errno));
	close(dir);
	return -1;
}

/* A line of in without its end: false when there is none. */
static bool line(FILE *in, char **l, size_t *cap)
{
	ssize_t n = getline(l, cap, in);
	if (n < 0)
		return false;
	while (n > 0 && ((*l)[n - 1] == '\n' || (*l)[n - 1] == '\r'))
		n--;
	if (memchr(*l, '\0', (size_t)n) != NULL)
		n = 0; /* no password and no key holds one */
	(*l)[n] = '\0';
	return true;
}

/* The password asked for twice, without echo on a terminal; else two lines. malloc'd. */
static char *password(FILE *in, FILE *msg, char *err, size_t errlen)
{
	static const char *const ask[] = {"New password for the device account: ", "Again: "};
	char *l[2] = {NULL, NULL};
	size_t cap[2] = {0, 0};
	struct termios old;
	bool tty = tcgetattr(fileno(in), &old) == 0, ok = true;
	for (int i = 0; i < 2 && ok; i++) {
		if (tty) {
			struct termios quiet = old;
			quiet.c_lflag &= ~(tcflag_t)ECHO;
			fputs(ask[i], msg);
			fflush(msg);
			tcsetattr(fileno(in), TCSANOW, &quiet);
		}
		ok = line(in, &l[i], &cap[i]);
		if (tty) {
			tcsetattr(fileno(in), TCSANOW, &old);
			fputc('\n', msg);
		}
	}
	if (!ok)
		fail(err, errlen, "%s", tty ? "EOF" : "give the password twice, on two lines");
	else if (strcmp(l[0], l[1]) != 0)
		ok = fail(err, errlen, "the two do not match") == 0;
	else
		ok = recoverycfg_check_password(l[0], strlen(l[0]), err, errlen) == 0;
	for (int i = ok ? 1 : 0; i < 2; i++) {
		if (l[i] != NULL)
			explicit_bzero(l[i], cap[i]);
		free(l[i]);
	}
	return ok ? l[0] : NULL;
}

/* The setting with this command's change (which: its fields in c), written, recorded and told.
 * It is read again while its folder is held: the web UI's change since, or a restore, is kept. */
enum part { P_ON, P_LISTEN, P_CAP, P_SLOW, P_UPLOAD, P_SFTP, P_HASH, P_KEYS };
static int save(const char *state, const char *path, struct recoverycfg *c, enum part which, FILE *msg,
		char *err, size_t errlen, const char *what)
{
	struct recoverycfg now;
	int lock = safefile_lock(path, RECOVERY_LOCK_MS, err, errlen), rc = -1;
	if (lock == -1)
		return -1;
	if (recoverycfg_load(path, &now, err, errlen) == 0) {
		switch (which) {
		case P_ON: now.enabled = c->enabled; break;
		case P_LISTEN:
			memcpy(now.listen, c->listen, sizeof now.listen);
			now.nlisten = c->nlisten;
			now.listen_set = c->listen_set;
			break;
		case P_CAP: now.cap_mib = c->cap_mib; break;
		case P_SLOW: now.slow = c->slow; break;
		case P_UPLOAD: now.upload = c->upload; break;
		case P_SFTP: now.sftp = c->sftp; break;
		case P_HASH: memcpy(now.hash, c->hash, sizeof now.hash); break;
		case P_KEYS: recoverycfg_swap_keys(&now, c); break;
		}
		rc = recoverycfg_save(path, &now, err, errlen);
		recoverycfg_free(&now);
	}
	safefile_unlock(lock);
	if (rc != 0)
		return -1;
	recorded(state, AUDIT_ADMIN, "%s", what);
	fprintf(msg, "%s\n", what);
	return 0;
}

int recovery_tftp(const char *state, const char *files, int argc, char **argv, FILE *in, FILE *out,
		  FILE *msg, char *err, size_t errlen)
{
	char path[PATH_MAX], what[160], s[24];
	struct recoverycfg c;
	const char *op = argc > 0 ? argv[0] : "", *arg = argc == 2 ? argv[1] : NULL;
	bool on = arg != NULL && strcmp(arg, "on") == 0, sw = on || (arg != NULL && strcmp(arg, "off") == 0);
	int rc;
	safefile_join(path, sizeof path, state, RECOVERY_FILE);
	if (argc == 0)
		return fail(err, errlen, "%s", USAGE);
	if (recoverycfg_load(path, &c, err, errlen) != 0)
		return -1;
	if (argc == 1 && strcmp(op, "status") == 0) {
		rc = status(&c, files, out, err, errlen);
	} else if (argc == 1 && (strcmp(op, "on") == 0 || strcmp(op, "off") == 0)) {
		c.enabled = strcmp(op, "on") == 0;
		rc = save(state, path, &c, P_ON, msg, err, errlen, op);
	} else if (argc == 1 && strcmp(op, "listen") == 0) {
		recoverycfg_sockets(&c, ", ", s);
		fprintf(out, "network sockets: %s\n", s[0] != '\0' ? s : "none");
		rc = 0;
	} else if (strcmp(op, "listen") == 0) {
		bool none = arg != NULL && strcmp(arg, "off") == 0;
		rc = recoverycfg_set_listen(&c, (const char *const *)argv + 1, none ? 0 : argc - 1, err, errlen);
		if (rc == 0) {
			recoverycfg_sockets(&c, ", ", s);
			snprintf(what, sizeof what, "listening on %s", s[0] != '\0' ? s : "no network socket");
			rc = save(state, path, &c, P_LISTEN, msg, err, errlen, what);
		}
	} else if (arg != NULL && strcmp(op, "cap") == 0) {
		int n;
		if (go_atoi(arg, &n) != 0) {
			struct buf q = {0};
			go_quote(&q, arg, strlen(arg));
			rc = fail(err, errlen, "the size is a number of MiB, not %s", buf_str(&q));
			buf_free(&q);
		} else if ((rc = recoverycfg_check_cap(n, err, errlen)) == 0) {
			c.cap_mib = n;
			snprintf(what, sizeof what, "size %d MiB", n);
			rc = save(state, path, &c, P_CAP, msg, err, errlen, what);
		}
	} else if (sw && strcmp(op, "slow") == 0) {
		c.slow = on;
		rc = save(state, path, &c, P_SLOW, msg, err, errlen, on ? "slow clients on" : "slow clients off");
	} else if (sw && strcmp(op, "upload") == 0) {
		c.upload = on;
		rc = save(state, path, &c, P_UPLOAD, msg, err, errlen, on ? "upload on" : "upload off");
	} else if (sw && strcmp(op, "sftp") == 0) {
		c.sftp = on;
		rc = save(state, path, &c, P_SFTP, msg, err, errlen, on ? "sftp on" : "sftp off");
	} else if (argc == 1 && strcmp(op, "sftp-password") == 0) {
		char *pw = password(in, msg, err, errlen), h[128];
		rc = -1;
		if (pw != NULL && crypt6_hash(pw, h) != 0) {
			fail(err, errlen, "%s", safefile_errstr(errno));
		} else if (pw != NULL) {
			snprintf(c.hash, sizeof c.hash, "%s", h);
			rc = save(state, path, &c, P_HASH, msg, err, errlen, "the device account's password set");
		}
		if (pw != NULL)
			explicit_bzero(pw, strlen(pw));
		free(pw);
	} else if ((argc == 1 || (sw && !on)) && strcmp(op, "sftp-keys") == 0) {
		bool typed = argc == 1 && isatty(fileno(in)) != 0;
		char **l = NULL, *one = NULL;
		size_t cap = 0;
		int n = 0;
		rc = 0;
		if (typed)
			userscmd_ask_keys(msg, "the device account", c.nkeys, "con-tftp sftp-keys off");
		while (rc == 0 && argc == 1 && line(in, &one, &cap)) {
			const char *t = one + strspn(one, " \t\r\n\v\f");
			if (*t == '\0' || *t == '#')
				continue;
			char **more = realloc(l, (size_t)(n + 1) * sizeof *l);
			if (more != NULL)
				l = more;
			if (more == NULL || n > RECOVERY_KEYS_MAX || (l[n] = strdup(t)) == NULL)
				rc = fail(err, errlen, "%s", n > RECOVERY_KEYS_MAX ? "too many keys" : safefile_errstr(ENOMEM));
			else
				n++;
		}
		if (rc == 0 && typed && n == 0)
			fputs(USERSCMD_NO_KEY, msg);
		else if (rc == 0)
			rc = recoverycfg_set_keys(&c, (const char *const *)l, n, err, errlen);
		if (rc == 0 && !(typed && n == 0)) {
			snprintf(what, sizeof what, "the device account's SSH keys set (%d)", c.nkeys);
			rc = save(state, path, &c, P_KEYS, msg, err, errlen, what);
		}
		for (int i = 0; i < n; i++)
			free(l[i]);
		free(l);
		free(one);
	} else if (argc == 1 && strcmp(op, "list") == 0) {
		rc = list(files, out, err, errlen);
	} else if (arg != NULL && strcmp(op, "rm") == 0) {
		rc = remove_file(state, files, arg, msg, err, errlen);
	} else if (arg != NULL && strcmp(op, "add") == 0) {
		rc = add_file(state, files, arg, in, msg, err, errlen);
	} else {
		rc = fail(err, errlen, "%s", USAGE);
	}
	recoverycfg_free(&c);
	return rc;
}

int recovery_env(const char *state, FILE *msg, char *err, size_t errlen)
{
	char path[PATH_MAX], s[24];
	struct recoverycfg c;
	safefile_join(path, sizeof path, state, RECOVERY_FILE);
	if (recoverycfg_load(path, &c, err, errlen) != 0)
		return -1;
	fprintf(msg, "ENABLED=%d\nCAP_MIB=%d\nIFACES=\"%s\"\nSLOW=%d\nUPLOAD=%d\nSFTP=%d\n", c.enabled,
		c.cap_mib, recoverycfg_sockets(&c, " ", s), c.slow, c.upload, c.sftp);
	recoverycfg_free(&c);
	return 0;
}

int recovery_record(const char *state, FILE *in, char *err, size_t errlen)
{
	char *l = NULL, what[600];
	size_t cap = 0;
	int rc = 0;
	enum audit_kind k = AUDIT_EVENT; /* files come and go in any number */
	while (rc == 0 && line(in, &l, &cap)) {
		if (l[0] == '\0')
			continue;
		snprintf(what, sizeof what, "recovery TFTP: %s", l);
		if (audit_line(state, k, "-", "", what) != 0)
			rc = fail(err, errlen, "%s", safefile_errstr(ENOMEM));
	}
	free(l);
	return rc;
}
