/* SPDX-License-Identifier: GPL-2.0-only */
/* recoverycfg: see recoverycfg.h. The model is console/internal/recoverycfg (Go). */
#include "recoverycfg.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gjdecode.h"
#include "safefile.h"
#include "users.h"

#define READ_MAX ((size_t)256 << 10)

static const char *const ifaces[2] = {"eth0", "eth1"};

__attribute__((format(printf, 3, 4)))
static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(err, errlen, fmt, ap);
	va_end(ap);
	return -1;
}

void recoverycfg_default(struct recoverycfg *c)
{
	*c = (struct recoverycfg){.cap_mib = RECOVERY_DEFAULT_MIB, .slow = true};
}

static void free_keys(char **keys, int n)
{
	for (int i = 0; i < n; i++)
		free(keys[i]);
	free(keys);
}

void recoverycfg_free(struct recoverycfg *c)
{
	free_keys(c->keys, c->nkeys);
	c->keys = NULL;
	c->nkeys = 0;
	explicit_bzero(c->hash, sizeof c->hash);
}

int recoverycfg_set_listen(struct recoverycfg *c, const char *const *names, int n, char *err,
			   size_t errlen)
{
	int l[2] = {0, 0}, k = 0;
	char q[256];
	for (int i = 0; i < n; i++) {
		int at = strcmp(names[i], ifaces[0]) == 0 ? 0 : strcmp(names[i], ifaces[1]) == 0 ? 1 : -1;
		if (at < 0)
			return fail(err, errlen, "%s is not a network socket ([eth0 eth1])",
				    go_quotes(names[i], q, sizeof q));
		for (int j = 0; j < k; j++)
			if (l[j] == at)
				return fail(err, errlen, "\"%s\" is listed twice", ifaces[at]);
		l[k++] = at;
	}
	memcpy(c->listen, l, sizeof l);
	c->nlisten = k;
	c->listen_set = true;
	return 0;
}

int recoverycfg_check_cap(long long mib, char *err, size_t errlen)
{
	if (mib < RECOVERY_MIN_MIB || mib > RECOVERY_MAX_MIB)
		return fail(err, errlen, "the size is %d to %d MiB, not %lld", RECOVERY_MIN_MIB,
			    RECOVERY_MAX_MIB, mib);
	return 0;
}

/* Go's ^\$[0-9a-z]+\$[^:\s]+$ */
static bool crypt_hash(const char *h)
{
	if (*h++ != '$')
		return false;
	size_t n = strspn(h, "0123456789abcdefghijklmnopqrstuvwxyz");
	if (n == 0 || h[n] != '$' || h[n + 1] == '\0')
		return false;
	return strpbrk(h + n + 1, ":\t\n\f\r ") == NULL;
}

int recoverycfg_set_keys(struct recoverycfg *c, const char *const *lines, int n, char *err,
			 size_t errlen)
{
	char **keys = calloc(RECOVERY_KEYS_MAX, sizeof *keys);
	int k = 0;
	if (keys == NULL)
		return fail(err, errlen, "cannot allocate memory");
	for (int i = 0; i < n; i++) {
		const char *l = lines[i] + strspn(lines[i], " \t\r\n\v\f");
		if (*l == '\0' || *l == '#')
			continue;
		if (k == RECOVERY_KEYS_MAX) {
			fail(err, errlen, "at most %d SSH keys", RECOVERY_KEYS_MAX);
			goto bad;
		}
		if (users_clean_key(l, &keys[k], err, errlen) != 0)
			goto bad;
		k++;
	}
	free_keys(c->keys, c->nkeys);
	c->keys = keys;
	c->nkeys = k;
	return 0;
bad:
	free_keys(keys, k);
	return -1;
}

void recoverycfg_swap_keys(struct recoverycfg *a, struct recoverycfg *b)
{
	char **k = a->keys;
	int n = a->nkeys;
	a->keys = b->keys;
	a->nkeys = b->nkeys;
	b->keys = k;
	b->nkeys = n;
}

int recoverycfg_check_password(const char *pw, size_t len, char *err, size_t errlen)
{
	size_t runes = 0;
	for (size_t i = 0; i < len; runes++) {
		size_t sz;
		go_utf8_rune((const unsigned char *)pw + i, len - i, &sz);
		i += sz;
	}
	if (runes < RECOVERY_MIN_PASSWORD || runes > RECOVERY_MAX_PASSWORD)
		return fail(err, errlen, "the password is %d to %d characters", RECOVERY_MIN_PASSWORD,
			    RECOVERY_MAX_PASSWORD);
	return 0;
}

const char *recoverycfg_sockets(const struct recoverycfg *c, const char *sep, char out[24])
{
	out[0] = '\0';
	for (int i = 0; i < c->nlisten; i++) {
		size_t n = strlen(out);
		snprintf(out + n, 24 - n, "%s%s", i > 0 ? sep : "", ifaces[c->listen[i]]);
	}
	return out;
}

int recoverycfg_parse(const char *data, size_t len, struct recoverycfg *c, char *err, size_t errlen)
{
	struct gjd_bool enabled = {0}, slow = {0}, upload = {0}, sftp = {0};
	struct gjd_strs listen = {0}, keys = {0};
	struct gjd_int cap = {0};
	struct gjd_str hash = {.s = ""};
	const struct gjd_field f[] = {
		{"enabled", GJD_BOOL, &enabled},      {"listen", GJD_STRS, &listen},
		{"size_cap_mib", GJD_INT, &cap},      {"slow_clients", GJD_BOOL, &slow},
		{"tftp_upload", GJD_BOOL, &upload},   {"sftp_enabled", GJD_BOOL, &sftp},
		{"sftp_hash", GJD_STR, &hash},        {"sftp_keys", GJD_STRS, &keys},
	};
	const int nf = sizeof f / sizeof f[0];
	struct gj *doc = NULL;
	int rc = -1;
	*c = (struct recoverycfg){0};
	if (gjd_unmarshal(data, len, f, nf, "recoverycfg.Config", "Config", &doc, err, errlen) != 0)
		goto out;
	c->enabled = enabled.v;
	c->cap_mib = cap.v;
	c->slow = slow.v;
	c->upload = upload.v;
	c->sftp = sftp.v;
	const char *h = hash.s != NULL ? hash.s : "";
	if (recoverycfg_set_listen(c, listen.v, listen.n, err, errlen) != 0 ||
	    recoverycfg_check_cap(cap.v, err, errlen) != 0)
		goto out;
	c->listen_set = listen.set;
	if (*h != '\0' && (strlen(h) >= sizeof c->hash || !crypt_hash(h))) {
		fail(err, errlen, "the device account's password hash is not a crypt hash");
		goto out;
	}
	strcpy(c->hash, h);
	rc = recoverycfg_set_keys(c, keys.v, keys.n, err, errlen);
out:
	if (rc != 0)
		recoverycfg_free(c);
	gjd_wipe(&hash);
	gjd_free(f, nf);
	gj_free(doc);
	return rc;
}

int recoverycfg_load(const char *path, struct recoverycfg *c, char *err, size_t errlen)
{
	char *data = NULL, msg[2048];
	size_t len = 0;
	*c = (struct recoverycfg){0};
	if (safefile_read(path, READ_MAX, &data, &len, err, errlen) != 0) {
		if (errno != ENOENT)
			return -1;
		recoverycfg_default(c);
		return 0;
	}
	int rc = recoverycfg_parse(data, len, c, msg, sizeof msg);
	explicit_bzero(data, len);
	free(data);
	return rc == 0 ? 0 : fail(err, errlen, "%s: %s", path, msg);
}

static const char *tf(bool b)
{
	return b ? "true" : "false";
}

int recoverycfg_save(const char *path, const struct recoverycfg *c, char *err, size_t errlen)
{
	if (recoverycfg_check_cap(c->cap_mib, err, errlen) != 0)
		return -1;
	struct buf b = {.secret = true};
	char s[24];
	buf_addf(&b, "{\n  \"enabled\": %s,\n  \"listen\": ", tf(c->enabled));
	if (c->nlisten == 0)
		buf_adds(&b, c->listen_set ? "[]" : "null");
	else
		buf_addf(&b, "[\n    \"%s\"\n  ]", recoverycfg_sockets(c, "\",\n    \"", s));
	buf_addf(&b, ",\n  \"size_cap_mib\": %d,\n  \"slow_clients\": %s,\n  \"tftp_upload\": %s,\n"
		     "  \"sftp_enabled\": %s", c->cap_mib, tf(c->slow), tf(c->upload), tf(c->sftp));
	if (c->hash[0] != '\0') {
		buf_adds(&b, ",\n  \"sftp_hash\": ");
		gj_quote(&b, c->hash, strlen(c->hash));
	}
	for (int i = 0; i < c->nkeys; i++) {
		buf_adds(&b, i == 0 ? ",\n  \"sftp_keys\": [\n    " : ",\n    ");
		gj_quote(&b, c->keys[i], strlen(c->keys[i]));
	}
	buf_adds(&b, c->nkeys > 0 ? "\n  ]\n}\n" : "\n}\n");
	int rc = b.oom ? fail(err, errlen, "cannot allocate memory")
		       : safefile_replace(path, ".recovery-", b.p, b.len, 0600,
					  SAFEFILE_CHMOD_FIRST | SAFEFILE_SYNC_DIR | SAFEFILE_DIR_OWNER,
					  err, errlen);
	buf_free(&b);
	return rc;
}
