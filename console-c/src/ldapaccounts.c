/* SPDX-License-Identifier: GPL-2.0-only */
/* ldapaccounts: see ldapaccounts.h. */
#include "ldapaccounts.h"

#include <limits.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include "aaa.h"
#include "safefile.h"

/* Whether line, a user's own key (type, key, perhaps a comment), is key. */
static bool is_key(const char *line, const char *key)
{
	const size_t n = strlen(key);
	return strncmp(line, key, n) == 0 && (line[n] == '\0' || line[n] == ' ');
}

/* u's own keys, then those of p that he does not have. False: no memory. */
static bool add_keys(struct user *u, const struct ldapfile_person *p)
{
	char **all = calloc((size_t)(u->nkeys + p->nkeys) + 1, sizeof *all);
	if (all == NULL)
		return false;
	int n = u->nkeys;
	if (n > 0)
		memcpy(all, u->keys, (size_t)n * sizeof *all);
	for (int i = 0; i < p->nkeys; i++) {
		bool had = false;
		for (int k = 0; k < n; k++)
			had |= is_key(all[k], p->keys[i]);
		if (!had)
			all[n++] = p->keys[i];
	}
	u->keys = all;
	u->nkeys = n;
	return true;
}

/* The same for those that mothership gave: a longer text, with the keys of each who gets some anew behind the
 * rest. False: no memory, and l is as it was. */
static bool add_given(struct pushed_list *l, const struct ldapfile *f)
{
	struct buf b = {0};
	struct pushed_user *made = calloc((size_t)l->n + 1, sizeof *made);
	buf_add(&b, l->text, l->len);
	if (l->n > 0 && made != NULL)
		memcpy(made, l->u, (size_t)l->n * sizeof *made);
	for (int i = 0; made != NULL && i < l->n; i++) {
		const struct pushed_user *u = &l->u[i];
		struct ldap_id id = {.pushed = true};
		memcpy(id.id, u->id, sizeof id.id);
		const struct ldapfile_person *p = ldapfile_for(f, pushed_name(l, u), &id);
		if (p == NULL || p->nkeys == 0)
			continue;
		made[i].keys = (uint32_t)b.len;
		for (int k = 0; k < u->nkeys; k++)
			buf_add(&b, pushed_key(l, u, k), strlen(pushed_key(l, u, k)) + 1);
		for (int j = 0; j < p->nkeys; j++) {
			bool had = false;
			for (int k = 0; k < u->nkeys; k++)
				had |= is_key(pushed_key(l, u, k), p->keys[j]);
			if (!had) {
				buf_add(&b, p->keys[j], strlen(p->keys[j]) + 1);
				made[i].nkeys++;
			}
		}
	}
	const bool ok = made != NULL && !b.oom;
	if (ok && b.len != l->len) {
		free(l->text);
		l->text = b.p;
		l->len = b.len;
		memcpy(l->u, made, (size_t)l->n * sizeof *made);
	} else {
		buf_free(&b);
	}
	free(made);
	return ok;
}

void ldapaccounts_make(struct ldapaccounts *a, const struct user *users, int n, struct pushed_list *given, const char *state, const char *keys, char *why, size_t whylen)
{
	char path[PATH_MAX], err[1024] = "", own[33];
	int own_uid;
	bool want;
	*a = (struct ldapaccounts){0};
	why[0] = '\0';
	safefile_join(path, sizeof path, state, AAA_FILE);
	if (aaacfg_peek(path, &want, own, &own_uid, err, sizeof err) == 0 && !want)
		return;
	if (err[0] != '\0')
		snprintf(why, whylen, "they stay as they are, for the setting cannot be used: %s", err);
	if (ldapfile_read(keys, &a->f, err, sizeof err) != 0) { /* (console-sync looks for these words, and tries again) */
		snprintf(why, whylen, "none could be read: %s", err);
		return;
	}
	if (a->f.n == 0)
		return;
	a->users = calloc((size_t)n + 1, sizeof *users);
	a->made = calloc((size_t)n + 1, sizeof *a->made);
	bool ok = a->users != NULL && a->made != NULL;
	if (ok && n > 0)
		memcpy(a->users, users, (size_t)n * sizeof *users);
	for (int i = 0; ok && i < n; i++) {
		struct user *u = &a->users[i];
		const struct ldapfile_person *p = ldapfile_for(&a->f, u->name, &(struct ldap_id){.uid = u->uid});
		if (p == NULL || (strcmp(u->name, own) == 0 && aaa_own_void(own, own_uid, u)[0] == '\0'))
			continue;
		ok = add_keys(u, p);
		if (ok)
			a->made[a->nmade++] = u->keys;
	}
	if (ok && given != NULL)
		ok = add_given(given, &a->f);
	if (!ok) {
		ldapaccounts_free(a);
		snprintf(why, whylen, "none could be read: cannot allocate memory");
	}
}

void ldapaccounts_free(struct ldapaccounts *a)
{
	for (int i = 0; i < a->nmade; i++)
		free(a->made[i]);
	free(a->made);
	free(a->users);
	ldapfile_free(&a->f);
	*a = (struct ldapaccounts){0};
}

int ldapaccounts_gone(const char *path, FILE *out, char *err, size_t errlen)
{
	static const char ask[] = "\0ldap-gone\0"; /* and the array's own NUL */
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	const struct timeval wait = {.tv_sec = 30};
	char b[16 * 1024];
	size_t len = 0;
	ssize_t k = 0;
	snprintf(a.sun_path, sizeof a.sun_path, "%s", path);
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0 || strlen(path) >= sizeof a.sun_path || connect(fd, (const struct sockaddr *)&a, sizeof a) != 0) {
		snprintf(err, errlen, "the console service does not answer: %s", safefile_errstr(errno));
		if (fd >= 0)
			close(fd);
		return -1;
	}
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof wait);
	bool sent = send(fd, ask, sizeof ask, MSG_NOSIGNAL) == (ssize_t)sizeof ask;
	while (sent && len < sizeof b - 1 && (k = recv(fd, b + len, sizeof b - 1 - len, 0)) > 0)
		len += (size_t)k;
	close(fd);
	b[len] = '\0';
	if (!sent || k < 0) { /* (who is not root is cut off without a word) */
		snprintf(err, errlen, "the console service refused, or did not answer in time (are you root?)");
		return -1;
	}
	b[strcspn(b, "\n")] = '\0';
	if (strncmp(b, "OK", 2) != 0) {
		snprintf(err, errlen, "the console service refused: it has no LDAP, or you are not root");
		return -1;
	}
	const char *names = b + 2 + strspn(b + 2, " ");
	if (names[0] == '\0')
		fprintf(out, "Nobody is in doubt: nothing was changed.\n");
	else
		fprintf(out, "Really gone: %s\n", names);
	return 0;
}
